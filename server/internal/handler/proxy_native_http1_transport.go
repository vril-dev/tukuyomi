package handler

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"tukuyomi/internal/proxybuffer"
)

type nativeHTTP1Transport struct {
	cfg        ProxyRulesConfig
	profile    proxyTransportProfile
	tlsConfig  *tls.Config
	dialer     net.Dialer
	headerWait time.Duration
	tlsWait    time.Duration
	idleWait   time.Duration
	maxIdle    int
	maxIdleKey int
	maxConns   int

	mu         sync.Mutex
	idle       map[nativeHTTP1ConnKey][]*nativeHTTP1PooledConn
	active     map[nativeHTTP1ConnKey]int
	waiters    map[nativeHTTP1ConnKey][]chan struct{}
	totalIdle  int
	poolClosed bool
	closeIdle  bool
}

type nativeHTTP1ConnKey struct {
	scheme     string
	address    string
	serverName string
}

type nativeHTTP1PooledConn struct {
	key       nativeHTTP1ConnKey
	conn      net.Conn
	br        *bufio.Reader
	bw        *bufio.Writer
	idleAt    time.Time
	idleTimer *time.Timer
}

func buildProxyNativeHTTP1Transport(cfg ProxyRulesConfig, profile proxyTransportProfile) (*nativeHTTP1Transport, error) {
	tlsCfg, err := buildProxyTLSClientConfigForProfile(profile.TLS)
	if err != nil {
		return nil, err
	}
	return &nativeHTTP1Transport{
		cfg:       cfg,
		profile:   profile,
		tlsConfig: tlsCfg,
		dialer: net.Dialer{
			Timeout:   time.Duration(cfg.DialTimeout) * time.Second,
			KeepAlive: proxyUpstreamKeepAliveDuration(cfg),
		},
		headerWait: time.Duration(cfg.ResponseHeaderTimeout) * time.Second,
		tlsWait:    5 * time.Second,
		idleWait:   time.Duration(cfg.IdleConnTimeout) * time.Second,
		maxIdle:    cfg.MaxIdleConns,
		maxIdleKey: cfg.MaxIdleConnsPerHost,
		maxConns:   cfg.MaxConnsPerHost,
		idle:       make(map[nativeHTTP1ConnKey][]*nativeHTTP1PooledConn),
		active:     make(map[nativeHTTP1ConnKey]int),
		waiters:    make(map[nativeHTTP1ConnKey][]chan struct{}),
	}, nil
}

func (t *nativeHTTP1Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.roundTripOnce(req, false)
	if err == nil {
		return resp, nil
	}
	if bodyErr, ok := err.(nativeHTTP1RequestBodyError); ok {
		return nil, bodyErr.error
	}
	if req != nil && req.Context().Err() != nil {
		return nil, req.Context().Err()
	}
	if !nativeHTTP1RetryableConnError(err) {
		return nil, err
	}
	if !nativeHTTP1RequestReplayable(req) {
		return nil, err
	}
	replayReq, replayErr := nativeHTTP1ReplayRequest(req)
	if replayErr != nil {
		return nil, err
	}
	resp, retryErr := t.roundTripOnce(replayReq, true)
	if bodyErr, ok := retryErr.(nativeHTTP1RequestBodyError); ok {
		return nil, bodyErr.error
	}
	if retryErr != nil {
		return nil, fmt.Errorf("native http1 retry after closed connection failed: first=%v; retry=%w", err, retryErr)
	}
	return resp, nil
}

func (t *nativeHTTP1Transport) roundTripOnce(req *http.Request, skipIdle bool) (*http.Response, error) {
	if t == nil {
		return nil, fmt.Errorf("native http1 transport is nil")
	}
	if req == nil || req.URL == nil {
		return nil, fmt.Errorf("request URL is required")
	}
	scheme := strings.ToLower(strings.TrimSpace(req.URL.Scheme))
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("native http1 transport unsupported scheme %q", req.URL.Scheme)
	}
	address, err := proxyDialAddress(req.URL)
	if err != nil {
		return nil, err
	}
	key := nativeHTTP1ConnKey{
		scheme:     scheme,
		address:    address,
		serverName: nativeHTTP1ServerName(t.tlsConfig, req.URL.Hostname()),
	}

	ctx := req.Context()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	pc, err := t.acquireConn(ctx, key, req.URL.Hostname(), skipIdle)
	if err != nil {
		return nil, err
	}
	releaseConn := true
	defer func() {
		if releaseConn {
			t.releaseConn(pc, false)
		}
	}()

	stopContextWatch := nativeHTTP1CloseOnContextDone(ctx, pc.conn)
	if pc.bw == nil {
		pc.bw = bufio.NewWriter(pc.conn)
	} else {
		pc.bw.Reset(pc.conn)
	}
	if pc.br == nil {
		pc.br = bufio.NewReader(pc.conn)
	}
	var upload *nativeHTTP1Upload
	if req.Body != nil && req.Body != http.NoBody && req.ContentLength != 0 && proxyUpgradeType(req.Header) == "" {
		plan, err := nativeHTTP1PrepareRequestWrite(req)
		if err != nil {
			stopContextWatch()
			return nil, nativeRequestBuildError{Err: err}
		}
		body := req.Body
		upload = &nativeHTTP1Upload{
			done:      make(chan struct{}),
			closeBody: sync.OnceFunc(func() { _ = body.Close() }),
		}
		go upload.write(pc, plan, body, t.headerWait)
	} else {
		if err := nativeHTTP1WriteRequestBuffered(pc.bw, req); err != nil {
			stopContextWatch()
			return nil, err
		}
		if t.headerWait > 0 {
			_ = pc.conn.SetReadDeadline(time.Now().Add(t.headerWait))
		}
	}
	resp, err := nativeHTTP1ReadFinalResponse(pc.br, req)
	if upload != nil {
		err = upload.finishHeaders(req, pc.conn, err)
	}
	if err != nil {
		stopContextWatch()
		return nil, err
	}
	_ = pc.conn.SetReadDeadline(time.Time{})

	if resp.StatusCode == http.StatusSwitchingProtocols && upload == nil {
		resp.Body = &nativeHTTP1UpgradeBody{transport: t, pc: pc, br: pc.br, stopContextWatch: stopContextWatch}
		releaseConn = false
		return resp, nil
	}

	body := nativeHTTP1ResponseBody(t, resp, pc, stopContextWatch)
	body.upload = upload
	resp.Body = body
	releaseConn = false
	return resp, nil
}

// The upstream may have sent an answer just before it stopped reading.
const nativeHTTP1ResponseAfterWriteErrorWait = 500 * time.Millisecond

// Only the sender writes to bw and reads the request body. Either side
// may close the body. The response reader takes over the read deadline
// under mu after the final headers. Closing done publishes err and ends
// the sender's use of the connection.
type nativeHTTP1Upload struct {
	mu          sync.Mutex
	headersRead bool
	closeBody   func()
	done        chan struct{}
	err         error
}

type nativeHTTP1RequestBodyError struct{ error }

func (u *nativeHTTP1Upload) write(pc *nativeHTTP1PooledConn, plan nativeHTTP1RequestWritePlan, body io.Reader, wait time.Duration) {
	err := nativeHTTP1WritePlannedRequest(pc.bw, plan, body)
	// Another attempt can read the body again if it was empty or the
	// connection failed before the first read. It may start once done closes.
	if counter, ok := body.(*proxyRequestBodyCounter); !ok || counter.bytes.Load() > 0 {
		defer u.closeBody()
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.err = err
	if _, failedRead := err.(nativeHTTP1RequestBodyError); failedRead || isNativeRequestBuildError(err) {
		// The chunked body cannot be completed, so the upstream must not
		// wait for the rest.
		_ = pc.conn.Close()
	} else if !u.headersRead {
		if err != nil {
			wait = nativeHTTP1ResponseAfterWriteErrorWait
		}
		if wait > 0 {
			_ = pc.conn.SetReadDeadline(time.Now().Add(wait))
		}
	}
	close(u.done)
}

func (u *nativeHTTP1Upload) finishHeaders(req *http.Request, conn net.Conn, readErr error) error {
	u.mu.Lock()
	u.headersRead = true
	writeErr := u.err
	u.mu.Unlock()
	if _, failedRead := writeErr.(nativeHTTP1RequestBodyError); failedRead {
		return writeErr
	}
	if readErr == nil {
		return nil
	}
	if writeErr != nil {
		return writeErr
	}
	_ = conn.Close()
	// Now only a pending read of the body can hold up the sender.
	select {
	case <-u.done:
		return readErr
	case <-time.After(nativeHTTP1BodyReaderWait):
		u.closeBody()
	}
	// An interrupted read may need the handler to return. Wait only
	// when another attempt could inspect or replay the request body.
	if nativeHTTP1RetryableConnError(readErr) && nativeHTTP1RequestReplayable(req) {
		select {
		case <-u.done:
		case <-req.Context().Done():
			return req.Context().Err()
		}
	}
	return readErr
}

// Interrupt a pending write. The upstream may have read the last byte
// before the sender reported success, as in net/http's wroteRequest.
func (u *nativeHTTP1Upload) sent(conn net.Conn) bool {
	select {
	case <-u.done:
		return u.err == nil
	default:
	}
	_ = conn.SetWriteDeadline(time.Unix(1, 0))
	select {
	case <-u.done:
		return u.err == nil && conn.SetWriteDeadline(time.Time{}) == nil
	case <-time.After(nativeHTTP1BodyReaderWait):
		return false
	}
}

func nativeHTTP1RequestReplayable(req *http.Request) bool {
	if req == nil {
		return false
	}
	if !nativeHTTP1RequestBodyAbsent(req) && req.GetBody == nil {
		return false
	}
	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return true
	default:
		return nativeHTTP1HasIdempotencyKey(req.Header)
	}
}

func nativeHTTP1RequestBodyAbsent(req *http.Request) bool {
	return req == nil ||
		req.Body == nil ||
		req.Body == http.NoBody ||
		nativeHTTP1ObservedEmptyProxyRequestBody(req) ||
		(req.ContentLength == 0 && len(req.TransferEncoding) == 0)
}

func nativeHTTP1ObservedEmptyProxyRequestBody(req *http.Request) bool {
	if req == nil || req.ContentLength > 0 || len(req.TransferEncoding) > 0 {
		return false
	}
	counter, ok := req.Body.(*proxyRequestBodyCounter)
	return ok && counter.bytes.Load() == 0
}

func nativeHTTP1HasIdempotencyKey(header http.Header) bool {
	for key := range header {
		if strings.EqualFold(key, "Idempotency-Key") || strings.EqualFold(key, "X-Idempotency-Key") {
			return true
		}
	}
	return false
}

func nativeHTTP1ReplayRequest(req *http.Request) (*http.Request, error) {
	if req == nil {
		return nil, fmt.Errorf("request is required")
	}
	if nativeHTTP1RequestBodyAbsent(req) {
		return req, nil
	}
	if req.GetBody == nil {
		return nil, fmt.Errorf("request body is not replayable")
	}
	body, err := req.GetBody()
	if err != nil {
		return nil, err
	}
	out := new(http.Request)
	*out = *req
	out.Body = body
	return out, nil
}

func nativeHTTP1RetryableConnError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrClosedPipe) ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE) {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "use of closed network connection") ||
		strings.Contains(msg, "connection reset by peer") ||
		strings.Contains(msg, "broken pipe")
}

func (t *nativeHTTP1Transport) CloseIdleConnections() {
	if t == nil {
		return
	}
	var closing []*nativeHTTP1PooledConn
	t.mu.Lock()
	t.closeIdle = true
	for key, conns := range t.idle {
		for _, pc := range conns {
			pc.stopIdleTimerLocked()
		}
		closing = append(closing, conns...)
		t.active[key] -= len(conns)
		if t.active[key] <= 0 {
			delete(t.active, key)
		}
		delete(t.idle, key)
		t.signalWaiterLocked(key)
	}
	t.totalIdle = 0
	t.mu.Unlock()
	for _, pc := range closing {
		_ = pc.conn.Close()
	}
}

func nativeHTTP1ServerName(tlsCfg *tls.Config, hostname string) string {
	if tlsCfg != nil && strings.TrimSpace(tlsCfg.ServerName) != "" {
		return strings.TrimSpace(tlsCfg.ServerName)
	}
	return strings.TrimSpace(hostname)
}

func (t *nativeHTTP1Transport) acquireConn(ctx context.Context, key nativeHTTP1ConnKey, hostname string, skipIdle bool) (*nativeHTTP1PooledConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	for {
		if skipIdle {
			t.dropIdleConnsForKey(key)
		} else if pc := t.takeIdleConn(key); pc != nil {
			return pc, nil
		}

		waiter, canDial, err := t.reserveConnOrWait(ctx, key)
		if err != nil {
			return nil, err
		}
		if canDial {
			conn, err := t.dialConn(ctx, key, hostname)
			if err != nil {
				t.releaseConnSlot(key)
				return nil, err
			}
			return &nativeHTTP1PooledConn{key: key, conn: conn, br: bufio.NewReader(conn), bw: bufio.NewWriter(conn)}, nil
		}
		if waiter == nil {
			continue
		}
		select {
		case <-ctx.Done():
		case <-waiter:
		}
		if err := ctx.Err(); err != nil {
			t.removeConnWaiter(key, waiter)
			return nil, err
		}
	}
}

func (t *nativeHTTP1Transport) dropIdleConnsForKey(key nativeHTTP1ConnKey) {
	var closing []*nativeHTTP1PooledConn
	t.mu.Lock()
	if conns := t.idle[key]; len(conns) > 0 {
		for _, pc := range conns {
			pc.stopIdleTimerLocked()
		}
		closing = append(closing, conns...)
		t.totalIdle -= len(conns)
		if t.totalIdle < 0 {
			t.totalIdle = 0
		}
		t.active[key] -= len(conns)
		if t.active[key] <= 0 {
			delete(t.active, key)
		}
		delete(t.idle, key)
	}
	t.mu.Unlock()
	for _, pc := range closing {
		if pc != nil && pc.conn != nil {
			_ = pc.conn.Close()
		}
	}
}

func (t *nativeHTTP1Transport) takeIdleConn(key nativeHTTP1ConnKey) *nativeHTTP1PooledConn {
	var expired []*nativeHTTP1PooledConn
	defer func() {
		for _, pc := range expired {
			_ = pc.conn.Close()
		}
	}()

	t.mu.Lock()
	defer t.mu.Unlock()
	for {
		conns := t.idle[key]
		if len(conns) == 0 {
			delete(t.idle, key)
			return nil
		}
		pc := conns[len(conns)-1]
		pc.stopIdleTimerLocked()
		conns = conns[:len(conns)-1]
		if len(conns) == 0 {
			delete(t.idle, key)
		} else {
			t.idle[key] = conns
		}
		t.totalIdle--
		if t.idleConnExpiredLocked(pc) {
			t.active[key]--
			if t.active[key] <= 0 {
				delete(t.active, key)
			}
			expired = append(expired, pc)
			continue
		}
		return pc
	}
}

func (t *nativeHTTP1Transport) idleConnExpiredLocked(pc *nativeHTTP1PooledConn) bool {
	if pc == nil || pc.conn == nil {
		return true
	}
	if t.poolClosed {
		return true
	}
	if pc.br != nil && pc.br.Buffered() > 0 {
		return true
	}
	if t.idleWait > 0 && !pc.idleAt.IsZero() && time.Since(pc.idleAt) > t.idleWait {
		return true
	}
	return nativeHTTP1IdleConnClosedByPeer(pc.conn)
}

func (t *nativeHTTP1Transport) reserveConnOrWait(ctx context.Context, key nativeHTTP1ConnKey) (chan struct{}, bool, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.poolClosed {
		return nil, false, fmt.Errorf("native http1 transport is closed")
	}
	if t.maxConns <= 0 || t.active[key] < t.maxConns {
		t.active[key]++
		return nil, true, nil
	}
	// A request can return a connection between takeIdleConn and this lock.
	if len(t.idle[key]) != 0 {
		return nil, false, nil
	}
	waiter := make(chan struct{})
	t.waiters[key] = append(t.waiters[key], waiter)
	return waiter, false, nil
}

func (t *nativeHTTP1Transport) removeConnWaiter(key nativeHTTP1ConnKey, waiter chan struct{}) {
	t.mu.Lock()
	defer t.mu.Unlock()
	// If the slot was offered to this request as it was cancelled,
	// pass the notification to the next waiter.
	select {
	case <-waiter:
		t.signalWaiterLocked(key)
		return
	default:
	}
	waiters := t.waiters[key]
	for i, candidate := range waiters {
		if candidate == waiter {
			copy(waiters[i:], waiters[i+1:])
			waiters = waiters[:len(waiters)-1]
			break
		}
	}
	if len(waiters) == 0 {
		delete(t.waiters, key)
	} else {
		t.waiters[key] = waiters
	}
}

func (t *nativeHTTP1Transport) dialConn(ctx context.Context, key nativeHTTP1ConnKey, hostname string) (net.Conn, error) {
	conn, err := t.dialer.DialContext(ctx, "tcp", key.address)
	if err != nil {
		return nil, err
	}
	if key.scheme != "https" {
		return conn, nil
	}
	tlsConn, err := t.handshakeTLS(ctx, conn, hostname)
	if err != nil {
		return nil, err
	}
	return tlsConn, nil
}

func (t *nativeHTTP1Transport) releaseConn(pc *nativeHTTP1PooledConn, reusable bool) {
	if pc == nil || pc.conn == nil {
		return
	}
	var closeConn bool
	t.mu.Lock()
	if reusable && !t.poolClosed && !t.closeIdle && (t.maxIdle <= 0 || t.totalIdle < t.maxIdle) && (t.maxIdleKey <= 0 || len(t.idle[pc.key]) < t.maxIdleKey) {
		pc.idleAt = time.Now()
		t.idle[pc.key] = append(t.idle[pc.key], pc)
		t.totalIdle++
		t.startIdleTimerLocked(pc)
		t.signalWaiterLocked(pc.key)
		t.mu.Unlock()
		return
	}
	closeConn = true
	t.active[pc.key]--
	if t.active[pc.key] <= 0 {
		delete(t.active, pc.key)
	}
	t.signalWaiterLocked(pc.key)
	t.mu.Unlock()
	if closeConn {
		_ = pc.conn.Close()
	}
}

func (pc *nativeHTTP1PooledConn) stopIdleTimerLocked() {
	if pc != nil && pc.idleTimer != nil {
		pc.idleTimer.Stop()
		pc.idleTimer = nil
	}
}

func (t *nativeHTTP1Transport) startIdleTimerLocked(pc *nativeHTTP1PooledConn) {
	if t.idleWait <= 0 {
		return
	}

	var timer *time.Timer
	timer = time.AfterFunc(t.idleWait, func() {
		t.mu.Lock()
		// A timer already running at Stop may see a later idle period.
		if pc.idleTimer != timer {
			t.mu.Unlock()
			return
		}
		pc.idleTimer = nil
		conns := t.idle[pc.key]
		i := slices.Index(conns, pc)
		if i < 0 {
			t.mu.Unlock()
			return
		}
		if len(conns) == 1 {
			delete(t.idle, pc.key)
		} else {
			t.idle[pc.key] = slices.Delete(conns, i, i+1)
		}
		t.totalIdle--
		t.mu.Unlock()
		t.releaseConn(pc, false)
	})
	pc.idleTimer = timer
}

func (t *nativeHTTP1Transport) releaseConnSlot(key nativeHTTP1ConnKey) {
	t.mu.Lock()
	t.active[key]--
	if t.active[key] <= 0 {
		delete(t.active, key)
	}
	t.signalWaiterLocked(key)
	t.mu.Unlock()
}

func (t *nativeHTTP1Transport) signalWaiterLocked(key nativeHTTP1ConnKey) {
	waiters := t.waiters[key]
	if len(waiters) == 0 {
		return
	}
	waiter := waiters[0]
	copy(waiters[0:], waiters[1:])
	waiters = waiters[:len(waiters)-1]
	if len(waiters) == 0 {
		delete(t.waiters, key)
	} else {
		t.waiters[key] = waiters
	}
	close(waiter)
}

func (t *nativeHTTP1Transport) handshakeTLS(ctx context.Context, raw net.Conn, hostname string) (*tls.Conn, error) {
	cfg := &tls.Config{ServerName: hostname, NextProtos: []string{"http/1.1"}}
	if t.tlsConfig != nil {
		cfg = t.tlsConfig.Clone()
		if cfg.ServerName == "" {
			cfg.ServerName = hostname
		}
		if len(cfg.NextProtos) == 0 {
			cfg.NextProtos = []string{"http/1.1"}
		}
	}
	conn := tls.Client(raw, cfg)
	if t.tlsWait > 0 {
		_ = conn.SetDeadline(time.Now().Add(t.tlsWait))
	}
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func nativeHTTP1CloseOnContextDone(ctx context.Context, conn net.Conn) func() bool {
	return context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
}

func nativeHTTP1WriteRequest(w io.Writer, req *http.Request) error {
	if w == nil {
		return fmt.Errorf("writer is required")
	}
	return nativeHTTP1WriteRequestBuffered(bufio.NewWriter(w), req)
}

func nativeHTTP1WriteRequestBuffered(bw *bufio.Writer, req *http.Request) error {
	if bw == nil {
		return fmt.Errorf("writer is required")
	}
	plan, err := nativeHTTP1PrepareRequestWrite(req)
	if err != nil {
		return nativeRequestBuildError{Err: err}
	}
	return nativeHTTP1WritePlannedRequest(bw, plan, req.Body)
}

func nativeHTTP1WritePlannedRequest(bw *bufio.Writer, plan nativeHTTP1RequestWritePlan, body io.Reader) error {
	if _, err := bw.WriteString(plan.method); err != nil {
		return err
	}
	if _, err := bw.WriteString(" "); err != nil {
		return err
	}
	if _, err := bw.WriteString(plan.uri); err != nil {
		return err
	}
	if _, err := bw.WriteString(" HTTP/1.1\r\n"); err != nil {
		return err
	}
	if err := nativeHTTP1WriteHeaderField(bw, "Host", plan.host); err != nil {
		return err
	}
	for _, header := range plan.headers {
		if err := nativeHTTP1WriteHeaderField(bw, header.name, header.value); err != nil {
			return err
		}
	}
	if plan.writeClose {
		if _, err := io.WriteString(bw, "Connection: close\r\n"); err != nil {
			return err
		}
	}
	if plan.contentLength >= 0 {
		if err := nativeHTTP1WriteInt64HeaderField(bw, "Content-Length", plan.contentLength); err != nil {
			return err
		}
	}
	if plan.useChunked {
		if _, err := io.WriteString(bw, "Transfer-Encoding: chunked\r\n"); err != nil {
			return err
		}
	}
	if _, err := io.WriteString(bw, "\r\n"); err != nil {
		return err
	}
	if plan.hasBody && (plan.useChunked || plan.contentLength > 0) {
		if err := bw.Flush(); err != nil {
			return err
		}
		if err := nativeHTTP1WriteRequestBody(bw, body, plan); err != nil {
			return err
		}
	}
	return bw.Flush()
}

func nativeHTTP1WriteHeaderField(bw *bufio.Writer, name string, value string) error {
	if _, err := bw.WriteString(name); err != nil {
		return err
	}
	if _, err := bw.WriteString(": "); err != nil {
		return err
	}
	if _, err := bw.WriteString(value); err != nil {
		return err
	}
	_, err := bw.WriteString("\r\n")
	return err
}

func nativeHTTP1WriteInt64HeaderField(bw *bufio.Writer, name string, value int64) error {
	if _, err := bw.WriteString(name); err != nil {
		return err
	}
	if _, err := bw.WriteString(": "); err != nil {
		return err
	}
	var buf [20]byte
	if _, err := bw.Write(strconv.AppendInt(buf[:0], value, 10)); err != nil {
		return err
	}
	_, err := bw.WriteString("\r\n")
	return err
}

type nativeHTTP1HeaderLine struct {
	name  string
	value string
}

type nativeHTTP1RequestWritePlan struct {
	method        string
	uri           string
	host          string
	headers       []nativeHTTP1HeaderLine
	trailer       func() http.Header
	hasBody       bool
	useChunked    bool
	writeClose    bool
	contentLength int64
}

// nativeRequestBuildError is a request that a native transport cannot write
// for the upstream. Nothing of it was sent, so the upstream did not fail.
type nativeRequestBuildError struct {
	Err error
}

func (e nativeRequestBuildError) Error() string {
	return e.Err.Error()
}

func (e nativeRequestBuildError) Unwrap() error {
	return e.Err
}

func isNativeRequestBuildError(err error) bool {
	var target nativeRequestBuildError
	return errors.As(err, &target)
}

func nativeHTTP1PrepareRequestWrite(req *http.Request) (nativeHTTP1RequestWritePlan, error) {
	if req == nil || req.URL == nil {
		return nativeHTTP1RequestWritePlan{}, fmt.Errorf("request URL is required")
	}
	uri := req.URL.RequestURI()
	if uri == "" {
		uri = "/"
	}
	if strings.ContainsAny(uri, "\r\n") || strings.ContainsAny(uri, " \t") {
		return nativeHTTP1RequestWritePlan{}, fmt.Errorf("invalid upstream request URI")
	}
	method := strings.TrimSpace(req.Method)
	if method == "" {
		method = http.MethodGet
	}
	if !nativeHTTP1SafeToken(method) {
		return nativeHTTP1RequestWritePlan{}, fmt.Errorf("invalid request method %q", method)
	}
	host := strings.TrimSpace(req.Host)
	if host == "" {
		host = strings.TrimSpace(req.URL.Host)
	}
	if host == "" || strings.ContainsAny(host, "\r\n \t") {
		return nativeHTTP1RequestWritePlan{}, fmt.Errorf("invalid upstream Host header")
	}

	hasUpgrade := proxyUpgradeType(req.Header) != ""
	hasBody := req.Body != nil && req.Body != http.NoBody
	plan := nativeHTTP1RequestWritePlan{
		method:        method,
		uri:           uri,
		host:          host,
		hasBody:       hasBody,
		useChunked:    hasBody && req.ContentLength < 0,
		writeClose:    req.Close && !hasUpgrade,
		contentLength: -1,
	}
	if hasBody && req.ContentLength >= 0 {
		plan.contentLength = req.ContentLength
	} else if !hasBody {
		// These methods normally have a body, so its absence is stated
		// (RFC 9110 section 8.6).
		switch method {
		case http.MethodPost, http.MethodPut, http.MethodPatch:
			plan.contentLength = 0
		}
	}
	for name, values := range req.Header {
		canonical := http.CanonicalHeaderKey(name)
		if canonical == "Host" || canonical == "Content-Length" || canonical == "Transfer-Encoding" {
			continue
		}
		if !nativeHTTP1SafeHeaderName(canonical) {
			return nativeHTTP1RequestWritePlan{}, fmt.Errorf("invalid upstream request header %q", name)
		}
		for _, value := range values {
			if !nativeHTTP1SafeHeaderValue(value) {
				return nativeHTTP1RequestWritePlan{}, fmt.Errorf("invalid upstream request header value for %q", name)
			}
			plan.headers = append(plan.headers, nativeHTTP1HeaderLine{name: canonical, value: value})
		}
	}
	if _, err := nativeHTTP1ValidateTrailers(req.Trailer); err != nil {
		return nativeHTTP1RequestWritePlan{}, err
	}
	plan.trailer = func() http.Header { return proxyRequestTrailer(req) }
	return plan, nil
}

func nativeHTTP1ValidateTrailers(trailer http.Header) (http.Header, error) {
	if len(trailer) == 0 {
		return nil, nil
	}
	out := make(http.Header, len(trailer))
	for name, values := range trailer {
		canonical := http.CanonicalHeaderKey(name)
		if !nativeHTTP1SafeHeaderName(canonical) {
			return nil, fmt.Errorf("invalid upstream request trailer %q", name)
		}
		for _, value := range values {
			if !nativeHTTP1SafeHeaderValue(value) {
				return nil, fmt.Errorf("invalid upstream request trailer value for %q", name)
			}
			out.Add(canonical, value)
		}
	}
	return out, nil
}

// Flush each piece before asking the client for more. It may wait for
// the upstream's answer to that piece before it sends the next one.
func nativeHTTP1WriteRequestBody(w *bufio.Writer, body io.Reader, plan nativeHTTP1RequestWritePlan) error {
	buf := proxybuffer.GetCopyBuffer()
	defer proxybuffer.PutCopyBuffer(buf)
	remaining := plan.contentLength
	for remaining != 0 {
		if remaining > 0 && remaining < int64(len(buf)) {
			buf = buf[:remaining]
		}
		n, readErr := body.Read(buf)
		if readErr != nil && (readErr != io.EOF || remaining > int64(n)) {
			return nativeHTTP1RequestBodyError{readErr}
		}
		if n > 0 {
			if plan.useChunked {
				var chunkSize [32]byte
				line := strconv.AppendInt(chunkSize[:0], int64(n), 16)
				if _, err := w.Write(append(line, '\r', '\n')); err != nil {
					return err
				}
			} else {
				remaining -= int64(n)
			}
			if _, err := w.Write(buf[:n]); err != nil {
				return err
			}
			if plan.useChunked {
				if _, err := w.WriteString("\r\n"); err != nil {
					return err
				}
			}
			if err := w.Flush(); err != nil {
				return err
			}
		}
		if readErr == io.EOF {
			break
		}
	}
	if !plan.useChunked {
		return nil
	}
	if _, err := io.WriteString(w, "0\r\n"); err != nil {
		return err
	}
	trailers, err := nativeHTTP1ValidateTrailers(plan.trailer())
	if err != nil {
		return nativeRequestBuildError{Err: err}
	}
	for name, values := range trailers {
		for _, value := range values {
			if err := nativeHTTP1WriteHeaderField(w, name, value); err != nil {
				return err
			}
		}
	}
	_, err = io.WriteString(w, "\r\n")
	return err
}

func nativeHTTP1ReadFinalResponse(br *bufio.Reader, req *http.Request) (*http.Response, error) {
	for {
		resp, err := nativeHTTP1ReadResponse(br, req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode < 100 || resp.StatusCode >= 200 || resp.StatusCode == http.StatusSwitchingProtocols {
			return resp, nil
		}
		if trace := httptrace.ContextClientTrace(req.Context()); trace != nil && trace.Got1xxResponse != nil {
			if err := trace.Got1xxResponse(resp.StatusCode, textproto.MIMEHeader(resp.Header)); err != nil {
				return nil, err
			}
		}
	}
}

func nativeHTTP1ReadResponse(br *bufio.Reader, req *http.Request) (*http.Response, error) {
	line, err := nativeHTTP1ReadLineBytesLimited(br, nativeHTTP1MaxResponseHeaderBytes)
	if err != nil {
		return nil, err
	}
	major, minor, code, statusText, err := nativeHTTP1ParseStatusLineBytes(line)
	if err != nil {
		return nil, err
	}
	header, err := nativeHTTP1ReadHeaderBlock(br, nativeHTTP1MaxResponseHeaderBytes)
	if err != nil {
		return nil, err
	}
	resp := &http.Response{
		StatusCode: code,
		Status:     fmt.Sprintf("%d %s", code, strings.TrimSpace(statusText)),
		Proto:      fmt.Sprintf("HTTP/%d.%d", major, minor),
		ProtoMajor: major,
		ProtoMinor: minor,
		Header:     header,
		Trailer:    make(http.Header),
		Request:    req,
		Close:      nativeHTTP1ResponseWantsClose(header, major, minor),
	}
	if code == http.StatusSwitchingProtocols {
		resp.Close = false
		resp.ContentLength = 0
		return resp, nil
	}
	header.Del("Connection")
	if values := header.Values("Transfer-Encoding"); len(values) > 0 {
		if header.Get("Content-Length") != "" {
			return nil, fmt.Errorf("ambiguous upstream response framing: Transfer-Encoding with Content-Length")
		}
		seenChunked := false
		for _, value := range values {
			for _, part := range strings.Split(value, ",") {
				encoding := strings.ToLower(strings.TrimSpace(part))
				if encoding == "" {
					continue
				}
				if encoding != "chunked" {
					return nil, fmt.Errorf("unsupported upstream transfer encoding %q", encoding)
				}
				if seenChunked {
					return nil, fmt.Errorf("duplicate upstream chunked transfer encoding")
				}
				seenChunked = true
			}
		}
		if !seenChunked {
			return nil, fmt.Errorf("empty upstream transfer encoding")
		}
		for _, value := range header.Values("Trailer") {
			for _, part := range strings.Split(value, ",") {
				name := http.CanonicalHeaderKey(strings.TrimSpace(part))
				if name == "" {
					continue
				}
				if !nativeHTTP1SafeHeaderName(name) {
					return nil, fmt.Errorf("invalid upstream trailer header %q", name)
				}
				resp.Trailer[name] = nil
			}
		}
		header.Del("Transfer-Encoding")
		header.Del("Trailer")
		resp.TransferEncoding = []string{"chunked"}
		resp.ContentLength = -1
		return resp, nil
	}
	if req != nil && (req.Method == http.MethodHead || code == http.StatusNoContent || code == http.StatusNotModified) {
		resp.ContentLength = 0
		return resp, nil
	}
	if rawLength, ok, err := nativeHTTP1ContentLength(header); err != nil {
		return nil, err
	} else if ok {
		length, err := strconv.ParseInt(rawLength, 10, 64)
		if err != nil || length < 0 {
			return nil, fmt.Errorf("invalid upstream Content-Length %q", rawLength)
		}
		resp.ContentLength = length
	} else {
		resp.ContentLength = -1
	}
	return resp, nil
}

func nativeHTTP1ContentLength(header http.Header) (string, bool, error) {
	values := header.Values("Content-Length")
	if len(values) == 0 {
		return "", false, nil
	}
	var selected string
	for _, raw := range values {
		for _, part := range strings.Split(raw, ",") {
			value := strings.TrimSpace(part)
			if value == "" {
				return "", false, fmt.Errorf("invalid upstream Content-Length %q", raw)
			}
			if selected == "" {
				selected = value
				continue
			}
			if value != selected {
				return "", false, fmt.Errorf("conflicting upstream Content-Length values")
			}
		}
	}
	return selected, true, nil
}

func nativeHTTP1ResponseWantsClose(header http.Header, major int, minor int) bool {
	if proxyHeaderValuesContainToken(header.Values("Connection"), "close") {
		return true
	}
	if major < 1 || (major == 1 && minor == 0) {
		return !proxyHeaderValuesContainToken(header.Values("Connection"), "keep-alive")
	}
	return false
}

func nativeHTTP1ParseStatusLine(line string) (int, int, int, string, error) {
	return nativeHTTP1ParseStatusLineBytes([]byte(line))
}

func nativeHTTP1ParseStatusLineBytes(line []byte) (int, int, int, string, error) {
	raw, err := nativeHTTP1TrimCRLFLineBytes(line)
	if err != nil {
		return 0, 0, 0, "", err
	}
	if !bytes.HasPrefix(raw, []byte("HTTP/")) {
		return 0, 0, 0, "", fmt.Errorf("invalid upstream status line %q", string(raw))
	}
	firstSpace := bytes.IndexByte(raw, ' ')
	if firstSpace <= len("HTTP/") || firstSpace == len(raw)-1 {
		return 0, 0, 0, "", fmt.Errorf("invalid upstream status line %q", string(raw))
	}
	version := raw[len("HTTP/"):firstSpace]
	dot := bytes.IndexByte(version, '.')
	if dot <= 0 || dot == len(version)-1 {
		return 0, 0, 0, "", fmt.Errorf("invalid upstream HTTP version %q", string(version))
	}
	major, ok := nativeHTTP1ParseSmallDecimal(version[:dot])
	if !ok {
		return 0, 0, 0, "", fmt.Errorf("invalid upstream HTTP major version %q", string(version[:dot]))
	}
	minor, ok := nativeHTTP1ParseSmallDecimal(version[dot+1:])
	if !ok {
		return 0, 0, 0, "", fmt.Errorf("invalid upstream HTTP minor version %q", string(version[dot+1:]))
	}
	if major != 1 || (minor != 0 && minor != 1) {
		return 0, 0, 0, "", fmt.Errorf("unsupported upstream HTTP version %d.%d", major, minor)
	}
	codeStart := firstSpace + 1
	secondSpaceRel := bytes.IndexByte(raw[codeStart:], ' ')
	codeEnd := len(raw)
	if secondSpaceRel >= 0 {
		codeEnd = codeStart + secondSpaceRel
	}
	code, ok := nativeHTTP1ParseSmallDecimal(raw[codeStart:codeEnd])
	if !ok || code < 100 || code > 999 {
		return 0, 0, 0, "", fmt.Errorf("invalid upstream status code %q", string(raw[codeStart:codeEnd]))
	}
	statusText := http.StatusText(code)
	if codeEnd < len(raw) {
		reason := bytes.TrimSpace(raw[codeEnd+1:])
		if statusText == "" || !nativeHTTP1BytesEqualString(reason, statusText) {
			statusText = string(reason)
		}
	}
	return major, minor, code, statusText, nil
}

func nativeHTTP1BytesEqualString(raw []byte, s string) bool {
	if len(raw) != len(s) {
		return false
	}
	for i, c := range raw {
		if c != s[i] {
			return false
		}
	}
	return true
}

func nativeHTTP1ParseSmallDecimal(raw []byte) (int, bool) {
	if len(raw) == 0 {
		return 0, false
	}
	n := 0
	for _, c := range raw {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, true
}

func nativeHTTP1ResponseBody(t *nativeHTTP1Transport, resp *http.Response, pc *nativeHTTP1PooledConn, stopContextWatch func() bool) *nativeHTTP1Body {
	if resp == nil || resp.Request == nil || resp.Request.Method == http.MethodHead || resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified {
		return &nativeHTTP1Body{
			reader:           bytes.NewReader(nil),
			transport:        t,
			pc:               pc,
			stopContextWatch: stopContextWatch,
			reusable:         nativeHTTP1CanReuseResponse(resp),
			exhausted:        true,
		}
	}
	if len(resp.TransferEncoding) > 0 && resp.TransferEncoding[0] == "chunked" {
		return &nativeHTTP1Body{reader: &nativeHTTP1ChunkedReader{br: pc.br, trailer: resp.Trailer}, transport: t, pc: pc, stopContextWatch: stopContextWatch, reusable: nativeHTTP1CanReuseResponse(resp)}
	}
	if resp.ContentLength >= 0 {
		return &nativeHTTP1Body{
			reader:           &nativeHTTP1ContentLengthReader{br: pc.br, remaining: resp.ContentLength},
			transport:        t,
			pc:               pc,
			stopContextWatch: stopContextWatch,
			reusable:         nativeHTTP1CanReuseResponse(resp),
			exhausted:        resp.ContentLength == 0,
		}
	}
	return &nativeHTTP1Body{reader: pc.br, transport: t, pc: pc, stopContextWatch: stopContextWatch}
}

func nativeHTTP1CanReuseResponse(resp *http.Response) bool {
	if resp == nil || resp.Request == nil {
		return false
	}
	if resp.Close || resp.Request.Close {
		return false
	}
	if resp.ProtoMajor != 1 || resp.ProtoMinor < 1 {
		return false
	}
	if resp.StatusCode == http.StatusSwitchingProtocols {
		return false
	}
	if resp.Request.Method == http.MethodHead || resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified {
		return true
	}
	return resp.ContentLength >= 0 || (len(resp.TransferEncoding) == 1 && resp.TransferEncoding[0] == "chunked")
}

type nativeHTTP1Body struct {
	upload           *nativeHTTP1Upload
	reader           io.Reader
	transport        *nativeHTTP1Transport
	pc               *nativeHTTP1PooledConn
	stopContextWatch func() bool
	reusable         bool
	exhausted        bool
	once             sync.Once
}

func (b *nativeHTTP1Body) Read(p []byte) (int, error) {
	if b == nil || b.reader == nil {
		return 0, io.EOF
	}
	n, err := b.reader.Read(p)
	if err == io.EOF {
		b.exhausted = true
		b.release()
	}
	return n, err
}

func (b *nativeHTTP1Body) Close() error {
	if b == nil {
		return nil
	}
	b.release()
	return nil
}

func (b *nativeHTTP1Body) release() {
	b.once.Do(func() {
		reusable := b.reusable && b.exhausted
		if reusable && b.upload != nil {
			reusable = b.upload.sent(b.pc.conn)
		}
		if b.stopContextWatch != nil && !b.stopContextWatch() {
			reusable = false
		}
		if b.transport != nil {
			b.transport.releaseConn(b.pc, reusable)
		}
		if b.upload != nil && !reusable {
			b.upload.closeBody()
		}
	})
}

type nativeHTTP1UpgradeBody struct {
	transport        *nativeHTTP1Transport
	pc               *nativeHTTP1PooledConn
	br               *bufio.Reader
	stopContextWatch func() bool
	once             sync.Once
}

func (b *nativeHTTP1UpgradeBody) Read(p []byte) (int, error) {
	if b == nil || b.pc == nil || b.pc.conn == nil {
		return 0, io.EOF
	}
	if b.br != nil && b.br.Buffered() > 0 {
		return b.br.Read(p)
	}
	return b.pc.conn.Read(p)
}

func (b *nativeHTTP1UpgradeBody) Write(p []byte) (int, error) {
	if b == nil || b.pc == nil || b.pc.conn == nil {
		return 0, io.ErrClosedPipe
	}
	return b.pc.conn.Write(p)
}

func (b *nativeHTTP1UpgradeBody) Close() error {
	if b == nil {
		return nil
	}
	b.once.Do(func() {
		if b.stopContextWatch != nil {
			b.stopContextWatch()
		}
		if b.transport != nil {
			b.transport.releaseConn(b.pc, false)
		}
	})
	return nil
}

// nativeHTTP1IdleConnClosedByPeer reports whether the upstream closed, reset
// or wrote to an idle pooled connection since it was released. It peeks one
// byte without blocking and without consuming it (the idiom of
// go-sql-driver/mysql connCheck). A deadline in the past does not work: the
// runtime fails the read before it asks the socket. Nothing may read an idle
// pooled connection: the raw read would wait for that reader while the caller
// holds the pool lock.
func nativeHTTP1IdleConnClosedByPeer(conn net.Conn) bool {
	for {
		inner, ok := conn.(interface{ NetConn() net.Conn })
		if !ok {
			break
		}
		conn = inner.NetConn()
	}
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return false
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return true
	}
	closed := false
	if err := raw.Read(func(fd uintptr) bool {
		var buf [1]byte
		n, _, rerr := syscall.Recvfrom(int(fd), buf[:], syscall.MSG_PEEK)
		switch {
		case n == 0 && rerr == nil, n > 0:
			closed = true
		case rerr == syscall.EAGAIN || rerr == syscall.EWOULDBLOCK:
		default:
			closed = true
		}
		return true
	}); err != nil {
		return true
	}
	return closed
}
