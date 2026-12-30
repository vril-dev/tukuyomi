package handler

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"tukuyomi/internal/proxybuffer"

	"golang.org/x/net/http/httpguts"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

const (
	nativeHTTP2InitialWindowSize    int64  = 65535
	nativeHTTP2DefaultMaxFrameSize  uint32 = 16384
	nativeHTTP2MaxFrameSizeLimit    uint32 = 1<<24 - 1
	nativeHTTP2DefaultMaxConcurrent uint32 = 100
	nativeHTTP2LocalMaxConcurrent   uint32 = 256
	nativeHTTP2MaxHeaderListBytes   uint32 = 1 << 20
	nativeHTTP2WriteQueueBuffer            = 128
	nativeHTTP2DefaultSettingsWait         = 5 * time.Second
	nativeHTTP2PingWait                    = 5 * time.Second
	nativeHTTP2RapidResetWindow            = 1 * time.Second
	nativeHTTP2RapidResetLimit             = 64
	nativeHTTP2MaxGoAwayDebugBytes         = 1024
	// A request is sent again as often as golang.org/x/net/http2 does, up to
	// seven times, and with a pause that doubles in the same way: the first retry
	// at once, later ones after 10 ms, 20 ms, 40 ms and so on. x/net starts with
	// 1 s. That adds up to a minute with an upstream that refuses everything, in
	// which the Gateway could have tried another upstream or answered 502.
	nativeHTTP2MaxRetries = 7
	nativeHTTP2RetryWait  = 10 * time.Millisecond
)

var (
	errNativeHTTP2UseHTTP1Fallback = errors.New("native http2 requires explicit http1 fallback")
	errNativeHTTP2StreamClosed     = errors.New("native http2 stream is closed")
)

type nativeHTTP2Mode int

const (
	nativeHTTP2ModeALPN nativeHTTP2Mode = iota
	nativeHTTP2ModePriorKnowledge
)

type nativeHTTP2Transport struct {
	cfg        ProxyRulesConfig
	profile    proxyTransportProfile
	mode       nativeHTTP2Mode
	tlsConfig  *tls.Config
	fallbackH1 *nativeHTTP1Transport
	dialer     net.Dialer
	headerWait time.Duration
	tlsWait    time.Duration
	idleWait   time.Duration
	pingWait   time.Duration
	retryWait  time.Duration
	maxConns   int

	mu       sync.Mutex
	sessions map[nativeHTTP2ConnKey][]*nativeHTTP2Session
	next     uint // where the next request that is sent again starts to look for a session
	active   map[nativeHTTP2ConnKey]int
	waiters  map[nativeHTTP2ConnKey][]chan struct{}
	closed   bool

	// closeIdle is set by CloseIdleConnections, as in net/http: a session that
	// has requests then is closed when the last one ends. Unlike net/http, a
	// new request does not clear it, because the Gateway calls
	// CloseIdleConnections only on a transport that it stops using.
	closeIdle atomic.Bool
}

type nativeHTTP2ConnKey struct {
	scheme     string
	address    string
	serverName string
	mode       nativeHTTP2Mode
}

func buildProxyNativeHTTP2Transport(cfg ProxyRulesConfig, profile proxyTransportProfile, mode string) (*nativeHTTP2Transport, error) {
	tlsCfg, err := buildProxyTLSClientConfigForProfile(profile.TLS)
	if err != nil {
		return nil, err
	}
	h2Mode := nativeHTTP2ModeALPN
	var fallback *nativeHTTP1Transport
	if normalizeProxyHTTP2Mode(mode) == proxyHTTP2ModeH2C {
		h2Mode = nativeHTTP2ModePriorKnowledge
	} else {
		fallback, err = buildProxyNativeHTTP1Transport(cfg, profile)
		if err != nil {
			return nil, err
		}
	}
	return &nativeHTTP2Transport{
		cfg:        cfg,
		profile:    profile,
		mode:       h2Mode,
		tlsConfig:  tlsCfg,
		fallbackH1: fallback,
		dialer: net.Dialer{
			Timeout:   time.Duration(cfg.DialTimeout) * time.Second,
			KeepAlive: proxyUpstreamKeepAliveDuration(cfg),
		},
		headerWait: time.Duration(cfg.ResponseHeaderTimeout) * time.Second,
		tlsWait:    5 * time.Second,
		idleWait:   time.Duration(cfg.IdleConnTimeout) * time.Second,
		pingWait:   nativeHTTP2PingWait,
		retryWait:  nativeHTTP2RetryWait,
		maxConns:   cfg.MaxConnsPerHost,
		sessions:   make(map[nativeHTTP2ConnKey][]*nativeHTTP2Session),
		active:     make(map[nativeHTTP2ConnKey]int),
		waiters:    make(map[nativeHTTP2ConnKey][]chan struct{}),
	}, nil
}

func (t *nativeHTTP2Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t == nil {
		return nil, fmt.Errorf("native http2 transport is nil")
	}
	if req == nil || req.URL == nil {
		return nil, fmt.Errorf("request URL is required")
	}
	if proxyUpgradeType(req.Header) != "" {
		if t.fallbackH1 != nil {
			return t.fallbackH1.RoundTrip(req)
		}
		return nil, nativeRequestBuildError{Err: fmt.Errorf("native http2 transport does not support HTTP/1.1 Upgrade for h2c upstreams")}
	}
	scheme := strings.ToLower(strings.TrimSpace(req.URL.Scheme))
	switch t.mode {
	case nativeHTTP2ModePriorKnowledge:
		if scheme != "http" {
			return nil, fmt.Errorf("native h2c transport requires http upstream, got %q", req.URL.Scheme)
		}
	case nativeHTTP2ModeALPN:
		if scheme != "https" {
			if t.fallbackH1 != nil {
				return t.fallbackH1.RoundTrip(req)
			}
			return nil, fmt.Errorf("native http2 ALPN transport requires https upstream, got %q", req.URL.Scheme)
		}
	default:
		return nil, fmt.Errorf("unknown native http2 mode")
	}
	address, err := proxyDialAddress(req.URL)
	if err != nil {
		return nil, err
	}
	key := nativeHTTP2ConnKey{
		scheme:     scheme,
		address:    address,
		serverName: nativeHTTP1ServerName(t.tlsConfig, req.URL.Hostname()),
		mode:       t.mode,
	}
	maybeProcessedRetried := false
	for attempt := 0; ; attempt++ {
		st, err := t.acquireStream(req.Context(), key, req.URL.Hostname(), req, attempt > 0)
		if errors.Is(err, errNativeHTTP2UseHTTP1Fallback) && t.fallbackH1 != nil {
			return t.fallbackH1.RoundTrip(req)
		}
		if err != nil {
			return nil, err
		}
		resp, err := st.session.roundTrip(req, st)
		if err == nil || req.Context().Err() != nil || attempt >= nativeHTTP2MaxRetries {
			return resp, err
		}
		switch {
		case nativeHTTP2RequestUnprocessed(err):
		case !maybeProcessedRetried && nativeHTTP2RequestMayBeSentAgain(req, st, err):
			// The connection ended, perhaps before the upstream read the
			// request: once, as net/http does.
			maybeProcessedRetried = true
		default:
			return resp, err
		}
		again := nativeHTTP2RequestAgain(req)
		if again == nil {
			return nil, err
		}
		if pause := nativeHTTP2RetryPause(t.retryWait, attempt); pause > 0 {
			timer := time.NewTimer(pause)
			select {
			case <-timer.C:
			case <-req.Context().Done():
				timer.Stop()
				return nil, req.Context().Err()
			}
		}
		req = again
	}
}

// nativeHTTP2RetryPause is the pause before the retry that follows the failed
// attempt, as in the retry loop of golang.org/x/net/http2: none after the first
// attempt, then wait, 2*wait, 4*wait and so on, plus up to 10 %.
func nativeHTTP2RetryPause(wait time.Duration, attempt int) time.Duration {
	if attempt == 0 {
		return 0
	}
	backoff := float64(uint(1) << uint(attempt-1))
	backoff += backoff * (0.1 * rand.Float64())
	return time.Duration(float64(wait) * backoff)
}

// nativeHTTP2RequestUnprocessed reports whether the upstream said that it did
// not process the request, which makes any method safe to send again (RFC 9113
// section 8.7). Upstreams do this when they retire a connection.
func nativeHTTP2RequestUnprocessed(err error) bool {
	var streamErr nativeHTTP2StreamError
	return errors.As(err, &streamErr) && (streamErr.Unprocessed || streamErr.Code == http2.ErrCodeRefusedStream)
}

// nativeHTTP2RequestMayBeSentAgain reports whether req, which failed on st
// with err, may be sent again although the upstream may have processed it. It
// follows persistConn.shouldRetryRequest of net/http: the connection was used
// before (an earlier stream, as isReused), it ended without any byte of the
// response, 1xx included, and the request has no body and a method that does
// not change anything or that the client marked as idempotent (isReplayable).
func nativeHTTP2RequestMayBeSentAgain(req *http.Request, st *nativeHTTP2Stream, err error) bool {
	return st.id > 1 && !st.responseBytesSeen() && nativeHTTP1RetryableConnError(err) &&
		!nativeHTTP2RequestHasBody(req) && nativeHTTP1RequestReplayable(req)
}

// nativeHTTP2RequestAgain returns req for another attempt, or nil when its
// body may have been read and cannot be read again.
func nativeHTTP2RequestAgain(req *http.Request) *http.Request {
	again := new(http.Request)
	*again = *req
	switch {
	case !nativeHTTP2RequestHasBody(req):
	case req.GetBody != nil:
		body, err := req.GetBody()
		if err != nil {
			return nil
		}
		again.Body = body
	case proxyRequestKnownBodyless(req):
		again.Body = http.NoBody
	default:
		return nil
	}
	return again
}

func (t *nativeHTTP2Transport) CloseIdleConnections() {
	if t == nil {
		return
	}
	// Set before the idle sessions are collected: a session that becomes idle
	// after that closes itself.
	t.closeIdle.Store(true)
	var sessions []*nativeHTTP2Session
	t.mu.Lock()
	for _, list := range t.sessions {
		sessions = append(sessions, list...)
	}
	t.mu.Unlock()
	if t.fallbackH1 != nil {
		t.fallbackH1.CloseIdleConnections()
	}
	for _, s := range sessions {
		s.closeIfIdle()
	}
}

func (t *nativeHTTP2Transport) acquireStream(ctx context.Context, key nativeHTTP2ConnKey, hostname string, req *http.Request, again bool) (*nativeHTTP2Stream, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	for {
		for _, s := range t.snapshotSessions(key, again) {
			st, ok, err := s.openStream(ctx, req)
			if err != nil {
				return nil, err
			}
			if ok {
				return st, nil
			}
		}
		waiter, canDial, err := t.reserveSessionOrWait(ctx, key)
		if err != nil {
			return nil, err
		}
		if canDial {
			s, err := t.openSession(ctx, key, hostname)
			if err != nil {
				t.releaseSessionSlot(key)
				return nil, err
			}
			st, err := t.openFirstStream(ctx, s, req)
			if st == nil && err == nil {
				continue
			}
			return st, err
		}
		if waiter == nil {
			continue
		}
		select {
		case <-ctx.Done():
		case <-waiter:
		}
		if err := ctx.Err(); err != nil {
			t.removeSessionWaiter(key, waiter)
			return nil, err
		}
	}
}

// snapshotSessions returns the sessions of key in the order in which a request
// tries them: the oldest first. A request that is sent again starts one session
// after the one that the previous such request started with. Requests that
// were refused by the oldest session then do not all go to the next oldest one,
// which an upstream with a limit on the requests of a connection closes next.
func (t *nativeHTTP2Transport) snapshotSessions(key nativeHTTP2ConnKey, again bool) []*nativeHTTP2Session {
	t.mu.Lock()
	defer t.mu.Unlock()
	list := t.sessions[key]
	out := make([]*nativeHTTP2Session, len(list))
	start := 0
	if again && len(list) > 0 {
		start = int(t.next % uint(len(list)))
		t.next++
	}
	n := copy(out, list[start:])
	copy(out[n:], list[:start])
	return out
}

func (t *nativeHTTP2Transport) reserveSessionOrWait(ctx context.Context, key nativeHTTP2ConnKey) (chan struct{}, bool, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, false, fmt.Errorf("native http2 transport is closed")
	}
	if t.maxConns <= 0 || t.active[key] < t.maxConns {
		t.active[key]++
		return nil, true, nil
	}
	// A stream may have become available since snapshotSessions.
	for _, s := range t.sessions[key] {
		s.mu.Lock()
		available := s.canOpenStreamLocked()
		s.mu.Unlock()
		if available {
			return nil, false, nil
		}
	}
	waiter := make(chan struct{})
	t.waiters[key] = append(t.waiters[key], waiter)
	return waiter, false, nil
}

func (t *nativeHTTP2Transport) releaseSessionSlot(key nativeHTTP2ConnKey) {
	t.mu.Lock()
	t.active[key]--
	if t.active[key] <= 0 {
		delete(t.active, key)
	}
	t.signalWaiterLocked(key)
	t.mu.Unlock()
}

func (t *nativeHTTP2Transport) removeSessionWaiter(key nativeHTTP2ConnKey, waiter chan struct{}) {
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

func (t *nativeHTTP2Transport) openFirstStream(ctx context.Context, s *nativeHTTP2Session, req *http.Request) (*nativeHTTP2Stream, error) {
	// The upstream may allow just one stream. Reserve it before sharing the session.
	st, ok, err := s.openStream(ctx, req)
	if !ok && err == nil {
		if s.isClosed() {
			t.releaseSessionSlot(s.key)
			return nil, nil
		}
		err = fmt.Errorf("native http2 new session has no stream capacity")
		s.closeWithError(err)
		t.releaseSessionSlot(s.key)
		return nil, err
	}
	// A rejected request can leave a usable session. Once HEADERS are
	// queued, even a closed session may already have answered st.
	if !t.addSession(s.key, s) {
		s.closeWithError(fmt.Errorf("native http2 drained session close"))
		t.releaseSessionSlot(s.key)
	}
	return st, err
}

func (t *nativeHTTP2Transport) addSession(key nativeHTTP2ConnKey, s *nativeHTTP2Session) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.activeStreams == 0 && (!s.reusable || t.closeIdle.Load()) {
		return false
	}
	s.registered = true
	t.sessions[key] = append(t.sessions[key], s)
	if s.activeStreams == 0 {
		s.startIdleTimerLocked()
	}
	if s.canOpenStreamLocked() {
		t.signalAllWaitersLocked(key)
	}
	return true
}

func (t *nativeHTTP2Transport) removeSession(s *nativeHTTP2Session) {
	if t == nil || s == nil {
		return
	}
	t.mu.Lock()
	list := t.sessions[s.key]
	for i, candidate := range list {
		if candidate == s {
			copy(list[i:], list[i+1:])
			list = list[:len(list)-1]
			break
		}
	}
	if len(list) == 0 {
		delete(t.sessions, s.key)
	} else {
		t.sessions[s.key] = list
	}
	t.active[s.key]--
	if t.active[s.key] <= 0 {
		delete(t.active, s.key)
	}
	t.signalWaiterLocked(s.key)
	t.mu.Unlock()
}

func (t *nativeHTTP2Transport) signalWaiter(key nativeHTTP2ConnKey) {
	t.mu.Lock()
	t.signalWaiterLocked(key)
	t.mu.Unlock()
}

func (t *nativeHTTP2Transport) signalAllWaitersLocked(key nativeHTTP2ConnKey) {
	for _, waiter := range t.waiters[key] {
		close(waiter)
	}
	delete(t.waiters, key)
}

func (t *nativeHTTP2Transport) signalWaiterLocked(key nativeHTTP2ConnKey) {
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

func (t *nativeHTTP2Transport) openSession(ctx context.Context, key nativeHTTP2ConnKey, hostname string) (*nativeHTTP2Session, error) {
	conn, err := t.dialSessionConn(ctx, key, hostname)
	if err != nil {
		return nil, err
	}
	s := newNativeHTTP2Session(t, key, conn)
	if err := s.start(ctx); err != nil {
		s.closeWithError(err)
		return nil, err
	}
	return s, nil
}

func (t *nativeHTTP2Transport) dialSessionConn(ctx context.Context, key nativeHTTP2ConnKey, hostname string) (net.Conn, error) {
	raw, err := t.dialer.DialContext(ctx, "tcp", key.address)
	if err != nil {
		return nil, err
	}
	if t.mode == nativeHTTP2ModePriorKnowledge {
		return raw, nil
	}
	cfg := &tls.Config{ServerName: hostname, NextProtos: []string{"h2", "http/1.1"}}
	if t.tlsConfig != nil {
		cfg = t.tlsConfig.Clone()
		if cfg.ServerName == "" {
			cfg.ServerName = hostname
		}
		cfg.NextProtos = []string{"h2", "http/1.1"}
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
	if proto := conn.ConnectionState().NegotiatedProtocol; proto != "h2" {
		_ = conn.Close()
		return nil, errNativeHTTP2UseHTTP1Fallback
	}
	return conn, nil
}

type nativeHTTP2Session struct {
	transport *nativeHTTP2Transport
	key       nativeHTTP2ConnKey
	conn      net.Conn
	readFr    *http2.Framer
	writeFr   *http2.Framer
	writeCh   chan nativeHTTP2Write
	closeCh   chan struct{}
	done      chan struct{}
	wg        sync.WaitGroup

	closeOnce sync.Once
	// openSem is held from taking a stream ID to queueing its HEADERS:
	// the IDs must reach the upstream in increasing order.
	openSem  chan struct{}
	hpackMu  sync.Mutex
	hpackBuf bytes.Buffer
	hpackEnc *hpack.Encoder

	settingsOnce sync.Once
	settingsCh   chan struct{}
	ackOnce      sync.Once
	ackCh        chan struct{}
	pingAckCh    chan [8]byte
	probeCh      chan struct{}

	mu                  sync.Mutex
	streams             map[uint32]*nativeHTTP2Stream
	nextStreamID        uint32
	activeStreams       uint32
	remoteMaxStreams    uint32
	remoteMaxFrameSize  uint32
	remoteMaxHeaderList uint32
	remoteInitialWindow int64
	connSendWindow      int64
	reusable            bool
	closed              bool
	lastErr             error
	sawGoAway           bool
	lastGoAwayID        uint32
	lastGoAwayCode      http2.ErrCode
	windowNotify        chan struct{}
	registered          bool
	idleTimer           *time.Timer
	rstWindowStart      time.Time
	rstWindowCount      int
}

type nativeHTTP2Write struct {
	fn   func(*http2.Framer) error
	done chan error
}

func newNativeHTTP2Session(t *nativeHTTP2Transport, key nativeHTTP2ConnKey, conn net.Conn) *nativeHTTP2Session {
	readFr := http2.NewFramer(io.Discard, conn)
	readFr.ReadMetaHeaders = hpack.NewDecoder(nativeHTTP2MaxHeaderListBytes, nil)
	readFr.MaxHeaderListSize = nativeHTTP2MaxHeaderListBytes
	readFr.SetMaxReadFrameSize(nativeHTTP2MaxFrameSizeLimit)

	s := &nativeHTTP2Session{
		transport:           t,
		key:                 key,
		conn:                conn,
		readFr:              readFr,
		writeFr:             http2.NewFramer(conn, bytes.NewReader(nil)),
		writeCh:             make(chan nativeHTTP2Write, nativeHTTP2WriteQueueBuffer),
		closeCh:             make(chan struct{}),
		done:                make(chan struct{}),
		settingsCh:          make(chan struct{}),
		ackCh:               make(chan struct{}),
		pingAckCh:           make(chan [8]byte, 1),
		probeCh:             make(chan struct{}, 1),
		openSem:             make(chan struct{}, 1),
		streams:             make(map[uint32]*nativeHTTP2Stream),
		nextStreamID:        1,
		remoteMaxStreams:    nativeHTTP2DefaultMaxConcurrent,
		remoteMaxFrameSize:  nativeHTTP2DefaultMaxFrameSize,
		remoteInitialWindow: nativeHTTP2InitialWindowSize,
		connSendWindow:      nativeHTTP2InitialWindowSize,
		reusable:            true,
		windowNotify:        make(chan struct{}),
	}
	s.hpackEnc = hpack.NewEncoder(&s.hpackBuf)
	s.hpackEnc.SetMaxDynamicTableSizeLimit(4096)
	return s
}

func (s *nativeHTTP2Session) start(ctx context.Context) error {
	// Queue the preface before the reader runs: it acknowledges the SETTINGS
	// of the upstream, which can arrive first, and the upstream closes a
	// connection that does not begin with the preface.
	written, err := s.queueFrame(ctx, func(fr *http2.Framer) error {
		if _, err := io.WriteString(s.conn, http2.ClientPreface); err != nil {
			return err
		}
		return fr.WriteSettings(
			http2.Setting{ID: http2.SettingEnablePush, Val: 0},
			http2.Setting{ID: http2.SettingMaxConcurrentStreams, Val: nativeHTTP2LocalMaxConcurrent},
			http2.Setting{ID: http2.SettingInitialWindowSize, Val: uint32(nativeHTTP2InitialWindowSize)},
			http2.Setting{ID: http2.SettingMaxFrameSize, Val: nativeHTTP2DefaultMaxFrameSize},
			http2.Setting{ID: http2.SettingMaxHeaderListSize, Val: nativeHTTP2MaxHeaderListBytes},
		)
	})
	if err != nil {
		return err
	}
	s.wg.Add(2)
	go s.writerLoop()
	go s.readerLoop()
	go func() {
		s.wg.Wait()
		close(s.done)
	}()
	if err := s.waitFrame(ctx, written); err != nil {
		return err
	}
	wait := s.transport.headerWait
	if wait <= 0 {
		wait = nativeHTTP2DefaultSettingsWait
	}
	if err := s.waitStartupSignal(ctx, s.settingsCh, wait, "settings"); err != nil {
		return err
	}
	return s.waitStartupSignal(ctx, s.ackCh, wait, "settings ack")
}

func (s *nativeHTTP2Session) waitStartupSignal(ctx context.Context, ch <-chan struct{}, wait time.Duration, name string) error {
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ch:
		return nil
	case <-timer.C:
		return fmt.Errorf("native http2 upstream %s timeout", name)
	case <-ctx.Done():
		return ctx.Err()
	case <-s.done:
		return s.error()
	}
}

func (s *nativeHTTP2Session) writerLoop() {
	defer s.wg.Done()
	for {
		select {
		case <-s.closeCh:
			return
		case req := <-s.writeCh:
			if req.fn == nil {
				if req.done != nil {
					req.done <- nil
				}
				continue
			}
			err := req.fn(s.writeFr)
			if req.done != nil {
				req.done <- err
			}
			if err != nil {
				s.closeWithError(err)
				return
			}
		}
	}
}

func (s *nativeHTTP2Session) readerLoop() {
	defer s.wg.Done()
	go s.keepAliveLoop(s.transport.idleWait)
	for {
		s.applyReadDeadline()
		frame, err := s.readFr.ReadFrame()
		if err != nil {
			if !s.isClosed() {
				s.closeWithError(err)
			}
			return
		}
		if err := s.handleFrame(frame); err != nil {
			s.writeFrameBestEffort(func(fr *http2.Framer) error {
				return fr.WriteGoAway(0, http2.ErrCodeProtocol, []byte(err.Error()))
			})
			s.closeWithError(err)
			return
		}
	}
}

// keepAliveLoop checks that the upstream still answers: every interval, if
// there is one, and when a response timed out.
func (s *nativeHTTP2Session) keepAliveLoop(interval time.Duration) {
	var tick <-chan time.Time
	if interval > 0 {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		tick = ticker.C
	}
	for {
		select {
		case <-s.done:
			return
		case <-tick:
		case <-s.probeCh:
		}
		var payload [8]byte
		binaryTime := uint64(time.Now().UnixNano())
		for i := 7; i >= 0; i-- {
			payload[i] = byte(binaryTime)
			binaryTime >>= 8
		}
		if err := s.writeFrame(context.Background(), func(fr *http2.Framer) error {
			return fr.WritePing(false, payload)
		}); err != nil {
			s.closeWithError(err)
			return
		}
		timer := time.NewTimer(s.pingAckWait())
		select {
		case got := <-s.pingAckCh:
			timer.Stop()
			if got != payload {
				s.closeWithError(fmt.Errorf("native http2 ping ack payload mismatch"))
				return
			}
		case <-timer.C:
			s.closeWithError(fmt.Errorf("native http2 ping ack timeout"))
			return
		case <-s.done:
			timer.Stop()
			return
		}
	}
}

func (s *nativeHTTP2Session) handleFrame(frame http2.Frame) error {
	if frame.Header().Length > nativeHTTP2DefaultMaxFrameSize {
		return fmt.Errorf("native http2 upstream frame length %d exceeds local max %d", frame.Header().Length, nativeHTTP2DefaultMaxFrameSize)
	}
	switch f := frame.(type) {
	case *http2.SettingsFrame:
		return s.handleSettings(f)
	case *http2.PingFrame:
		if f.IsAck() {
			select {
			case s.pingAckCh <- f.Data:
			default:
			}
			return nil
		}
		data := f.Data
		return s.writeFrame(context.Background(), func(fr *http2.Framer) error {
			return fr.WritePing(true, data)
		})
	case *http2.GoAwayFrame:
		return s.handleGoAway(f)
	case *http2.WindowUpdateFrame:
		return s.handleWindowUpdate(f)
	case *http2.MetaHeadersFrame:
		return s.handleMetaHeaders(f)
	case *http2.DataFrame:
		return s.handleData(f)
	case *http2.RSTStreamFrame:
		st := s.stream(f.StreamID)
		if st == nil {
			// Already finished here; the reset crossed it.
			return nil
		}
		// An upstream that answered without reading the whole request sends
		// NO_ERROR after its complete response (RFC 9113 section 8.1), and
		// one that does not take a request now sends REFUSED_STREAM (section
		// 8.7). The Gateway sends a refused request again, so counting those
		// would close the connection on the requests that are in progress.
		// Once the response has begun, a refusal is not one: the request is
		// not sent again and the reset counts.
		refused := f.ErrCode == http2.ErrCodeRefusedStream && !st.responseStarted()
		if !st.remoteClosedSeen() && !refused {
			if err := s.recordInboundRSTStream(time.Now()); err != nil {
				return err
			}
		}
		s.releaseStream(st, nativeHTTP2StreamError{StreamID: f.StreamID, Code: f.ErrCode})
		return nil
	case *http2.PushPromiseFrame:
		return fmt.Errorf("native http2 upstream sent forbidden PUSH_PROMISE")
	default:
		return nil
	}
}

func (s *nativeHTTP2Session) handleSettings(f *http2.SettingsFrame) error {
	if f.IsAck() {
		s.ackOnce.Do(func() { close(s.ackCh) })
		return nil
	}
	if f.HasDuplicates() {
		return fmt.Errorf("native http2 upstream sent duplicate SETTINGS")
	}
	var initialDelta int64
	var headerTableSize *uint32
	var closeAfterAck, wakeWaiters bool
	if err := f.ForeachSetting(func(setting http2.Setting) error {
		if err := setting.Valid(); err != nil {
			return err
		}
		switch setting.ID {
		case http2.SettingMaxConcurrentStreams:
			s.mu.Lock()
			wakeWaiters = s.registered && s.reusable && setting.Val > s.remoteMaxStreams && setting.Val > s.activeStreams
			s.remoteMaxStreams = setting.Val
			if setting.Val == 0 {
				s.reusable = false
				closeAfterAck = s.registered && s.activeStreams == 0 && !s.closed
			}
			s.notifyWindowLocked()
			s.mu.Unlock()
		case http2.SettingInitialWindowSize:
			s.mu.Lock()
			initialDelta = int64(setting.Val) - s.remoteInitialWindow
			s.remoteInitialWindow = int64(setting.Val)
			for _, st := range s.streams {
				st.sendWindow += initialDelta
			}
			s.notifyWindowLocked()
			s.mu.Unlock()
		case http2.SettingMaxFrameSize:
			s.mu.Lock()
			s.remoteMaxFrameSize = setting.Val
			s.mu.Unlock()
		case http2.SettingMaxHeaderListSize:
			s.mu.Lock()
			s.remoteMaxHeaderList = setting.Val
			s.mu.Unlock()
		case http2.SettingHeaderTableSize:
			v := setting.Val
			headerTableSize = &v
		}
		return nil
	}); err != nil {
		return err
	}
	if headerTableSize != nil {
		s.hpackMu.Lock()
		s.hpackEnc.SetMaxDynamicTableSizeLimit(*headerTableSize)
		s.hpackEnc.SetMaxDynamicTableSize(*headerTableSize)
		s.hpackMu.Unlock()
	}
	if err := s.writeFrame(context.Background(), func(fr *http2.Framer) error {
		return fr.WriteSettingsAck()
	}); err != nil {
		return err
	}
	s.settingsOnce.Do(func() { close(s.settingsCh) })
	if closeAfterAck {
		s.closeWithError(fmt.Errorf("native http2 upstream disabled concurrent streams"))
	} else if wakeWaiters && s.transport != nil {
		s.transport.mu.Lock()
		s.transport.signalAllWaitersLocked(s.key)
		s.transport.mu.Unlock()
	}
	return nil
}

func (s *nativeHTTP2Session) handleGoAway(f *http2.GoAwayFrame) error {
	if debugLen := len(f.DebugData()); debugLen > nativeHTTP2MaxGoAwayDebugBytes {
		return fmt.Errorf("native http2 GOAWAY debug data length %d exceeds limit %d", debugLen, nativeHTTP2MaxGoAwayDebugBytes)
	}
	s.mu.Lock()
	if s.sawGoAway && f.LastStreamID > s.lastGoAwayID {
		prev := s.lastGoAwayID
		s.mu.Unlock()
		return fmt.Errorf("native http2 GOAWAY increased last_stream_id from %d to %d", prev, f.LastStreamID)
	}
	s.sawGoAway = true
	s.reusable = false
	s.lastGoAwayID = f.LastStreamID
	s.lastGoAwayCode = f.ErrCode
	var failed []*nativeHTTP2Stream
	for id, st := range s.streams {
		if id > f.LastStreamID {
			failed = append(failed, st)
		}
	}
	s.mu.Unlock()
	for _, st := range failed {
		// As x/net does, do not send the first request of a connection again
		// after an error: a new connection is not likely to be better.
		retry := st.id != 1 || f.ErrCode == http2.ErrCodeNo
		s.releaseStream(st, nativeHTTP2StreamError{StreamID: st.id, Code: f.ErrCode, Unprocessed: retry})
	}
	s.closeIfIdle()
	return nil
}

func (s *nativeHTTP2Session) handleWindowUpdate(f *http2.WindowUpdateFrame) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if f.StreamID == 0 {
		next := s.connSendWindow + int64(f.Increment)
		if next > 1<<31-1 {
			return fmt.Errorf("native http2 connection flow-control window overflow")
		}
		s.connSendWindow = next
		s.notifyWindowLocked()
		return nil
	}
	st := s.streams[f.StreamID]
	if st == nil {
		return nil
	}
	next := st.sendWindow + int64(f.Increment)
	if next > 1<<31-1 {
		return fmt.Errorf("native http2 stream %d flow-control window overflow", f.StreamID)
	}
	st.sendWindow = next
	s.notifyWindowLocked()
	return nil
}

func (s *nativeHTTP2Session) handleMetaHeaders(f *http2.MetaHeadersFrame) error {
	if f.Truncated {
		return fmt.Errorf("native http2 upstream response headers exceed limit")
	}
	if f.StreamID%2 == 0 {
		return fmt.Errorf("native http2 upstream HEADERS on even stream %d", f.StreamID)
	}
	st := s.stream(f.StreamID)
	if st == nil {
		if s.isUnopenedStream(f.StreamID) {
			return fmt.Errorf("native http2 upstream HEADERS on idle stream %d", f.StreamID)
		}
		// Sent before the upstream saw that this stream ended here.
		return nil
	}
	if !st.responseStarted() {
		resp, informational, err := nativeHTTP2DecodeResponseHeaders(f, st.req)
		if err != nil {
			s.releaseStream(st, err)
			s.resetStream(f.StreamID, http2.ErrCodeProtocol)
			return nil
		}
		if informational {
			st.markInformational()
			if trace := httptrace.ContextClientTrace(st.req.Context()); trace != nil && trace.Got1xxResponse != nil {
				if err := trace.Got1xxResponse(resp.StatusCode, textproto.MIMEHeader(resp.Header)); err != nil {
					s.releaseStream(st, err)
				}
			}
			return nil
		}
		st.markResponseStarted(resp)
		if f.StreamEnded() {
			if err := st.validateEndStream(); err != nil {
				s.releaseStream(st, err)
				s.resetStream(f.StreamID, http2.ErrCodeProtocol)
				return nil
			}
			st.markRemoteClosed()
			st.body.end(nil)
		}
		st.queueResponse(resp)
		return nil
	}
	if st.remoteClosedSeen() {
		s.releaseStream(st, fmt.Errorf("native http2 HEADERS after remote close on stream %d", f.StreamID))
		s.resetStream(f.StreamID, http2.ErrCodeProtocol)
		return nil
	}
	if st.trailersObserved() {
		s.releaseStream(st, fmt.Errorf("native http2 HEADERS after trailers on stream %d", f.StreamID))
		s.resetStream(f.StreamID, http2.ErrCodeProtocol)
		return nil
	}
	if !f.StreamEnded() {
		s.releaseStream(st, fmt.Errorf("native http2 trailing HEADERS without END_STREAM on stream %d", f.StreamID))
		s.resetStream(f.StreamID, http2.ErrCodeProtocol)
		return nil
	}
	trailer, err := nativeHTTP2DecodeTrailers(f)
	if err != nil {
		s.releaseStream(st, err)
		s.resetStream(f.StreamID, http2.ErrCodeProtocol)
		return nil
	}
	if err := st.markTrailers(trailer); err != nil {
		s.releaseStream(st, err)
		s.resetStream(f.StreamID, http2.ErrCodeProtocol)
		return nil
	}
	if err := st.validateEndStream(); err != nil {
		s.releaseStream(st, err)
		s.resetStream(f.StreamID, http2.ErrCodeProtocol)
		return nil
	}
	st.markRemoteClosed()
	st.body.end(nil)
	return nil
}

func (s *nativeHTTP2Session) recordInboundRSTStream(now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rstWindowStart.IsZero() || now.Sub(s.rstWindowStart) >= nativeHTTP2RapidResetWindow {
		s.rstWindowStart = now
		s.rstWindowCount = 0
	}
	s.rstWindowCount++
	if s.rstWindowCount <= nativeHTTP2RapidResetLimit {
		return nil
	}
	s.reusable = false
	return nativeHTTP2RapidResetError{Count: s.rstWindowCount, Window: nativeHTTP2RapidResetWindow}
}

func (s *nativeHTTP2Session) nextReadTimeout() time.Duration {
	if s == nil || s.transport == nil {
		return 0
	}
	s.mu.Lock()
	streams := len(s.streams)
	s.mu.Unlock()
	// keepAliveLoop pings every idleWait, so the answer is due after that.
	// How long one response may take is up to roundTrip: a slow one must not
	// end the others.
	if streams > 0 && s.transport.idleWait > 0 {
		return s.transport.idleWait + s.pingAckWait()
	}
	return 0
}

func (s *nativeHTTP2Session) pingAckWait() time.Duration {
	if s != nil && s.transport != nil && s.transport.pingWait > 0 {
		return s.transport.pingWait
	}
	return nativeHTTP2PingWait
}

func (s *nativeHTTP2Session) applyReadDeadline() {
	if wait := s.nextReadTimeout(); wait > 0 {
		_ = s.conn.SetReadDeadline(time.Now().Add(wait))
	} else {
		_ = s.conn.SetReadDeadline(time.Time{})
	}
}

func (s *nativeHTTP2Session) isUnopenedStream(streamID uint32) bool {
	if streamID == 0 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.streams[streamID]; ok {
		return false
	}
	return streamID >= s.nextStreamID
}

func (s *nativeHTTP2Session) handleData(f *http2.DataFrame) error {
	if f.StreamID%2 == 0 {
		return fmt.Errorf("native http2 upstream DATA on even stream %d", f.StreamID)
	}
	if st := s.stream(f.StreamID); st != nil {
		s.handleStreamData(st, f)
	} else if s.isUnopenedStream(f.StreamID) {
		return fmt.Errorf("native http2 upstream DATA on idle stream %d", f.StreamID)
	}
	// Every DATA frame uses the connection window, also one for a stream that
	// has ended here.
	return s.writeWindowUpdate(0, f.Length)
}

func (s *nativeHTTP2Session) handleStreamData(st *nativeHTTP2Stream, f *http2.DataFrame) {
	fail := func(code http2.ErrCode, err error) {
		s.releaseStream(st, err)
		s.resetStream(st.id, code)
	}
	if st.remoteClosedSeen() {
		fail(http2.ErrCodeProtocol, fmt.Errorf("native http2 DATA after remote close on stream %d", st.id))
		return
	}
	if !st.responseStarted() {
		fail(http2.ErrCodeProtocol, fmt.Errorf("native http2 DATA before response headers on stream %d", st.id))
		return
	}
	if data := f.Data(); len(data) > 0 {
		if err := st.acceptData(len(data)); err != nil {
			fail(http2.ErrCodeProtocol, err)
			return
		}
		if !st.body.write(data) {
			fail(http2.ErrCodeFlowControl, fmt.Errorf("native http2 upstream exceeded the flow-control window of stream %d", st.id))
			return
		}
	}
	if f.StreamEnded() {
		if err := st.validateEndStream(); err != nil {
			fail(http2.ErrCodeProtocol, err)
			return
		}
		st.markRemoteClosed()
		st.body.end(nil)
	}
}

// openStream takes the next stream ID and queues the request HEADERS. Only
// queueing is ordered: roundTrip waits for the write.
func (s *nativeHTTP2Session) openStream(ctx context.Context, req *http.Request) (*nativeHTTP2Stream, bool, error) {
	select {
	case s.openSem <- struct{}{}:
	case <-ctx.Done():
		return nil, false, ctx.Err()
	case <-s.done:
		return nil, false, nil
	}
	defer func() { <-s.openSem }()
	st, ok, err := s.tryOpenStream(req)
	if err != nil || !ok {
		return nil, false, err
	}
	st.headersWritten, err = s.queueFrame(ctx, s.headerBlockWriter(st.id, st.requestFields, !nativeHTTP2RequestHasBody(req)))
	if err != nil {
		s.releaseStream(st, err)
		if ctx.Err() == nil {
			err = nil // the session ended before the request was sent: use another
		}
		return nil, false, err
	}
	return st, true, nil
}

func nativeHTTP2RequestHasBody(req *http.Request) bool {
	return req.Body != nil && req.Body != http.NoBody
}

func (s *nativeHTTP2Session) canOpenStreamLocked() bool {
	return !s.closed && s.reusable && s.nextStreamID <= (1<<31-1) && s.activeStreams < s.remoteMaxStreams
}

func (s *nativeHTTP2Session) tryOpenStream(req *http.Request) (*nativeHTTP2Stream, bool, error) {
	fields, err := nativeHTTP2RequestHeaderFields(req)
	if err != nil {
		return nil, false, nativeRequestBuildError{Err: err}
	}
	if err := s.validateOutboundHeaderList(fields); err != nil {
		return nil, false, nativeRequestBuildError{Err: err}
	}
	s.mu.Lock()
	if !s.canOpenStreamLocked() {
		s.mu.Unlock()
		return nil, false, nil
	}
	s.stopIdleTimerLocked()
	id := s.nextStreamID
	s.nextStreamID += 2
	st := &nativeHTTP2Stream{
		session:       s,
		id:            id,
		req:           req,
		requestFields: fields,
		state:         nativeHTTP2StreamOpen,
		sendWindow:    s.remoteInitialWindow,
		responseCh:    make(chan *http.Response, 1),
		errCh:         make(chan error, 1),
		done:          make(chan struct{}),
	}
	s.streams[id] = st
	s.activeStreams++
	s.mu.Unlock()
	s.applyReadDeadline()
	return st, true, nil
}

func (s *nativeHTTP2Session) roundTrip(req *http.Request, st *nativeHTTP2Stream) (*http.Response, error) {
	ctx := req.Context()
	abort := func(code http2.ErrCode, err error) error {
		if s.releaseStream(st, err) {
			s.resetStream(st.id, code)
		}
		return err
	}
	// The connection can end right after the answer: return what the stream
	// received before that, the response or the reason why it has none.
	ended := func() (*http.Response, error) {
		select {
		case resp := <-st.responseCh:
			return nativeHTTP2ResponseForCaller(ctx, resp, st), nil
		default:
		}
		if err := st.terminalError(); err != nil {
			return nil, err
		}
		return nil, s.error()
	}
	select {
	case err := <-st.headersWritten:
		if err != nil {
			s.releaseStream(st, err)
			return nil, err
		}
	case <-ctx.Done():
		return nil, abort(http2.ErrCodeCancel, ctx.Err())
	case <-s.done:
		return ended()
	}
	bodySent := make(chan error, 1)
	if nativeHTTP2RequestHasBody(req) {
		go func() {
			err := s.sendRequestBody(ctx, st, req)
			if err != nil {
				_ = abort(http2.ErrCodeCancel, err)
			}
			bodySent <- err
		}()
	} else {
		st.markLocalClosed()
		bodySent <- nil
	}
	// As net/http does, wait for the response headers only so long after the
	// whole request was sent.
	var headerTimeout <-chan time.Time
	for {
		select {
		case resp := <-st.responseCh:
			return nativeHTTP2ResponseForCaller(ctx, resp, st), nil
		case err := <-st.errCh:
			if err == nil {
				err = errNativeHTTP2StreamClosed
			}
			return nil, err
		case err := <-bodySent:
			bodySent = nil
			if err == nil {
				if wait := s.transport.headerWait; wait > 0 {
					timer := time.NewTimer(wait)
					defer timer.Stop()
					headerTimeout = timer.C
				}
				continue
			}
			if st.responseQueuedForCaller() {
				// The upstream answered before it had the whole request.
				continue
			}
			// What ended the stream says more than the failed write.
			if terminal := st.terminalError(); terminal != nil {
				err = terminal
			}
			return nil, err
		case <-headerTimeout:
			if st.responseQueuedForCaller() {
				headerTimeout = nil
				continue
			}
			s.probe()
			return nil, abort(http2.ErrCodeCancel, fmt.Errorf("native http2 timeout waiting %s for the response headers of stream %d", s.transport.headerWait, st.id))
		case <-ctx.Done():
			return nil, abort(http2.ErrCodeCancel, ctx.Err())
		case <-s.done:
			return ended()
		}
	}
}

// probe makes keepAliveLoop check the connection now.
func (s *nativeHTTP2Session) probe() {
	select {
	case s.probeCh <- struct{}{}:
	default:
	}
}

func nativeHTTP2ResponseForCaller(ctx context.Context, resp *http.Response, st *nativeHTTP2Stream) *http.Response {
	body := &nativeHTTP2ResponseBody{stream: st}
	// The caller may be waiting for data when the request is cancelled.
	body.stopContextWatch = context.AfterFunc(ctx, func() {
		if st.session.releaseStream(st, ctx.Err()) {
			st.session.resetStream(st.id, http2.ErrCodeCancel)
		}
	})
	resp.Body = body
	return resp
}

func (s *nativeHTTP2Session) sendRequestBody(ctx context.Context, st *nativeHTTP2Stream, req *http.Request) error {
	defer req.Body.Close()
	buf := proxybuffer.GetCopyBuffer()
	for {
		n, readErr := req.Body.Read(buf)
		if n > 0 {
			if err := s.sendData(ctx, st, buf[:n], false); err != nil {
				// A queued frame may still refer to buf, so it must not go
				// back to the pool.
				return err
			}
		}
		if readErr != nil {
			if readErr != io.EOF {
				proxybuffer.PutCopyBuffer(buf)
				return readErr
			}
			break
		}
	}
	proxybuffer.PutCopyBuffer(buf)
	// The client sent these, so a failure is not the upstream's.
	trailer, err := nativeHTTP2RequestTrailerFields(proxyRequestTrailer(req))
	if err != nil {
		return nativeRequestBuildError{Err: err}
	}
	if len(trailer) > 0 {
		if err := s.validateOutboundHeaderList(trailer); err != nil {
			return nativeRequestBuildError{Err: err}
		}
		// As for the end of the body in sendData: the upstream may have
		// answered and reset the stream, and frames on a closed stream end
		// the connection.
		if s.stream(st.id) != st {
			return errNativeHTTP2StreamClosed
		}
		if err := s.writeFrame(ctx, s.headerBlockWriter(st.id, trailer, true)); err != nil {
			return err
		}
	} else if err := s.sendData(ctx, st, nil, true); err != nil {
		return err
	}
	st.markLocalClosed()
	return nil
}

func nativeHTTP2RequestHeaderFields(req *http.Request) ([]hpack.HeaderField, error) {
	if req == nil || req.URL == nil {
		return nil, fmt.Errorf("request URL is required")
	}
	method := req.Method
	if method == "" || strings.TrimSpace(method) != method {
		return nil, fmt.Errorf("invalid request method %q", req.Method)
	}
	if !nativeHTTP1SafeToken(method) {
		return nil, fmt.Errorf("invalid request method %q", method)
	}
	if method == http.MethodConnect {
		// CONNECT has no :scheme and :path (RFC 9113, section 8.5): an
		// upstream resets a stream that has them.
		return nil, fmt.Errorf("native http2 does not support CONNECT")
	}
	scheme := strings.ToLower(strings.TrimSpace(req.URL.Scheme))
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("native http2 unsupported scheme %q", req.URL.Scheme)
	}
	authority := strings.TrimSpace(req.Host)
	if authority == "" {
		authority = strings.TrimSpace(req.URL.Host)
	}
	if authority == "" || !httpguts.ValidHostHeader(authority) {
		return nil, fmt.Errorf("invalid upstream :authority")
	}
	path := req.URL.RequestURI()
	if path == "" {
		path = "/"
	}
	if !nativeHTTP2SafePath(path) {
		return nil, fmt.Errorf("invalid upstream :path")
	}
	fields := []hpack.HeaderField{
		{Name: ":method", Value: method},
		{Name: ":scheme", Value: scheme},
		{Name: ":authority", Value: authority},
		{Name: ":path", Value: path},
	}
	if req.ContentLength > 0 && req.Body != nil && req.Body != http.NoBody {
		fields = append(fields, hpack.HeaderField{Name: "content-length", Value: strconv.FormatInt(req.ContentLength, 10)})
	}
	trailerNames, err := nativeHTTP2RequestTrailerDeclaration(req.Trailer)
	if err != nil {
		return nil, err
	}
	if trailerNames != "" {
		fields = append(fields, hpack.HeaderField{Name: "trailer", Value: trailerNames})
	}
	for name, values := range req.Header {
		lower := strings.ToLower(strings.TrimSpace(name))
		if lower == "host" {
			return nil, fmt.Errorf("duplicate HTTP/2 authority via Host header")
		}
		if lower == "" || lower == "content-length" || lower == "trailer" {
			continue
		}
		if nativeHTTP2ForbiddenHeader(lower) {
			return nil, fmt.Errorf("forbidden HTTP/2 request header %q", name)
		}
		if lower == "te" {
			for _, value := range values {
				if strings.ToLower(strings.TrimSpace(value)) != "trailers" {
					return nil, fmt.Errorf("forbidden HTTP/2 TE request value %q", value)
				}
			}
		}
		if !nativeHTTP2SafeHeaderName(lower) {
			return nil, fmt.Errorf("invalid HTTP/2 request header %q", name)
		}
		for _, value := range values {
			if !nativeHTTP1SafeHeaderValue(value) {
				return nil, fmt.Errorf("invalid HTTP/2 request header value for %q", name)
			}
			fields = append(fields, hpack.HeaderField{Name: lower, Value: value})
		}
	}
	return fields, nil
}

func nativeHTTP2RequestTrailerDeclaration(trailer http.Header) (string, error) {
	if len(trailer) == 0 {
		return "", nil
	}
	names := make([]string, 0, len(trailer))
	for name := range trailer {
		lower := strings.ToLower(strings.TrimSpace(name))
		if lower == "" {
			continue
		}
		if nativeHTTP2ForbiddenHeader(lower) || lower == "te" || lower == "content-length" {
			return "", fmt.Errorf("forbidden HTTP/2 request trailer %q", name)
		}
		if !nativeHTTP2SafeHeaderName(lower) {
			return "", fmt.Errorf("invalid HTTP/2 request trailer %q", name)
		}
		names = append(names, lower)
	}
	if len(names) == 0 {
		return "", nil
	}
	sort.Strings(names)
	return strings.Join(names, ", "), nil
}

func nativeHTTP2RequestTrailerFields(trailer http.Header) ([]hpack.HeaderField, error) {
	if len(trailer) == 0 {
		return nil, nil
	}
	var fields []hpack.HeaderField
	for name, values := range trailer {
		lower := strings.ToLower(strings.TrimSpace(name))
		if lower == "" {
			continue
		}
		if nativeHTTP2ForbiddenHeader(lower) || lower == "te" || lower == "content-length" {
			return nil, fmt.Errorf("forbidden HTTP/2 request trailer %q", name)
		}
		if !nativeHTTP2SafeHeaderName(lower) {
			return nil, fmt.Errorf("invalid HTTP/2 request trailer %q", name)
		}
		for _, value := range values {
			if value == "" {
				continue
			}
			if !nativeHTTP1SafeHeaderValue(value) {
				return nil, fmt.Errorf("invalid HTTP/2 request trailer value for %q", name)
			}
			fields = append(fields, hpack.HeaderField{Name: lower, Value: value})
		}
	}
	return fields, nil
}

func (s *nativeHTTP2Session) encodeHeaderFields(fields []hpack.HeaderField) ([]byte, error) {
	s.hpackMu.Lock()
	defer s.hpackMu.Unlock()
	s.hpackBuf.Reset()
	for _, field := range fields {
		if err := s.hpackEnc.WriteField(field); err != nil {
			return nil, err
		}
	}
	out := make([]byte, s.hpackBuf.Len())
	copy(out, s.hpackBuf.Bytes())
	return out, nil
}

func (s *nativeHTTP2Session) validateOutboundHeaderList(fields []hpack.HeaderField) error {
	limit := s.maxHeaderListSize()
	if limit == 0 {
		return nil
	}
	var total uint64
	for _, field := range fields {
		total += uint64(len(field.Name) + len(field.Value) + 32)
		if total > uint64(limit) {
			return fmt.Errorf("native http2 outbound header list size %d exceeds peer limit %d", total, limit)
		}
	}
	return nil
}

func (s *nativeHTTP2Session) maxHeaderListSize() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.remoteMaxHeaderList
}

// headerBlockWriter encodes fields when the frame is written: the upstream
// decodes header blocks in the order it gets them, and each one depends on
// those before it.
func (s *nativeHTTP2Session) headerBlockWriter(streamID uint32, fields []hpack.HeaderField, endStream bool) func(*http2.Framer) error {
	maxFrame := s.maxFrameSize()
	return func(fr *http2.Framer) error {
		block, err := s.encodeHeaderFields(fields)
		if err != nil {
			return err
		}
		first := block
		if uint32(len(first)) > maxFrame {
			first = block[:maxFrame]
		}
		rest := block[len(first):]
		if err := fr.WriteHeaders(http2.HeadersFrameParam{
			StreamID:      streamID,
			BlockFragment: first,
			EndStream:     endStream,
			EndHeaders:    len(rest) == 0,
		}); err != nil {
			return err
		}
		for len(rest) > 0 {
			part := rest
			if uint32(len(part)) > maxFrame {
				part = rest[:maxFrame]
			}
			rest = rest[len(part):]
			if err := fr.WriteContinuation(streamID, len(rest) == 0, part); err != nil {
				return err
			}
		}
		return nil
	}
}

func (s *nativeHTTP2Session) sendData(ctx context.Context, st *nativeHTTP2Stream, data []byte, endStream bool) error {
	for len(data) > 0 {
		n, err := s.reserveSendWindow(ctx, st, len(data))
		if err != nil {
			return err
		}
		part := data[:n]
		written, err := s.queueFrame(ctx, func(fr *http2.Framer) error {
			return fr.WriteData(st.id, false, part)
		})
		if err != nil {
			s.refundConnSendWindow(n)
			return err
		}
		if err := s.waitFrame(ctx, written); err != nil {
			return err
		}
		data = data[n:]
	}
	if endStream {
		if s.stream(st.id) != st {
			return errNativeHTTP2StreamClosed
		}
		if err := s.writeFrame(ctx, func(fr *http2.Framer) error {
			return fr.WriteData(st.id, true, nil)
		}); err != nil {
			return err
		}
	}
	return nil
}

// refundConnSendWindow returns window that was reserved for a frame that was
// not sent. Other streams need it.
func (s *nativeHTTP2Session) refundConnSendWindow(n int) {
	s.mu.Lock()
	s.connSendWindow += int64(n)
	s.notifyWindowLocked()
	s.mu.Unlock()
}

func (s *nativeHTTP2Session) reserveSendWindow(ctx context.Context, st *nativeHTTP2Stream, want int) (int, error) {
	if want <= 0 {
		return 0, nil
	}
	for {
		s.mu.Lock()
		if s.closed {
			err := s.lastErr
			s.mu.Unlock()
			if err == nil {
				err = errNativeHTTP2StreamClosed
			}
			return 0, err
		}
		if _, ok := s.streams[st.id]; !ok {
			s.mu.Unlock()
			return 0, errNativeHTTP2StreamClosed
		}
		allowed := int64(want)
		if maxFrame := int64(s.remoteMaxFrameSize); allowed > maxFrame {
			allowed = maxFrame
		}
		if allowed > s.connSendWindow {
			allowed = s.connSendWindow
		}
		if allowed > st.sendWindow {
			allowed = st.sendWindow
		}
		if allowed > 0 {
			s.connSendWindow -= allowed
			st.sendWindow -= allowed
			s.mu.Unlock()
			return int(allowed), nil
		}
		notify := s.windowNotify
		s.mu.Unlock()
		if err := s.waitSendWindow(ctx, st, notify); err != nil {
			return 0, err
		}
	}
}

func (s *nativeHTTP2Session) waitSendWindow(ctx context.Context, st *nativeHTTP2Stream, notify <-chan struct{}) error {
	wait := s.flowControlWait()
	if wait <= 0 {
		select {
		case <-notify:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		case <-st.done:
			return errNativeHTTP2StreamClosed
		case <-s.done:
			return s.error()
		}
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-notify:
		return nil
	case <-timer.C:
		// Only this request fails. Resetting its stream gives the upstream
		// the chance to release the connection window that it holds.
		s.probe()
		return nativeHTTP2FlowControlWindowTimeoutError{Wait: wait}
	case <-ctx.Done():
		return ctx.Err()
	case <-st.done:
		return errNativeHTTP2StreamClosed
	case <-s.done:
		return s.error()
	}
}

func (s *nativeHTTP2Session) flowControlWait() time.Duration {
	if s != nil && s.transport != nil && s.transport.headerWait > 0 {
		return s.transport.headerWait
	}
	return nativeHTTP2DefaultSettingsWait
}

func (s *nativeHTTP2Session) writeFrame(ctx context.Context, fn func(*http2.Framer) error) error {
	written, err := s.queueFrame(ctx, fn)
	if err != nil {
		return err
	}
	return s.waitFrame(ctx, written)
}

// queueFrame hands fn to the writer, which runs the queued functions in order.
// On an error fn never runs.
func (s *nativeHTTP2Session) queueFrame(ctx context.Context, fn func(*http2.Framer) error) (<-chan error, error) {
	written := make(chan error, 1)
	select {
	case s.writeCh <- nativeHTTP2Write{fn: fn, done: written}:
		return written, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-s.done:
		return nil, s.error()
	}
}

// waitFrame waits until a queued function has run. After an error from ctx it
// may still run.
func (s *nativeHTTP2Session) waitFrame(ctx context.Context, written <-chan error) error {
	select {
	case err := <-written:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-s.done:
		return s.error()
	}
}

func (s *nativeHTTP2Session) writeFrameBestEffort(fn func(*http2.Framer) error) {
	if fn == nil {
		return
	}
	select {
	case s.writeCh <- nativeHTTP2Write{fn: fn}:
	case <-s.done:
	default:
	}
}

func (s *nativeHTTP2Session) writeWindowUpdate(streamID uint32, n uint32) error {
	if n == 0 {
		return nil
	}
	return s.writeFrame(context.Background(), func(fr *http2.Framer) error {
		return fr.WriteWindowUpdate(streamID, n)
	})
}

func (s *nativeHTTP2Session) resetStream(streamID uint32, code http2.ErrCode) {
	s.writeFrameBestEffort(func(fr *http2.Framer) error {
		return fr.WriteRSTStream(streamID, code)
	})
}

func (s *nativeHTTP2Session) stream(id uint32) *nativeHTTP2Stream {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.streams[id]
}

// releaseStream ends st here and reports whether it was still open. The
// response body keeps the data it has; unless the response is complete, it
// then fails with err.
func (s *nativeHTTP2Session) releaseStream(st *nativeHTTP2Stream, err error) bool {
	if st == nil {
		return false
	}
	var released, closeDrainedSession bool
	st.closeOnce.Do(func() {
		released = true
		responseQueued := st.responseQueuedForCaller()
		st.setTerminalError(err)
		st.markClosed()
		s.mu.Lock()
		if _, ok := s.streams[st.id]; ok {
			delete(s.streams, st.id)
			if s.activeStreams > 0 {
				s.activeStreams--
			}
		}
		if s.registered && !s.closed && s.activeStreams == 0 {
			closeDrainedSession = !s.reusable || s.remoteMaxStreams == 0 || s.transport != nil && s.transport.closeIdle.Load()
			if closeDrainedSession {
				// No new stream may start before the session is closed.
				s.reusable = false
			} else {
				s.startIdleTimerLocked()
			}
		}
		s.notifyWindowLocked()
		s.mu.Unlock()
		if err != nil && !responseQueued {
			select {
			case st.errCh <- err:
			default:
			}
		}
		st.endBody(err)
		close(st.done)
		if s.transport != nil {
			s.transport.signalWaiter(s.key)
		}
	})
	// Session shutdown also waits for stream cleanup through closeOnce.
	if closeDrainedSession {
		s.closeWithError(fmt.Errorf("native http2 drained session close"))
	}
	return released
}

func (s *nativeHTTP2Session) closeWithError(err error) {
	if err == nil {
		err = errNativeHTTP2StreamClosed
	}
	s.closeOnce.Do(func() {
		s.mu.Lock()
		registered := s.registered
		s.stopIdleTimerLocked()
		s.closed = true
		s.reusable = false
		s.lastErr = err
		streams := make([]*nativeHTTP2Stream, 0, len(s.streams))
		for _, st := range s.streams {
			streams = append(streams, st)
		}
		s.streams = make(map[uint32]*nativeHTTP2Stream)
		s.activeStreams = 0
		s.notifyWindowLocked()
		s.mu.Unlock()
		close(s.closeCh)
		_ = s.conn.Close()
		for _, st := range streams {
			responseQueued := st.responseQueuedForCaller()
			remoteClosed := st.remoteClosedSeen()
			if !responseQueued || !remoteClosed {
				st.setTerminalError(err)
			}
			if !responseQueued {
				select {
				case st.errCh <- err:
				default:
				}
			}
			st.endBody(err)
			st.closeOnce.Do(func() {
				st.markClosed()
				close(st.done)
			})
		}
		if s.transport != nil {
			if registered {
				s.transport.removeSession(s)
			}
		}
	})
}

func (s *nativeHTTP2Session) notifyWindowLocked() {
	close(s.windowNotify)
	s.windowNotify = make(chan struct{})
}

func (s *nativeHTTP2Session) maxFrameSize() uint32 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.remoteMaxFrameSize == 0 {
		return nativeHTTP2DefaultMaxFrameSize
	}
	return s.remoteMaxFrameSize
}

func (s *nativeHTTP2Session) startIdleTimerLocked() {
	if s.transport == nil || s.transport.idleWait <= 0 {
		return
	}
	var timer *time.Timer
	timer = time.AfterFunc(s.transport.idleWait, func() {
		s.mu.Lock()
		// A stopped timer may still run after the session was used again.
		if s.idleTimer != timer {
			s.mu.Unlock()
			return
		}
		s.idleTimer = nil
		s.reusable = false
		s.mu.Unlock()
		s.closeWithError(fmt.Errorf("native http2 idle timeout"))
	})
	s.idleTimer = timer
}

func (s *nativeHTTP2Session) stopIdleTimerLocked() {
	if s.idleTimer != nil {
		s.idleTimer.Stop()
		s.idleTimer = nil
	}
}

func (s *nativeHTTP2Session) closeIfIdle() {
	s.mu.Lock()
	if !s.registered || s.closed || s.activeStreams != 0 {
		s.mu.Unlock()
		return
	}
	s.reusable = false
	s.mu.Unlock()
	s.closeWithError(fmt.Errorf("native http2 idle close"))
}

func (s *nativeHTTP2Session) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *nativeHTTP2Session) error() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastErr != nil {
		return s.lastErr
	}
	return errNativeHTTP2StreamClosed
}

type nativeHTTP2StreamState uint8

const (
	nativeHTTP2StreamIdle nativeHTTP2StreamState = iota
	nativeHTTP2StreamOpen
	nativeHTTP2StreamHalfClosedLocal
	nativeHTTP2StreamHalfClosedRemote
	nativeHTTP2StreamClosed
	nativeHTTP2StreamReset
)

type nativeHTTP2Stream struct {
	session *nativeHTTP2Session
	id      uint32
	req     *http.Request

	sendWindow int64 // guarded by session.mu

	mu              sync.Mutex
	state           nativeHTTP2StreamState
	recvLength      int64
	expectedLength  int64
	localClosed     bool
	remoteClosed    bool
	startedResponse bool
	informational   bool // a 1xx response arrived
	hasExpectedLen  bool
	noBodyExpected  bool
	trailersSeen    bool
	response        *http.Response
	terminalErr     error
	responseQueued  bool

	requestFields  []hpack.HeaderField
	headersWritten <-chan error // set before roundTrip
	responseCh     chan *http.Response
	errCh          chan error
	body           nativeHTTP2BodyBuffer
	done           chan struct{}
	closeOnce      sync.Once
}

// nativeHTTP2BodyBuffer holds the response data the caller has not read yet.
// The reader of the connection never waits for a caller: the stream window,
// which only grows when the caller reads, limits what an upstream may send.
type nativeHTTP2BodyBuffer struct {
	mu     sync.Mutex
	chunks [][]byte
	size   int64
	ended  bool
	err    error         // after the data, when ended
	wake   chan struct{} // set while the caller waits
}

const nativeHTTP2BodyChunkBytes = 1024

// write copies p. It returns false when the upstream sent more than the window.
func (b *nativeHTTP2BodyBuffer) write(p []byte) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ended {
		return true
	}
	if b.size+int64(len(p)) > nativeHTTP2InitialWindowSize {
		return false
	}
	b.size += int64(len(p))
	if last := len(b.chunks) - 1; last >= 0 && cap(b.chunks[last])-len(b.chunks[last]) >= len(p) {
		b.chunks[last] = append(b.chunks[last], p...)
	} else {
		b.chunks = append(b.chunks, append(make([]byte, 0, max(len(p), nativeHTTP2BodyChunkBytes)), p...))
	}
	b.wakeLocked()
	return true
}

// end marks the end of the body: complete when err is nil. Only the first call
// counts.
func (b *nativeHTTP2BodyBuffer) end(err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.ended {
		b.ended, b.err = true, err
		b.wakeLocked()
	}
}

func (b *nativeHTTP2BodyBuffer) wakeLocked() {
	if b.wake != nil {
		close(b.wake)
		b.wake = nil
	}
}

// next waits for data and returns it, or io.EOF or the error after the last.
func (b *nativeHTTP2BodyBuffer) next() ([]byte, error) {
	for {
		b.mu.Lock()
		if len(b.chunks) > 0 {
			chunk := b.chunks[0]
			b.chunks[0] = nil
			b.chunks = b.chunks[1:]
			b.mu.Unlock()
			return chunk, nil
		}
		if b.ended {
			err := b.err
			b.mu.Unlock()
			if err == nil {
				err = io.EOF
			}
			return nil, err
		}
		if b.wake == nil {
			b.wake = make(chan struct{})
		}
		wake := b.wake
		b.mu.Unlock()
		<-wake
	}
}

// consumed makes room for n more bytes; the caller then tells the upstream.
func (b *nativeHTTP2BodyBuffer) consumed(n int) {
	b.mu.Lock()
	b.size -= int64(n)
	b.mu.Unlock()
}

type nativeHTTP2StreamError struct {
	StreamID    uint32
	Code        http2.ErrCode
	Unprocessed bool // the last stream ID of a GOAWAY is lower
}

func (e nativeHTTP2StreamError) Error() string {
	return fmt.Sprintf("native http2 stream %d reset by upstream: %s", e.StreamID, e.Code)
}

type nativeHTTP2RapidResetError struct {
	Count  int
	Window time.Duration
}

func (e nativeHTTP2RapidResetError) Error() string {
	return fmt.Sprintf("native http2 upstream rapid reset limit exceeded: %d RST_STREAM frames within %s", e.Count, e.Window)
}

type nativeHTTP2FlowControlWindowTimeoutError struct {
	Wait time.Duration
}

func (e nativeHTTP2FlowControlWindowTimeoutError) Error() string {
	return fmt.Sprintf("native http2 flow-control window timeout after %s", e.Wait)
}

// responseBytesSeen reports whether anything of the response arrived: the
// upstream has then read the request.
func (st *nativeHTTP2Stream) responseBytesSeen() bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.startedResponse || st.informational
}

func (st *nativeHTTP2Stream) markInformational() {
	st.mu.Lock()
	st.informational = true
	st.mu.Unlock()
}

func (st *nativeHTTP2Stream) responseStarted() bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.startedResponse
}

func (st *nativeHTTP2Stream) remoteClosedSeen() bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.remoteClosed
}

func (st *nativeHTTP2Stream) trailersObserved() bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.trailersSeen
}

func (st *nativeHTTP2Stream) markResponseStarted(resp *http.Response) {
	st.mu.Lock()
	st.startedResponse = true
	st.response = resp
	st.noBodyExpected = resp != nil && resp.Request != nil && (resp.Request.Method == http.MethodHead || resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified)
	if resp != nil && resp.ContentLength >= 0 && !st.noBodyExpected {
		st.hasExpectedLen = true
		st.expectedLength = resp.ContentLength
	}
	st.mu.Unlock()
}

func (st *nativeHTTP2Stream) responseQueuedForCaller() bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.responseQueued
}

func (st *nativeHTTP2Stream) queueResponse(resp *http.Response) {
	st.mu.Lock()
	st.responseQueued = true
	st.mu.Unlock()
	st.responseCh <- resp // has room for the one final response
}

func (st *nativeHTTP2Stream) markLocalClosed() {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.localClosed = true
	if st.state == nativeHTTP2StreamClosed || st.state == nativeHTTP2StreamReset {
		return
	}
	if st.remoteClosed {
		st.state = nativeHTTP2StreamClosed
	} else {
		st.state = nativeHTTP2StreamHalfClosedLocal
	}
}

func (st *nativeHTTP2Stream) markRemoteClosed() {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.remoteClosed = true
	if st.state == nativeHTTP2StreamClosed || st.state == nativeHTTP2StreamReset {
		return
	}
	if st.localClosed {
		st.state = nativeHTTP2StreamClosed
	} else {
		st.state = nativeHTTP2StreamHalfClosedRemote
	}
}

func (st *nativeHTTP2Stream) markClosed() {
	st.mu.Lock()
	st.state = nativeHTTP2StreamClosed
	st.mu.Unlock()
}

func (st *nativeHTTP2Stream) markTrailers(trailer http.Header) error {
	st.mu.Lock()
	if st.trailersSeen {
		st.mu.Unlock()
		return fmt.Errorf("native http2 duplicate response trailers")
	}
	st.trailersSeen = true
	resp := st.response
	st.mu.Unlock()
	if len(trailer) == 0 {
		return nil
	}
	if resp == nil {
		return nil
	}
	if resp.Trailer == nil {
		resp.Trailer = make(http.Header)
	}
	for name, values := range trailer {
		for _, value := range values {
			resp.Trailer.Add(name, value)
		}
	}
	return nil
}

func (st *nativeHTTP2Stream) mergeTrailers(trailer http.Header) {
	_ = st.markTrailers(trailer)
}

// endBody ends the response body of a stream that closed. It changes nothing
// when the response is already complete.
func (st *nativeHTTP2Stream) endBody(err error) {
	if err == nil {
		err = errNativeHTTP2StreamClosed
	} else if err == io.EOF {
		// Only END_STREAM can complete the response.
		err = io.ErrUnexpectedEOF
	}
	st.body.end(err)
}

func (st *nativeHTTP2Stream) localClosedSeen() bool {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.localClosed
}

func (st *nativeHTTP2Stream) acceptData(n int) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.noBodyExpected {
		return fmt.Errorf("native http2 upstream sent DATA for response without a body")
	}
	if st.hasExpectedLen {
		st.recvLength += int64(n)
		if st.recvLength > st.expectedLength {
			return fmt.Errorf("native http2 upstream response exceeded Content-Length")
		}
	}
	return nil
}

func (st *nativeHTTP2Stream) validateEndStream() error {
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.hasExpectedLen && st.recvLength != st.expectedLength {
		return fmt.Errorf("native http2 upstream response Content-Length mismatch")
	}
	return nil
}

func (st *nativeHTTP2Stream) setTerminalError(err error) {
	if err == nil {
		return
	}
	st.mu.Lock()
	if st.terminalErr == nil {
		st.terminalErr = err
	}
	st.mu.Unlock()
}

func (st *nativeHTTP2Stream) terminalError() error {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.terminalErr
}

type nativeHTTP2ResponseBody struct {
	stream           *nativeHTTP2Stream
	stopContextWatch func() bool
	buf              []byte
	err              error // after buf
	once             sync.Once
}

func (b *nativeHTTP2ResponseBody) Read(p []byte) (int, error) {
	if b == nil || b.stream == nil {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	if len(b.buf) == 0 && b.err == nil {
		b.buf, b.err = b.stream.body.next()
		if b.err != nil {
			b.finish(http2.ErrCodeNo)
		}
	}
	if len(b.buf) == 0 {
		return 0, b.err
	}
	n := copy(p, b.buf)
	b.buf = b.buf[n:]
	b.stream.body.consumed(n)
	if !b.stream.remoteClosedSeen() {
		// If this fails the connection has ended, and so has the body: the
		// data that is already here comes first.
		_ = b.stream.session.writeWindowUpdate(b.stream.id, uint32(n))
	}
	return n, nil
}

func (b *nativeHTTP2ResponseBody) Close() error {
	if b == nil || b.stream == nil {
		return nil
	}
	b.finish(http2.ErrCodeCancel)
	return nil
}

// finish ends the stream. The upstream is told with code unless both sides
// are done: it may still send the response, or wait for the request body.
func (b *nativeHTTP2ResponseBody) finish(code http2.ErrCode) {
	b.once.Do(func() {
		if b.stopContextWatch != nil {
			b.stopContextWatch()
		}
		st := b.stream
		done := st.remoteClosedSeen() && st.localClosedSeen()
		if st.session.releaseStream(st, nil) && !done {
			st.session.resetStream(st.id, code)
		}
	})
}

func nativeHTTP2DecodeResponseHeaders(f *http2.MetaHeadersFrame, req *http.Request) (*http.Response, bool, error) {
	statusRaw := ""
	header := make(http.Header)
	declaredTrailers := make(http.Header)
	for _, field := range f.Fields {
		name := strings.ToLower(field.Name)
		if field.IsPseudo() {
			if name != ":status" {
				return nil, false, fmt.Errorf("forbidden HTTP/2 response pseudo-header %q", field.Name)
			}
			if statusRaw != "" {
				return nil, false, fmt.Errorf("duplicate HTTP/2 response :status")
			}
			statusRaw = field.Value
			continue
		}
		if name == "trailer" {
			for _, part := range strings.Split(field.Value, ",") {
				trailerName := http.CanonicalHeaderKey(strings.TrimSpace(part))
				if trailerName == "" {
					continue
				}
				if !nativeHTTP1SafeHeaderName(trailerName) {
					return nil, false, fmt.Errorf("invalid HTTP/2 response trailer declaration %q", trailerName)
				}
				declaredTrailers[trailerName] = nil
			}
			continue
		}
		if err := nativeHTTP2AddDecodedHeader(header, name, field.Value); err != nil {
			return nil, false, err
		}
	}
	if statusRaw == "" {
		return nil, false, fmt.Errorf("missing HTTP/2 response :status")
	}
	code, err := strconv.Atoi(statusRaw)
	if err != nil || code < 100 || code > 999 {
		return nil, false, fmt.Errorf("invalid HTTP/2 response :status %q", statusRaw)
	}
	if code == http.StatusSwitchingProtocols {
		return nil, false, fmt.Errorf("HTTP/2 upstream response cannot use 101 Switching Protocols")
	}
	resp := &http.Response{
		StatusCode:    code,
		Status:        fmt.Sprintf("%d %s", code, http.StatusText(code)),
		Proto:         "HTTP/2.0",
		ProtoMajor:    2,
		ProtoMinor:    0,
		Header:        header,
		Trailer:       make(http.Header),
		ContentLength: -1,
		Request:       req,
	}
	for name := range declaredTrailers {
		resp.Trailer[name] = nil
	}
	if req != nil && (req.Method == http.MethodHead || code == http.StatusNoContent || code == http.StatusNotModified) {
		resp.ContentLength = 0
		return resp, code >= 100 && code < 200, nil
	}
	if rawLength, ok, err := nativeHTTP1ContentLength(header); err != nil {
		return nil, false, err
	} else if ok {
		length, err := strconv.ParseInt(rawLength, 10, 64)
		if err != nil || length < 0 {
			return nil, false, fmt.Errorf("invalid HTTP/2 response Content-Length %q", rawLength)
		}
		resp.ContentLength = length
	}
	return resp, code >= 100 && code < 200 && code != http.StatusSwitchingProtocols, nil
}

func nativeHTTP2DecodeTrailers(f *http2.MetaHeadersFrame) (http.Header, error) {
	trailer := make(http.Header)
	for _, field := range f.Fields {
		name := strings.ToLower(field.Name)
		if field.IsPseudo() {
			return nil, fmt.Errorf("forbidden HTTP/2 trailer pseudo-header %q", field.Name)
		}
		if err := nativeHTTP2AddDecodedHeader(trailer, name, field.Value); err != nil {
			return nil, err
		}
	}
	return trailer, nil
}

func nativeHTTP2AddDecodedHeader(header http.Header, lowerName string, value string) error {
	if nativeHTTP2ForbiddenHeader(lowerName) {
		return fmt.Errorf("forbidden HTTP/2 response header %q", lowerName)
	}
	if lowerName == "te" && strings.ToLower(strings.TrimSpace(value)) != "trailers" {
		return fmt.Errorf("forbidden HTTP/2 TE response value %q", value)
	}
	if !nativeHTTP2SafeHeaderName(lowerName) || !nativeHTTP1SafeHeaderValue(value) {
		return fmt.Errorf("invalid HTTP/2 response header %q", lowerName)
	}
	canonical := http.CanonicalHeaderKey(lowerName)
	if strings.EqualFold(canonical, "Set-Cookie") {
		header.Add(canonical, value)
		return nil
	}
	if existing := header.Get(canonical); existing != "" {
		header.Set(canonical, existing+", "+value)
	} else {
		header.Set(canonical, value)
	}
	return nil
}

func nativeHTTP2ForbiddenHeader(lowerName string) bool {
	switch strings.ToLower(strings.TrimSpace(lowerName)) {
	case "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade":
		return true
	default:
		return false
	}
}

func nativeHTTP2SafeHeaderName(name string) bool {
	if name == "" || strings.ContainsAny(name, "\r\n\x00") {
		return false
	}
	if name != strings.ToLower(name) {
		return false
	}
	return nativeHTTP1SafeHeaderName(name)
}

func nativeHTTP2SafePath(path string) bool {
	if path == "" {
		return false
	}
	for i := 0; i < len(path); i++ {
		c := path[i]
		if c < 0x20 || c == 0x7f || c >= 0x80 {
			return false
		}
	}
	return true
}
