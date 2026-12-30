package handler

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/net/http/httpguts"

	"tukuyomi/internal/bottelemetry"
	"tukuyomi/internal/bypassconf"
	"tukuyomi/internal/cacheconf"
	"tukuyomi/internal/config"
	"tukuyomi/internal/logredact"
	"tukuyomi/internal/observability"
	"tukuyomi/internal/proxyaccesslog"
	"tukuyomi/internal/proxycompression"
	"tukuyomi/internal/proxyserve"
	"tukuyomi/internal/proxystickysession"
	"tukuyomi/internal/requestmeta"
	"tukuyomi/internal/requestpath"
	"tukuyomi/internal/waf"
	"tukuyomi/internal/wafmatch"
)

type ctxKey string

type proxyServeContext = proxyserve.Context

const (
	ctxKeyReqID            ctxKey = "req_id"
	ctxKeyWafHit           ctxKey = "waf_hit"
	ctxKeyWafRule          ctxKey = "waf_rules"
	ctxKeyIP               ctxKey = "client_ip"
	ctxKeyCountry          ctxKey = "country"
	ctxKeyCountrySource    ctxKey = "country_source"
	ctxKeyRouteClass       ctxKey = "route_classification"
	ctxKeyRouteSelection   ctxKey = "route_transport_selection"
	ctxKeySelectedUpstream ctxKey = "selected_upstream"
	ctxKeyRequestBodyCount ctxKey = "request_body_count"
	ctxKeyProxyState       ctxKey = "proxy_state"
)

type proxyRequestContextState struct {
	RequestID              string
	ClientIP               string
	Country                string
	CountrySource          string
	WAFHit                 bool
	WAFRuleIDs             string
	BodyCounter            *proxyRequestBodyCounter
	RequestTrailer         *http.Header
	RouteClassification    proxyRouteClassification
	HasRouteClassification bool
	RouteSelection         proxyRouteTransportSelection
	HasRouteSelection      bool
	SelectedUpstream       string
	ResponseStatus         int
	ResponseWritten        bool
	ResponseBytes          int64
	// ClientRequest is the request as the client sent it. The request sent to
	// the upstream may carry other headers, as a route can set or remove them.
	ClientRequest *http.Request
	// CacheUpstreamRequest is the request sent to the upstream, and
	// CacheUpstreamVary the header names its response varies on.
	CacheUpstreamRequest *http.Request
	CacheUpstreamVary    []string
	// ResponseAborted is set when the response body could not be completed
	// after the status was written. The server then aborts the response
	// instead of finishing it, and the response cache does not store it.
	ResponseAborted bool
}

type proxyRequestBodyCounter struct {
	rc io.ReadCloser
	// bytes is atomic: a transport goroutine may read the body while the
	// handler reads the count.
	bytes  atomic.Int64
	replay []byte
	// readErr is the first error other than io.EOF from the client body,
	// set once before readFailed. The body may be read by a transport
	// goroutine while the handler checks it. Errors after Close are the
	// transport's (it closes the body when the upstream fails), not the
	// client's.
	readErr    error
	readFailed atomic.Bool
	closed     atomic.Bool
}

func (c *proxyRequestBodyCounter) Read(p []byte) (int, error) {
	if c == nil || c.rc == nil {
		return 0, io.EOF
	}
	if len(c.replay) > 0 {
		n := copy(p, c.replay)
		c.replay = c.replay[n:]
		return n, nil
	}
	n, err := c.rc.Read(p)
	c.bytes.Add(int64(n))
	if err != nil && err != io.EOF && !c.closed.Load() && !c.readFailed.Load() {
		c.readErr = err
		c.readFailed.Store(true)
	}
	return n, err
}

// ReplayRequestBodyPrefix serves bytes that the WAF already read and counted
// again before the unread remainder, without counting them twice.
func (c *proxyRequestBodyCounter) ReplayRequestBodyPrefix(prefix []byte) {
	if c == nil || len(prefix) == 0 {
		return
	}
	c.replay = append(append([]byte(nil), prefix...), c.replay...)
}

func (c *proxyRequestBodyCounter) Close() error {
	if c == nil || c.rc == nil {
		return nil
	}
	c.closed.Store(true)
	return c.rc.Close()
}

func attachProxyRequestBodyCounter(req *http.Request) *http.Request {
	if req == nil {
		return nil
	}
	counter := &proxyRequestBodyCounter{}
	if req.Body != nil {
		counter.rc = req.Body
		req.Body = counter
	}
	req, state := ensureProxyRequestContextState(req)
	state.BodyCounter = counter
	return req
}

func proxyRequestBodyBytes(req *http.Request) int64 {
	if req == nil {
		return 0
	}
	if state, ok := proxyRequestContextStateFromContext(req.Context()); ok && state.BodyCounter != nil {
		return state.BodyCounter.bytes.Load()
	}
	counter, _ := req.Context().Value(ctxKeyRequestBodyCount).(*proxyRequestBodyCounter)
	if counter == nil {
		return 0
	}
	return counter.bytes.Load()
}

// proxyRequestBodyReadError returns the error the client request body failed
// with. A RoundTrip error after it is the client's, not the upstream's.
func proxyRequestBodyReadError(req *http.Request) error {
	if req == nil {
		return nil
	}
	counter, _ := req.Context().Value(ctxKeyRequestBodyCount).(*proxyRequestBodyCounter)
	if state, ok := proxyRequestContextStateFromContext(req.Context()); ok && state.BodyCounter != nil {
		counter = state.BodyCounter
	}
	if counter == nil || !counter.readFailed.Load() {
		return nil
	}
	return counter.readErr
}

// writeProxyRequestBodyReadError answers a request whose body the client did
// not finish, as maybeBufferProxyRequestBody's callers do.
func writeProxyRequestBodyReadError(w http.ResponseWriter, r *http.Request, err error) {
	log.Printf("[PROXY][INFO] tukuyomi_proxy request body read failed method=%s path=%s err=%v", r.Method, r.URL.Path, err)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
}

// proxyClientRequestBuildError returns err when a transport could not write
// the request because of the method, query, Host or trailer names the client
// sent. Header fields are checked when a request is read, so other build
// errors come from the configuration or from what the upstream accepts.
func proxyClientRequestBuildError(req *http.Request, err error) error {
	if req == nil || req.URL == nil || !isNativeRequestBuildError(err) {
		return nil
	}
	classification, ok := proxyRouteClassificationFromContext(req.Context())
	if !ok {
		return nil
	}
	if _, clientErr := nativeHTTP2RequestTrailerDeclaration(req.Trailer); clientErr != nil {
		return err
	}
	if !httpguts.ValidHostHeader(classification.OriginalHost) {
		return err
	}
	if _, clientErr := nativeHTTP1PrepareRequestWrite(&http.Request{
		Method:  req.Method,
		URL:     &url.URL{Host: req.URL.Host, Path: "/", RawQuery: classification.OriginalQuery},
		Host:    classification.OriginalHost,
		Trailer: req.Trailer,
	}); clientErr == nil {
		return nil
	}
	return err
}

// writeProxyClientRequestBuildError answers a request that the client made
// unusable for every upstream, as writeProxyRequestBodyReadError does.
func writeProxyClientRequestBuildError(w http.ResponseWriter, r *http.Request, err error) {
	log.Printf("[PROXY][INFO] tukuyomi_proxy request cannot be forwarded method=%s path=%s err=%v", r.Method, r.URL.Path, err)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": err.Error()})
}

func ensureProxyRequestContextState(req *http.Request) (*http.Request, *proxyRequestContextState) {
	if req == nil {
		return nil, nil
	}
	if state, ok := proxyRequestContextStateFromContext(req.Context()); ok {
		return req, state
	}
	state := &proxyRequestContextState{}
	return req.WithContext(context.WithValue(req.Context(), ctxKeyProxyState, state)), state
}

func withNewProxyRequestContextState(ctx context.Context) (context.Context, *proxyRequestContextState) {
	if state, ok := proxyRequestContextStateFromContext(ctx); ok {
		return ctx, state
	}
	state := &proxyRequestContextState{}
	return context.WithValue(ctx, ctxKeyProxyState, state), state
}

func proxyRequestContextStateFromContext(ctx context.Context) (*proxyRequestContextState, bool) {
	if ctx == nil {
		return nil, false
	}
	state, ok := ctx.Value(ctxKeyProxyState).(*proxyRequestContextState)
	return state, ok && state != nil
}

// proxyRequestTrailer returns the trailer fields of the client request. A
// transport asks for them after it has read the body: the server fills them in
// then, and a copy of the map made before shows none.
func proxyRequestTrailer(req *http.Request) http.Header {
	if state, ok := proxyRequestContextStateFromContext(req.Context()); ok && state.RequestTrailer != nil {
		return *state.RequestTrailer
	}
	return req.Trailer
}

func proxyContextRequestID(ctx context.Context) string {
	if state, ok := proxyRequestContextStateFromContext(ctx); ok {
		if state.RequestID != "" {
			return state.RequestID
		}
	}
	value, _ := ctx.Value(ctxKeyReqID).(string)
	return value
}

func proxyContextClientIP(ctx context.Context) string {
	if state, ok := proxyRequestContextStateFromContext(ctx); ok {
		if state.ClientIP != "" {
			return state.ClientIP
		}
	}
	value, _ := ctx.Value(ctxKeyIP).(string)
	return value
}

func proxyContextCountry(ctx context.Context) string {
	if state, ok := proxyRequestContextStateFromContext(ctx); ok {
		if state.Country != "" {
			return state.Country
		}
	}
	value, _ := ctx.Value(ctxKeyCountry).(string)
	return value
}

func proxyContextCountrySource(ctx context.Context) string {
	if state, ok := proxyRequestContextStateFromContext(ctx); ok {
		if state.CountrySource != "" {
			return state.CountrySource
		}
	}
	value, _ := ctx.Value(ctxKeyCountrySource).(string)
	return value
}

func proxyContextWAFDebug(ctx context.Context) (bool, string) {
	if state, ok := proxyRequestContextStateFromContext(ctx); ok {
		return state.WAFHit, state.WAFRuleIDs
	}
	wafHit, _ := ctx.Value(ctxKeyWafHit).(bool)
	ruleIDs, _ := ctx.Value(ctxKeyWafRule).(string)
	return wafHit, ruleIDs
}

func withProxySelectedUpstream(ctx context.Context, upstream string) context.Context {
	if state, ok := proxyRequestContextStateFromContext(ctx); ok {
		state.SelectedUpstream = upstream
		return ctx
	}
	return context.WithValue(ctx, ctxKeySelectedUpstream, upstream)
}

func recordProxyResponseStatus(ctx context.Context, statusCode int) {
	if statusCode < 100 || statusCode > 999 {
		statusCode = http.StatusInternalServerError
	}
	if state, ok := proxyRequestContextStateFromContext(ctx); ok && !isProxyInformationalResponse(statusCode) && !state.ResponseWritten {
		state.ResponseStatus = statusCode
		state.ResponseWritten = true
	}
}

func recordProxyResponseBytes(ctx context.Context, n int64) {
	if n <= 0 {
		return
	}
	if state, ok := proxyRequestContextStateFromContext(ctx); ok {
		state.ResponseBytes += n
	}
}

func proxyContextResponseStatus(ctx context.Context) int {
	if state, ok := proxyRequestContextStateFromContext(ctx); ok && state.ResponseStatus > 0 {
		return state.ResponseStatus
	}
	return 0
}

func proxyContextResponseBytes(ctx context.Context) int64 {
	if state, ok := proxyRequestContextStateFromContext(ctx); ok && state.ResponseBytes > 0 {
		return state.ResponseBytes
	}
	return 0
}

func markProxyResponseAborted(ctx context.Context) {
	if state, ok := proxyRequestContextStateFromContext(ctx); ok {
		state.ResponseAborted = true
	}
}

func proxyContextResponseAborted(ctx context.Context) bool {
	state, ok := proxyRequestContextStateFromContext(ctx)
	return ok && state.ResponseAborted
}

// WithProxyResponseAbort serves next with a per-request proxy state and
// panics with http.ErrAbortHandler after next returns when the proxy could
// not complete the response body, so that an HTTP/2 or HTTP/3 server resets
// the stream instead of ending it as a complete response. The panic is
// raised outside the handlers, which recover their own panics. The status and
// the size of the response are kept for the access log, as the HTTP/2 server
// does: quic-go's writer does not report them.
func WithProxyResponseAbort(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, state := withNewProxyRequestContextState(r.Context())
		// quic-go replaces the original request's Trailer at EOF.
		if r.ProtoMajor == 3 {
			state.RequestTrailer = &r.Trailer
		}
		next.ServeHTTP(newProxyObservedResponseWriter(w, ctx, r.Method), r.WithContext(ctx))
		if state.ResponseAborted {
			panic(http.ErrAbortHandler)
		}
	})
}

var errProxyResponseObserverUnsupported = errors.New("response capability is not supported")

const proxyStatusClientClosedRequest = 499

type proxyObservedResponseWriter struct {
	http.ResponseWriter
	ctx         context.Context
	method      string
	status      int
	size        int64
	wroteHeader bool
}

func newProxyObservedResponseWriter(w http.ResponseWriter, ctx context.Context, method string) *proxyObservedResponseWriter {
	return &proxyObservedResponseWriter{ResponseWriter: w, ctx: ctx, method: method}
}

// recordBody counts n bytes of the response body. A response to HEAD, and a
// status without a body, send nothing of what is written: HTTP/1 does not count
// it, and HTTP/2 and HTTP/3 drop it, so it is not counted here either.
func (w *proxyObservedResponseWriter) recordBody(n int64) {
	if !proxycompression.HasEntityBody(w.method, w.status) {
		return
	}
	w.size += n
	recordProxyResponseBytes(w.ctx, n)
}

func (w *proxyObservedResponseWriter) Unwrap() http.ResponseWriter {
	if w == nil {
		return nil
	}
	return w.ResponseWriter
}

func (w *proxyObservedResponseWriter) Status() int {
	if w == nil {
		return 0
	}
	return w.status
}

func (w *proxyObservedResponseWriter) Size() int {
	if w == nil || w.size <= 0 {
		return 0
	}
	if w.size > int64(math.MaxInt) {
		return math.MaxInt
	}
	return int(w.size)
}

func (w *proxyObservedResponseWriter) Written() bool {
	return w != nil && w.wroteHeader
}

func (w *proxyObservedResponseWriter) WriteHeader(statusCode int) {
	if statusCode < 100 || statusCode > 999 {
		statusCode = http.StatusInternalServerError
	}
	if !isProxyInformationalResponse(statusCode) && !w.wroteHeader {
		w.status = statusCode
		w.wroteHeader = true
		recordProxyResponseStatus(w.ctx, statusCode)
	}
	w.ResponseWriter.WriteHeader(statusCode)
}

func (w *proxyObservedResponseWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.status = http.StatusOK
		w.wroteHeader = true
		recordProxyResponseStatus(w.ctx, http.StatusOK)
	}
	n, err := w.ResponseWriter.Write(p)
	w.recordBody(int64(n))
	return n, err
}

func (w *proxyObservedResponseWriter) ReadFrom(r io.Reader) (int64, error) {
	if !w.wroteHeader {
		w.status = http.StatusOK
		w.wroteHeader = true
		recordProxyResponseStatus(w.ctx, http.StatusOK)
	}
	if rf, ok := w.ResponseWriter.(io.ReaderFrom); ok {
		n, err := rf.ReadFrom(r)
		w.recordBody(n)
		return n, err
	}
	n, err := io.Copy(w.ResponseWriter, r)
	w.recordBody(n)
	return n, err
}

func (w *proxyObservedResponseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *proxyObservedResponseWriter) Push(target string, opts *http.PushOptions) error {
	if p, ok := w.ResponseWriter.(http.Pusher); ok {
		return p.Push(target, opts)
	}
	return http.ErrNotSupported
}

func (w *proxyObservedResponseWriter) CloseNotify() <-chan bool {
	if cn, ok := w.ResponseWriter.(http.CloseNotifier); ok {
		return cn.CloseNotify()
	}
	ch := make(chan bool, 1)
	if w.ctx != nil {
		go func() {
			<-w.ctx.Done()
			ch <- true
		}()
	}
	return ch
}

func (w *proxyObservedResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if h, ok := w.ResponseWriter.(http.Hijacker); ok {
		return h.Hijack()
	}
	return nil, nil, errProxyResponseObserverUnsupported
}

func proxyResponseBytes(w http.ResponseWriter) int64 {
	if w == nil {
		return 0
	}
	var out int64
	for depth := 0; w != nil && depth < 8; depth++ {
		if sizeWriter, ok := w.(interface{ Size() int }); ok {
			if size := sizeWriter.Size(); size >= 0 {
				out = int64(size)
			}
		}
		unwrapper, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			break
		}
		next := unwrapper.Unwrap()
		if next == nil || next == w {
			break
		}
		w = next
	}
	return out
}

func proxyResponseStatus(w http.ResponseWriter, fallback int) int {
	if w == nil {
		return fallback
	}
	status := 0
	for depth := 0; w != nil && depth < 8; depth++ {
		if statusWriter, ok := w.(interface{ Status() int }); ok {
			if current := statusWriter.Status(); current > 0 {
				status = current
			}
		}
		unwrapper, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			break
		}
		next := unwrapper.Unwrap()
		if next == nil || next == w {
			break
		}
		w = next
	}
	if status > 0 {
		return status
	}
	return fallback
}

func proxyResponseWritten(w http.ResponseWriter) bool {
	for depth := 0; w != nil && depth < 8; depth++ {
		if writtenWriter, ok := w.(interface{ Written() bool }); ok {
			if writtenWriter.Written() {
				return true
			}
		}
		unwrapper, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			break
		}
		next := unwrapper.Unwrap()
		if next == nil || next == w {
			break
		}
		w = next
	}
	return false
}

func appendProxyTransferLogFields(evt map[string]any, req *http.Request, w http.ResponseWriter) {
	if evt == nil {
		return
	}
	evt["request_body_bytes"] = proxyRequestBodyBytes(req)
	if req != nil {
		if stateBytes := proxyContextResponseBytes(req.Context()); stateBytes > 0 {
			evt["response_body_bytes"] = stateBytes
			return
		}
	}
	evt["response_body_bytes"] = proxyResponseBytes(w)
}

func appendProxyRequestContextLogFields(evt map[string]any, req *http.Request) {
	if evt == nil || req == nil {
		return
	}
	ctx := req.Context()
	if state, ok := proxyRequestContextStateFromContext(ctx); ok {
		if state.RequestID != "" {
			evt["req_id"] = state.RequestID
		}
		if state.Country != "" {
			evt["country"] = state.Country
		}
		if state.CountrySource != "" {
			evt["country_source"] = state.CountrySource
		}
		return
	}
	if reqID := proxyContextRequestID(ctx); reqID != "" {
		evt["req_id"] = reqID
	}
	if country := proxyContextCountry(ctx); country != "" {
		evt["country"] = country
	}
	if countrySource := proxyContextCountrySource(ctx); countrySource != "" {
		evt["country_source"] = countrySource
	}
}

func emitProxyAccessLog(req *http.Request, w http.ResponseWriter, reqID, clientIP, country string) {
	if req == nil || w == nil {
		return
	}
	mode := proxyaccesslog.CurrentRuntimeMode()
	if mode == proxyaccesslog.ModeOff {
		return
	}
	evt := map[string]any{
		"ts":       time.Now().UTC().Format(time.RFC3339Nano),
		"service":  "coraza",
		"level":    "INFO",
		"event":    "proxy_access",
		"req_id":   reqID,
		"trace_id": observability.TraceIDFromContext(req.Context()),
		"ip":       clientIP,
		"country":  country,
		"method":   req.Method,
		"path":     req.URL.Path,
		"status":   proxyAccessLogStatus(req, w),
	}
	if mode == proxyaccesslog.ModeMinimal {
		emitProxyAccessLogEvent(evt)
		return
	}
	appendProxyRouteLogFields(evt, req)
	appendProxyRequestContextLogFields(evt, req)
	appendProxyTransferLogFields(evt, req, w)
	emitProxyAccessLogEvent(evt)
}

func proxyAccessLogStatus(req *http.Request, w http.ResponseWriter) int {
	if req != nil && req.Context().Err() != nil && !proxyResponseWritten(w) {
		return proxyStatusClientClosedRequest
	}
	if req != nil {
		if status := proxyContextResponseStatus(req.Context()); status > 0 {
			return status
		}
	}
	status := proxyResponseStatus(w, 0)
	if status > 0 {
		return status
	}
	if req != nil && req.Context().Err() != nil {
		return proxyStatusClientClosedRequest
	}
	return http.StatusOK
}

func onProxyResponse(res *http.Response) error {
	if err := maybeBufferProxyResponseBody(res); err != nil {
		return err
	}
	if err := maybeInjectBotDefenseTelemetry(res); err != nil {
		return err
	}
	annotateWAFHit(res)
	applyCacheHeaders(res)
	applyRouteResponseHeaders(res)
	applyProxyStickySessionCookie(res)
	if err := maybeCompressProxyResponse(res); err != nil {
		return err
	}
	sanitizeProxyLiveResponseHeaders(res)
	return nil
}

func maybeInjectBotDefenseTelemetry(res *http.Response) error {
	rt, _ := selectBotDefenseRuntime(currentBotDefenseRuntime(), res.Request)
	if !canInjectBotDefenseTelemetry(rt, res.Request, res) {
		return nil
	}
	if err := bottelemetry.BufferResponseBodyWithLimit(res, rt.DeviceSignals.InvisibleMaxBodyBytes); err != nil {
		if errors.Is(err, io.ErrShortBuffer) {
			// Too large for the script: the response goes out as it is.
			return nil
		}
		return err
	}
	body, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}
	_ = res.Body.Close()

	maxAge := int(rt.ChallengeTTL.Seconds())
	updated, changed := bottelemetry.InjectHTML(body, botDefenseTelemetryCookieName(rt), maxAge)
	if !changed {
		res.Body = io.NopCloser(bytes.NewReader(body))
		res.ContentLength = int64(len(body))
		return nil
	}
	res.Body = io.NopCloser(bytes.NewReader(updated))
	res.ContentLength = int64(len(updated))
	if res.Header != nil {
		res.Header.Set("Content-Length", strconv.FormatInt(res.ContentLength, 10))
		res.Header.Del("ETag")
		// Ranges of the file would not match the changed body, and an If-Range
		// with the date of the file would ask for one.
		res.Header.Del("Last-Modified")
		res.Header.Del("Accept-Ranges")
		res.Header.Set("X-Tukuyomi-Bot-Telemetry", "injected")
	}
	return nil
}

func applyProxyStickySessionCookie(res *http.Response) {
	if res == nil || res.Request == nil {
		return
	}
	selection, ok := proxyRouteTransportSelectionFromContext(res.Request.Context())
	if !ok || !selection.StickySession.Enabled {
		return
	}
	stickyID := strings.TrimSpace(selection.StickyTargetID)
	if stickyID == "" {
		stickyID = selection.SelectedUpstream
	}
	cookie := proxystickysession.Cookie(selection.StickySession, stickyID, time.Now().UTC())
	if cookie == nil {
		return
	}
	res.Header.Add("Set-Cookie", cookie.String())
}

func applyRouteResponseHeaders(res *http.Response) {
	if res == nil || res.Request == nil {
		return
	}
	classification, ok := proxyRouteClassificationFromContext(res.Request.Context())
	if !ok {
		return
	}
	applyProxyRouteHeaders(res.Header, classification.ResponseHeaderOps)
}

func annotateWAFHit(res *http.Response) {
	if res == nil || res.Request == nil {
		return
	}

	ctx := res.Request.Context()
	wafHit, rid := proxyContextWAFDebug(ctx)
	if !wafHit {
		return
	}
	if cfg := currentProxyConfig(); cfg.ExposeWAFDebugHeaders && res.Header != nil {
		res.Header.Set("X-WAF-Hit", "1")
		if rid != "" {
			res.Header.Set("X-WAF-RuleIDs", rid)
		}
	}

	reqID := proxyContextRequestID(ctx)
	ip := proxyContextClientIP(ctx)
	country := proxyContextCountry(ctx)
	path := res.Request.URL.Path
	status := res.StatusCode
	evt := map[string]any{
		"ts":       time.Now().UTC().Format(time.RFC3339Nano),
		"service":  "coraza",
		"level":    "INFO",
		"event":    "waf_hit_allow",
		"req_id":   reqID,
		"trace_id": observability.TraceIDFromContext(ctx),
		"ip":       ip,
		"country":  country,
		"path":     path,
		"rules":    rid,
		"status":   status,
	}
	appendProxyRouteLogFields(evt, res.Request)
	emitJSONLog(evt)
}

func applyCacheHeaders(res *http.Response) {
	rs := cacheconf.Get()
	if rs == nil || res == nil || res.Request == nil {
		return
	}

	method := res.Request.Method
	if method != http.MethodGet && method != http.MethodHead {
		return
	}

	if rule := rs.MatchURL(res.Request.Host, res.Request.TLS != nil, method, res.Request.URL); rule != nil {
		ttl := rule.TTL
		if ttl <= 0 {
			ttl = 600
		}

		h := res.Header
		h.Set("X-Tukuyomi-Cacheable", "1")
		h.Set("X-Accel-Expires", strconv.Itoa(ttl))
		for _, name := range proxyEffectiveResponseCacheVary(rule.Vary) {
			proxycompression.AppendVaryHeader(h, name)
		}
	}
	// The cache compares the headers sent upstream with the client's before
	// it stores the response.
	if state, ok := proxyRequestContextStateFromContext(res.Request.Context()); ok {
		state.CacheUpstreamRequest = res.Request
		state.CacheUpstreamVary = proxycompression.ParseVaryHeader(res.Header.Values("Vary"))
	}
}

var proxyResponseCompressionRuntimeMetrics proxycompression.Metrics

func proxyEffectiveResponseCacheVary(vary []string) []string {
	out := append([]string(nil), vary...)
	cfg := currentProxyConfig()
	if proxycompression.Enabled(cfg.ResponseCompression) {
		out = proxycompression.AppendVaryValue(out, "Accept-Encoding")
	}
	return out
}

func maybeCompressProxyResponse(res *http.Response) error {
	cfg := currentProxyConfig()
	compressionCfg := cfg.ResponseCompression
	if !proxycompression.Enabled(compressionCfg) || res == nil || res.Header == nil || res.Request == nil {
		return nil
	}
	if isDirectStaticResponse(res) {
		return nil
	}
	if shouldStreamProxyResponseBody(res.Request) {
		proxyResponseCompressionRuntimeMetrics.RecordSkipped(proxycompression.SkipTransform)
		return nil
	}
	proxycompression.AppendVaryHeader(res.Header, "Accept-Encoding")
	if !proxycompression.HasEntityBody(res.Request.Method, res.StatusCode) {
		proxyResponseCompressionRuntimeMetrics.RecordSkipped(proxycompression.SkipBodyless)
		return nil
	}
	// Content-Range counts the bytes of the form that was selected, which a
	// compressed part would no longer be.
	if res.StatusCode == http.StatusPartialContent {
		proxyResponseCompressionRuntimeMetrics.RecordSkipped(proxycompression.SkipTransform)
		return nil
	}
	if proxycompression.IsUpgrade(res) {
		proxyResponseCompressionRuntimeMetrics.RecordSkipped(proxycompression.SkipUpgrade)
		return nil
	}
	if proxycompression.HasNoTransform(res.Header) {
		proxyResponseCompressionRuntimeMetrics.RecordSkipped(proxycompression.SkipTransform)
		return nil
	}
	clientReq := res.Request
	if state, ok := proxyRequestContextStateFromContext(res.Request.Context()); ok && state.ClientRequest != nil {
		clientReq = state.ClientRequest
	}
	algorithm, ok := proxycompression.SelectAlgorithm(clientReq, compressionCfg)
	if !ok {
		proxyResponseCompressionRuntimeMetrics.RecordSkipped(proxycompression.SkipClient)
		return nil
	}
	if proxycompression.AlreadyEncoded(res.Header) {
		proxyResponseCompressionRuntimeMetrics.RecordSkipped(proxycompression.SkipEncoded)
		return nil
	}

	body, err := io.ReadAll(res.Body)
	if err != nil {
		return err
	}
	_ = res.Body.Close()
	proxycompression.RestoreResponseBody(res, body)

	if int64(len(body)) < compressionCfg.MinBytes {
		proxyResponseCompressionRuntimeMetrics.RecordSkipped(proxycompression.SkipSmall)
		return nil
	}
	if !proxycompression.AllowsMIMEType(compressionCfg, res.Header.Get("Content-Type"), body) {
		proxyResponseCompressionRuntimeMetrics.RecordSkipped(proxycompression.SkipMIME)
		return nil
	}

	compressed, err := proxycompression.CompressBody(algorithm, body)
	if err != nil {
		return err
	}
	if len(compressed) >= len(body) {
		proxyResponseCompressionRuntimeMetrics.RecordSkipped(proxycompression.SkipSmall)
		return nil
	}

	proxycompression.RestoreResponseBody(res, compressed)
	res.Header.Set("Content-Encoding", algorithm)
	res.Header.Del("Content-MD5")
	res.Header.Del("Accept-Ranges")
	proxycompression.WeakenETag(res.Header)

	proxyResponseCompressionRuntimeMetrics.RecordCompressed(algorithm, int64(len(body)), int64(len(compressed)))
	return nil
}

func proxyResponseCompressionStatusSnapshot() proxycompression.Status {
	return proxyResponseCompressionRuntimeMetrics.Snapshot()
}

func ensureProxyRequestID(c *proxyServeContext) string {
	if c == nil || c.Request == nil {
		return ""
	}
	reqID := c.Request.Header.Get("X-Request-ID")
	if !isSafeInboundRequestID(reqID) {
		reqID = genReqID()
		c.Request.Header.Set("X-Request-ID", reqID)
	}
	if c.Writer != nil {
		c.Writer.Header().Set("X-Request-ID", reqID)
	}

	return reqID
}

func selectWAFEngine(reqHost string, reqPaths requestpath.Paths, tls bool) waf.Engine {
	wafEngine := waf.GetBaseEngine()
	mr := bypassconf.Match(reqHost, reqPaths, tls)
	switch mr.Action {
	case bypassconf.ACTION_BYPASS:
		return nil
	case bypassconf.ACTION_RULE:
		log.Printf("[BYPASS][RULE] host=%s path=%s extra=%s", reqHost, reqPaths.Literal, mr.ExtraRule)
		ruleWAF, err := waf.GetEngineForExtraRule(mr.ExtraRule)
		if err != nil {
			log.Printf("[BYPASS][RULE][WARN] %v (fallback=default-rules)", err)
			return withBypassRequestBodyOptions(wafEngine, mr.RequestBody)
		}

		return withBypassRequestBodyOptions(ruleWAF, mr.RequestBody)
	default:
		return withBypassRequestBodyOptions(wafEngine, mr.RequestBody)
	}
}

func withBypassRequestBodyOptions(engine waf.Engine, opts *bypassconf.RequestBodyOptions) waf.Engine {
	if engine == nil || opts == nil {
		return engine
	}
	return waf.WithRequestBodyOverride(engine, waf.RequestBodyOverride{
		Skip:              opts.Skip,
		InspectLimitBytes: opts.InspectLimitBytes,
	})
}

func setWAFContext(c *proxyServeContext, reqID, clientIP, country, countrySource string, wafHit bool, ruleIDs string) {
	if c == nil || c.Request == nil {
		return
	}
	req, state := ensureProxyRequestContextState(c.Request)
	state.RequestID = reqID
	state.ClientIP = clientIP
	state.Country = country
	state.CountrySource = countrySource
	state.WAFHit = wafHit
	state.WAFRuleIDs = ruleIDs
	c.Request = req
}

func attachProxyRouteTransportSelection(c *proxyServeContext, classification proxyRouteClassification, reqID, clientIP, country string) bool {
	if c == nil || c.Request == nil {
		return false
	}
	selection, err := resolveProxyRouteTransportSelection(c.Request, classification, proxyRuntimeHealth())
	if err == nil {
		ctx := withProxyRouteTransportSelection(c.Request.Context(), selection)
		if ctx != c.Request.Context() {
			c.Request = c.Request.WithContext(ctx)
		}
		return true
	}
	currentProxyErrorResponse().Write(c.Writer, c.Request)
	evt := map[string]any{
		"ts":       time.Now().UTC().Format(time.RFC3339Nano),
		"service":  "coraza",
		"level":    "ERROR",
		"event":    "proxy_target_selection_error",
		"req_id":   reqID,
		"trace_id": observability.TraceIDFromContext(c.Request.Context()),
		"ip":       clientIP,
		"country":  country,
		"path":     c.Request.URL.Path,
		"status":   proxyResponseStatus(c.Writer, http.StatusBadGateway),
		"error":    err.Error(),
	}
	appendProxyRouteLogFields(evt, c.Request)
	appendProxyTransferLogFields(evt, c.Request, c.Writer)
	emitJSONLogAndAppendEvent(evt)
	c.Abort()
	return false
}

func ProxyHandler(c *gin.Context) {
	pc := newProxyServeContextFromGin(c)
	serveProxyRequest(pc)
	pc.SyncGinContext()
}

func ServeProxyHTTP(w http.ResponseWriter, r *http.Request) {
	serveProxyRequest(newProxyServeContext(w, r))
}

const maxRequestContentTypeBytes = 4096

var (
	// requestHostRejectedTotal counts Host rejections by the proxy.
	// HTTP/1 counts invalid hosts as parse errors.
	requestHostRejectedTotal atomic.Uint64
	// requestHeaderLimitRejectedTotal counts public requests rejected because
	// they carried more header field values than server.max_header_count.
	requestHeaderLimitRejectedTotal atomic.Uint64
	// requestCookieLimitRejectedTotal counts public requests rejected because
	// their Cookie values exceeded server.max_cookie_bytes or
	// server.max_cookie_pairs.
	requestCookieLimitRejectedTotal atomic.Uint64
	// requestContentTypeLimitRejectedTotal counts requests whose Content-Type
	// values exceeded maxRequestContentTypeBytes in total.
	requestContentTypeLimitRejectedTotal atomic.Uint64
	// lastRequestHeaderLimitWarning and lastRequestCookieLimitWarning hold the
	// UnixNano time of the last rejection warning of each kind, so a flood of
	// such requests logs at most once a minute.
	lastRequestHeaderLimitWarning atomic.Int64
	lastRequestCookieLimitWarning atomic.Int64
	// lastRequestHostWarning and lastRequestContentTypeLimitWarning do the
	// same for Host and Content-Type.
	lastRequestHostWarning             atomic.Int64
	lastRequestContentTypeLimitWarning atomic.Int64
)

// RejectInvalidRequestHost answers 400 for an invalid Host or :authority
// and reports whether it did. HTTP/1 checks the Host while parsing.
func RejectInvalidRequestHost(w http.ResponseWriter, r *http.Request) bool {
	if w == nil || r == nil || ValidRequestHost(r.Host) {
		return false
	}
	requestHostRejectedTotal.Add(1)
	logRejectedRequestHeaders(&lastRequestHostWarning, "[PROXY][HOST][WARN]", r.RemoteAddr, "Host", maxRequestHostBytes)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusBadRequest)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid Host header"})
	return true
}

// RequestHeaderLimits bounds what a public request may carry before the WAF
// sees it. A field <= 0 means its default, so a handler built before the
// config is applied still checks.
type RequestHeaderLimits struct {
	MaxCount       int
	MaxCookieBytes int
	MaxCookiePairs int
}

// RejectExcessRequestHeaders answers 431 when r carries more header field
// values than limits.MaxCount, or Cookie values over limits.MaxCookieBytes or
// limits.MaxCookiePairs, and reports whether it did. The public listener calls
// it before the concurrency guards and the WAF, whose cost grows with every
// header value and, far faster, with every cookie byte and pair. Values are
// counted, not names, so repeating one name does not get around the limit.
// It also answers 431 when the Content-Type values together exceed
// maxRequestContentTypeBytes.
func RejectExcessRequestHeaders(w http.ResponseWriter, r *http.Request, limits RequestHeaderLimits) bool {
	if w == nil || r == nil {
		return false
	}
	if limits.MaxCount <= 0 {
		limits.MaxCount = config.DefaultServerMaxHeaderCount
	}
	if limits.MaxCookieBytes <= 0 {
		limits.MaxCookieBytes = config.DefaultServerMaxCookieBytes
	}
	if limits.MaxCookiePairs <= 0 {
		limits.MaxCookiePairs = config.DefaultServerMaxCookiePairs
	}
	count := 0
	for _, values := range r.Header {
		count += len(values)
		if count > limits.MaxCount {
			break
		}
	}
	if count > limits.MaxCount {
		requestHeaderLimitRejectedTotal.Add(1)
		logRejectedRequestHeaders(&lastRequestHeaderLimitWarning, "[PROXY][HEADER_LIMIT][WARN]", r.RemoteAddr, "server.max_header_count", limits.MaxCount)
		writeRequestHeaderFieldsTooLarge(w)
		return true
	}
	if setting, limit := cookieLimitExceeded(r.Header["Cookie"], limits.MaxCookieBytes, limits.MaxCookiePairs); setting != "" {
		requestCookieLimitRejectedTotal.Add(1)
		logRejectedRequestHeaders(&lastRequestCookieLimitWarning, "[PROXY][COOKIE_LIMIT][WARN]", r.RemoteAddr, setting, limit)
		writeRequestHeaderFieldsTooLarge(w)
		return true
	}
	remaining := maxRequestContentTypeBytes
	for _, value := range r.Header["Content-Type"] {
		if len(value) > remaining {
			requestContentTypeLimitRejectedTotal.Add(1)
			logRejectedRequestHeaders(&lastRequestContentTypeLimitWarning, "[PROXY][CONTENT_TYPE_LIMIT][WARN]", r.RemoteAddr, "Content-Type", maxRequestContentTypeBytes)
			writeRequestHeaderFieldsTooLarge(w)
			return true
		}
		remaining -= len(value)
	}
	return false
}

// cookieLimitExceeded returns the setting whose limit values exceed and that
// limit, or "" when they fit. Several HTTP/1 Cookie lines are summed. It stops
// at the first limit exceeded.
//
// A pair is a ";"-separated fragment that is not empty after trimming ASCII
// control characters and spaces, the same trim the WAF (Coraza
// internal/cookies) uses before it adds a fragment to REQUEST_COOKIES. A wider
// trim such as strings.TrimSpace would let fragments of Unicode spaces through
// uncounted while the WAF still inspects each of them. Fragments that are only
// "=" are counted here and skipped by the WAF, which errs on the safe side.
func cookieLimitExceeded(values []string, maxBytes, maxPairs int) (string, int) {
	total, pairs := 0, 0
	for _, value := range values {
		total += len(value)
		if total > maxBytes {
			return "server.max_cookie_bytes", maxBytes
		}
		for rest := value; rest != ""; {
			var part string
			part, rest, _ = strings.Cut(rest, ";")
			if cookieFragmentEmpty(part) {
				continue
			}
			pairs++
			if pairs > maxPairs {
				return "server.max_cookie_pairs", maxPairs
			}
		}
	}
	return "", 0
}

// cookieFragmentEmpty reports whether part holds only ASCII control
// characters and spaces (bytes <= 0x20 and 0x7f).
func cookieFragmentEmpty(part string) bool {
	for i := 0; i < len(part); i++ {
		if part[i] > 0x20 && part[i] != 0x7f {
			return false
		}
	}
	return true
}

func writeRequestHeaderFieldsTooLarge(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusRequestHeaderFieldsTooLarge)
	_ = json.NewEncoder(w).Encode(map[string]any{"error": "request header fields too large"})
}

// logRejectedRequestHeaders logs the peer of a rejected request and the
// exceeded setting at most once a minute per kind. It does not log header
// names, values or cookies, which the client controls.
// For fixed limits, setting is "Host" or "Content-Type".
func logRejectedRequestHeaders(last *atomic.Int64, tag string, remoteAddr string, setting string, limit int) {
	now := time.Now().UnixNano()
	prev := last.Load()
	if now-prev < int64(time.Minute) || !last.CompareAndSwap(prev, now) {
		return
	}
	peer := strings.TrimSpace(remoteAddr)
	if host, _, err := net.SplitHostPort(peer); err == nil {
		peer = host
	}
	switch setting {
	case "Host":
		log.Printf("%s rejected a request from %s with an invalid Host (400, maximum %d bytes)", tag, peer, limit)
	case "Content-Type":
		log.Printf("%s rejected a request from %s over the Content-Type limit of %d bytes (431)", tag, peer, limit)
	default:
		log.Printf("%s rejected a request from %s over %s=%d (431); raise it if legitimate clients send more", tag, peer, setting, limit)
	}
}

func newProxyServeContext(w http.ResponseWriter, r *http.Request) *proxyServeContext {
	return proxyserve.New(w, r)
}

func newProxyServeContextFromGin(c *gin.Context) *proxyServeContext {
	return proxyserve.NewFromGin(c)
}

func serveProxyRequest(c *proxyServeContext) {
	if c == nil || c.Writer == nil || c.Request == nil {
		return
	}
	reqID := ensureProxyRequestID(c)
	clientIP, peerTrusted := resolveProxyClientIP(c.Request)
	requestMetadataCtx := requestmeta.NewResolverContext(clientIP)
	requestMetadataCtx.PeerTrusted = peerTrusted
	if err := requestmeta.RunResolvers(c.Request, newRequestMetadataResolvers(), requestMetadataCtx); err != nil {
		c.JSON(http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	country := requestMetadataCtx.Country
	countrySource := requestMetadataCtx.CountrySource
	c.Request = attachProxyRequestBodyCounter(c.Request)
	setWAFContext(c, reqID, clientIP, country, countrySource, false, "")
	proxyCfg := currentProxyConfig()
	routeClassification, err := resolveProxyRouteClassificationWithHealth(c.Request, proxyCfg, proxyRuntimeHealth())
	if err != nil {
		currentProxyErrorResponse().Write(c.Writer, c.Request)
		evt := map[string]any{
			"ts":       time.Now().UTC().Format(time.RFC3339Nano),
			"service":  "coraza",
			"level":    "ERROR",
			"event":    "proxy_route_error",
			"req_id":   reqID,
			"trace_id": observability.TraceIDFromContext(c.Request.Context()),
			"ip":       clientIP,
			"country":  country,
			"path":     c.Request.URL.Path,
			"status":   proxyResponseStatus(c.Writer, http.StatusBadGateway),
			"error":    err.Error(),
		}
		appendProxyRouteLogFields(evt, c.Request)
		appendProxyTransferLogFields(evt, c.Request, c.Writer)
		emitJSONLogAndAppendEvent(evt)
		c.Abort()
		return
	}
	if ctx := withProxyRouteClassification(c.Request.Context(), routeClassification); ctx != c.Request.Context() {
		c.Request = c.Request.WithContext(ctx)
	}
	auditTrail := newSecurityAuditTrail(c.Request, reqID, clientIP, country)
	if auditTrail != nil {
		auditTrail.CountrySource = countrySource
	}
	if auditTrail != nil {
		defer func() {
			auditTrail.FinalizeHTTP(c.Request, c.Writer)
		}()
	}
	proxyServed := false
	defer func() {
		if proxyServed {
			emitProxyAccessLog(c.Request, c.Writer, reqID, clientIP, country)
		}
	}()
	if routeClassification.LogSelection {
		evt := map[string]any{
			"ts":             time.Now().UTC().Format(time.RFC3339Nano),
			"service":        "coraza",
			"level":          "INFO",
			"event":          "proxy_route",
			"req_id":         reqID,
			"trace_id":       observability.TraceIDFromContext(c.Request.Context()),
			"ip":             clientIP,
			"country":        country,
			"country_source": countrySource,
			"path":           c.Request.URL.Path,
		}
		appendProxyRouteLogFields(evt, c.Request)
		emitJSONLogAndAppendEvent(evt)
	}
	routeAccessIP := proxyRouteAccessSourceIP(c.Request)
	if allowed, accessRoute, reason, matchedCIDR := proxyRouteAccessRulesAllowed(routeClassification.AccessRules, routeAccessIP); !allowed {
		if auditTrail != nil {
			auditTrail.setTerminal("proxy_route_access", "proxy_route_access_block", "blocked", http.StatusForbidden)
		}
		evt := map[string]any{
			"ts":              time.Now().UTC().Format(time.RFC3339Nano),
			"service":         "coraza",
			"level":           "WARN",
			"event":           "proxy_route_access_block",
			"req_id":          reqID,
			"trace_id":        observability.TraceIDFromContext(c.Request.Context()),
			"ip":              clientIP,
			"country":         country,
			"country_source":  countrySource,
			"path":            c.Request.URL.Path,
			"status":          http.StatusForbidden,
			"reason":          reason,
			"route_access_ip": routeAccessIP,
			"access_route":    accessRoute,
		}
		if matchedCIDR != "" {
			evt["matched_cidr"] = matchedCIDR
		}
		appendProxyRouteLogFields(evt, c.Request)
		emitJSONLogAndAppendEvent(evt)
		c.Header("Cache-Control", "no-store")
		c.Header("Pragma", "no-cache")
		c.Header("X-Content-Type-Options", "nosniff")
		c.JSON(http.StatusForbidden, gin.H{"error": "route source forbidden"})
		c.Abort()
		return
	}
	if gate := currentEdgeProxyGateState(); gate.Locked {
		if !proxyRouteMayBypassEdgeDeviceApprovalGate(routeClassification) {
			c.JSON(http.StatusServiceUnavailable, map[string]any{
				"error":  "edge device is not approved by Center",
				"reason": gate.Reason,
			})
			c.Abort()
			return
		}
		if !ensureProxyRouteTransportSelection(c, routeClassification, reqID, clientIP, country) {
			return
		}
		routeSelection, _ := proxyRouteTransportSelectionFromContext(c.Request.Context())
		if !proxyRouteBypassesEdgeDeviceApprovalGate(routeClassification, routeSelection) {
			c.JSON(http.StatusServiceUnavailable, map[string]any{
				"error":  "edge device is not approved by Center",
				"reason": gate.Reason,
			})
			c.Abort()
			return
		}
	}

	if IsCountryBlocked(c.Request.Host, c.Request.TLS != nil, country) {
		if auditTrail != nil {
			auditTrail.recordCountryBlock(http.StatusForbidden, country)
			auditTrail.setTerminal("country_block", "country_block", "blocked", http.StatusForbidden)
		}
		evt := map[string]any{
			"ts":             time.Now().UTC().Format(time.RFC3339Nano),
			"service":        "coraza",
			"level":          "WARN",
			"event":          "country_block",
			"req_id":         reqID,
			"trace_id":       observability.TraceIDFromContext(c.Request.Context()),
			"ip":             clientIP,
			"country":        country,
			"country_source": countrySource,
			"path":           c.Request.URL.Path,
			"status":         http.StatusForbidden,
		}
		appendProxyRouteLogFields(evt, c.Request)
		emitJSONLogAndAppendEvent(evt)
		c.AbortWithStatus(http.StatusForbidden)
		return
	}

	requestSecurityCtx := newRequestSecurityPluginContext(reqID, clientIP, country, time.Now().UTC())
	requestSecurityCtx.CountrySource = countrySource
	requestSecurityCtx.RequestHost = c.Request.Host
	requestSecurityCtx.RequestTLS = c.Request.TLS != nil
	requestSecurityCtx.AuditTrail = auditTrail
	requestSecurityPlugins := newRequestSecurityPlugins()
	if !runRequestSecurityPlugins(c, requestSecurityPluginPhasePreWAF, requestSecurityPlugins, requestSecurityCtx) {
		return
	}
	semanticEval := requestSecurityCtx.Semantic
	requestRiskScore := requestSecurityRiskScore(requestSecurityCtx)

	rateDecision := EvaluateRateLimit(c.Request, clientIP, country, requestRiskScore, time.Now().UTC())
	if !rateDecision.Allowed {
		securityEvt := requestSecurityCtx.newSecurityEvent(c.Request, "rate_limit", "rate_limit", requestSecurityEventTypeRateLimited, requestSecurityEventActionBlock)
		securityEvt.Enforced = true
		securityEvt.Status = rateDecision.Status
		securityEvt.RiskScore = rateDecision.RiskScore
		securityEvt.Attributes = map[string]any{
			"policy_id":      rateDecision.PolicyID,
			"host_scope":     rateDecision.HostScope,
			"limit":          rateDecision.Limit,
			"base_limit":     rateDecision.BaseLimit,
			"window_sec":     rateDecision.WindowSeconds,
			"retry_after":    rateDecision.RetryAfterSeconds,
			"rl_key_hash":    rateDecision.Key,
			"key_by":         rateDecision.KeyBy,
			"adaptive":       rateDecision.Adaptive,
			"semantic_score": semanticEval.Score,
			"bot_risk_score": requestSecurityCtx.BotSuspicionScore,
		}
		if len(requestSecurityCtx.BotSuspicionSignals) > 0 {
			securityEvt.Attributes["bot_signals"] = append([]string(nil), requestSecurityCtx.BotSuspicionSignals...)
		}
		requestSecurityCtx.publishSecurityEvent(securityEvt)

		effectiveRateDecision := rateDecision
		responseStatus := rateDecision.Status
		promotedToQuarantine := requestSecurityCtx.RateLimitFeedback.Promoted && !requestSecurityCtx.RateLimitFeedback.DryRun
		if promotedToQuarantine {
			if botRT := currentBotDefenseRuntime(); botRT != nil && botRT.Quarantine.StatusCode > 0 {
				responseStatus = botRT.Quarantine.StatusCode
				effectiveRateDecision.Status = responseStatus
			}
		}
		if auditTrail != nil {
			auditTrail.recordRateLimit(effectiveRateDecision, semanticEval.Score, requestSecurityCtx.BotSuspicionScore, requestSecurityCtx.RateLimitFeedback)
			if promotedToQuarantine {
				auditTrail.setTerminal("rate_limit_feedback", requestSecurityEventTypeRateLimitPromotion, "quarantine", responseStatus)
			} else {
				auditTrail.setTerminal("rate_limit", "rate_limited", "rate_limited", responseStatus)
			}
		}
		evt := map[string]any{
			"ts":             time.Now().UTC().Format(time.RFC3339Nano),
			"service":        "coraza",
			"level":          "WARN",
			"event":          "rate_limited",
			"req_id":         reqID,
			"trace_id":       observability.TraceIDFromContext(c.Request.Context()),
			"ip":             clientIP,
			"country":        country,
			"country_source": countrySource,
			"path":           c.Request.URL.Path,
			"status":         responseStatus,
			"policy_id":      rateDecision.PolicyID,
			"host_scope":     rateDecision.HostScope,
			"limit":          rateDecision.Limit,
			"base_limit":     rateDecision.BaseLimit,
			"window_sec":     rateDecision.WindowSeconds,
			"rl_key_hash":    rateDecision.Key,
			"key_by":         rateDecision.KeyBy,
			"adaptive":       rateDecision.Adaptive,
			"risk_score":     rateDecision.RiskScore,
			"semantic_score": semanticEval.Score,
			"bot_risk_score": requestSecurityCtx.BotSuspicionScore,
		}
		if len(requestSecurityCtx.BotSuspicionSignals) > 0 {
			evt["bot_signals"] = strings.Join(requestSecurityCtx.BotSuspicionSignals, ",")
		}
		if requestSecurityCtx.RateLimitFeedback.Promoted {
			evt["quarantine_promoted"] = true
			evt["quarantine_promotion_dry_run"] = requestSecurityCtx.RateLimitFeedback.DryRun
			evt["quarantine_promotion_strikes"] = requestSecurityCtx.RateLimitFeedback.Strikes
		}
		appendProxyRouteLogFields(evt, c.Request)
		emitJSONLogAndAppendEvent(evt)
		if !promotedToQuarantine {
			c.Header("Retry-After", strconv.Itoa(rateDecision.RetryAfterSeconds))
		}
		c.AbortWithStatus(responseStatus)
		return
	}

	wafEngine := selectWAFEngine(c.Request.Host, requestpath.FromURL(c.Request.URL), c.Request.TLS != nil)
	if wafEngine == nil {
		if rejectProxyRequestPath(c, routeClassification, auditTrail, reqID, clientIP, country, countrySource) {
			return
		}
		if err := waf.CheckRequestBodyPresence(c.Request); err != nil {
			writeProxyRequestBodyReadError(c.Writer, c.Request, err)
			return
		}
		defer closeSpooledRequestBody(c.Request)
		if err := maybeBufferProxyRequestBody(c.Request); err != nil {
			c.JSON(bufferedProxyRequestBodyErrorStatus(err), map[string]any{"error": err.Error()})
			return
		}
		if !ensureProxyRouteTransportSelection(c, routeClassification, reqID, clientIP, country) {
			return
		}
		proxyServed = true
		ServeProxyWithCacheHTTP(c.Writer, c.Request)
		return
	}

	wafDecision, err := wafEngine.InspectRequest(c.Request)
	if err != nil {
		log.Printf("[WAF][%s][WARN] %v", wafEngine.Name(), err)
	}
	ruleIDs := unique(wafDecision.RuleIDs)
	setWAFContext(c, reqID, clientIP, country, countrySource, wafDecision.Hit, strings.Join(ruleIDs, ","))

	if it := wafDecision.Interruption; it != nil {
		primaryMatch, havePrimaryMatch := wafmatch.SelectPrimary(wafDecision.Matches, it.RuleID, maxDBMatchedValueBytes)
		securityEvt := requestSecurityCtx.newSecurityEvent(c.Request, "waf", "waf", requestSecurityEventTypeWAFBlock, requestSecurityEventActionBlock)
		securityEvt.Phase = "waf"
		securityEvt.Enforced = true
		securityEvt.Status = it.Status
		securityEvt.Attributes = map[string]any{
			"rule_id":          it.RuleID,
			"matched_rule_ids": unique(ruleIDs),
		}
		if wafDecision.RequestBody.Reason != "" {
			securityEvt.Attributes["request_body_reason"] = wafDecision.RequestBody.Reason
		}
		if havePrimaryMatch {
			if primaryMatch.Variable != "" {
				securityEvt.Attributes["matched_variable"] = primaryMatch.Variable
			}
			if primaryMatch.Value != "" {
				securityEvt.Attributes["matched_value"] = logredact.MatchedValue(primaryMatch.Value)
			}
		}
		requestSecurityCtx.publishSecurityEvent(securityEvt)
		if auditTrail != nil {
			wafNodeIDs := auditTrail.recordWAFMatches(wafDecision.Matches)
			auditTrail.recordWAFBlock(it.RuleID, it.Status, wafNodeIDs)
			auditTrail.setTerminal("waf", "waf_block", "blocked", it.Status)
		}
		evt := map[string]any{
			"ts":             time.Now().UTC().Format(time.RFC3339Nano),
			"service":        "coraza",
			"level":          "WARN",
			"event":          "waf_block",
			"req_id":         reqID,
			"trace_id":       observability.TraceIDFromContext(c.Request.Context()),
			"ip":             clientIP,
			"country":        country,
			"country_source": countrySource,
			"path":           c.Request.URL.Path,
			"rule_id":        it.RuleID,
			"status":         it.Status,
		}
		if wafDecision.RequestBody.Reason != "" {
			evt["request_body_reason"] = wafDecision.RequestBody.Reason
		}
		if havePrimaryMatch {
			// null tells the event from one of a version without the field.
			evt["matched_rule_id"] = nil
			if primaryMatch.RuleID > 0 {
				evt["matched_rule_id"] = primaryMatch.RuleID
				evt["matched_rule_phase"] = primaryMatch.RulePhase
			}
			if primaryMatch.Variable != "" {
				evt["matched_variable"] = primaryMatch.Variable
			}
			if primaryMatch.Value != "" {
				evt["matched_value"] = logredact.MatchedValue(primaryMatch.Value)
			}
		}
		appendProxyRouteLogFields(evt, c.Request)
		emitJSONLogAndAppendEvent(evt)
		c.AbortWithStatus(it.Status)
		return
	}
	if it := wafDecision.RequestBody.DryRun; it != nil {
		primaryMatch, havePrimaryMatch := wafmatch.SelectPrimary(wafDecision.Matches, it.RuleID, maxDBMatchedValueBytes)
		securityEvt := requestSecurityCtx.newSecurityEvent(c.Request, "waf", "waf", requestSecurityEventTypeWAFBlockDryRun, requestSecurityEventActionWouldBlock)
		securityEvt.Phase = "waf"
		securityEvt.DryRun = true
		securityEvt.Status = it.Status
		securityEvt.Attributes = map[string]any{
			"rule_id":             it.RuleID,
			"matched_rule_ids":    unique(ruleIDs),
			"request_body_reason": wafDecision.RequestBody.Reason,
		}
		if havePrimaryMatch {
			if primaryMatch.Variable != "" {
				securityEvt.Attributes["matched_variable"] = primaryMatch.Variable
			}
			if primaryMatch.Value != "" {
				securityEvt.Attributes["matched_value"] = logredact.MatchedValue(primaryMatch.Value)
			}
		}
		requestSecurityCtx.publishSecurityEvent(securityEvt)
		evt := map[string]any{
			"ts":                  time.Now().UTC().Format(time.RFC3339Nano),
			"service":             "coraza",
			"level":               "WARN",
			"event":               "waf_block_dry_run",
			"req_id":              reqID,
			"trace_id":            observability.TraceIDFromContext(c.Request.Context()),
			"ip":                  clientIP,
			"country":             country,
			"country_source":      countrySource,
			"path":                c.Request.URL.Path,
			"rule_id":             it.RuleID,
			"status":              it.Status,
			"dry_run":             true,
			"request_body_reason": wafDecision.RequestBody.Reason,
		}
		if havePrimaryMatch {
			// null tells the event from one of a version without the field.
			evt["matched_rule_id"] = nil
			if primaryMatch.RuleID > 0 {
				evt["matched_rule_id"] = primaryMatch.RuleID
				evt["matched_rule_phase"] = primaryMatch.RulePhase
			}
			if primaryMatch.Variable != "" {
				evt["matched_variable"] = primaryMatch.Variable
			}
			if primaryMatch.Value != "" {
				evt["matched_value"] = logredact.MatchedValue(primaryMatch.Value)
			}
		}
		appendProxyRouteLogFields(evt, c.Request)
		emitJSONLogAndAppendEvent(evt)
	}
	if rejectProxyRequestPath(c, routeClassification, auditTrail, reqID, clientIP, country, countrySource) {
		return
	}

	defer closeSpooledRequestBody(c.Request)
	if err := maybeBufferProxyRequestBody(c.Request); err != nil {
		c.JSON(bufferedProxyRequestBodyErrorStatus(err), map[string]any{"error": err.Error()})
		return
	}
	if !ensureProxyRouteTransportSelection(c, routeClassification, reqID, clientIP, country) {
		return
	}
	proxyServed = true
	ServeProxyWithCacheHTTP(c.Writer, c.Request)
}

// rejectProxyRequestPath answers 400 when the request path must not be
// forwarded and reports whether it did. It is called once the WAF has decided,
// so that the WAF still answers and records the attacks that it knows.
func rejectProxyRequestPath(c *proxyServeContext, classification proxyRouteClassification, auditTrail *securityAuditTrail, reqID, clientIP, country, countrySource string) bool {
	if classification.PathRefusal == "" {
		return false
	}
	if auditTrail != nil {
		auditTrail.setTerminal("proxy_request_path", "proxy_request_path_block", "blocked", http.StatusBadRequest)
	}
	evt := map[string]any{
		"ts":             time.Now().UTC().Format(time.RFC3339Nano),
		"service":        "coraza",
		"level":          "WARN",
		"event":          "proxy_request_path_block",
		"req_id":         reqID,
		"trace_id":       observability.TraceIDFromContext(c.Request.Context()),
		"ip":             clientIP,
		"country":        country,
		"country_source": countrySource,
		"path":           c.Request.URL.Path,
		"status":         http.StatusBadRequest,
		"reason":         classification.PathRefusal,
	}
	appendProxyRouteLogFields(evt, c.Request)
	emitJSONLogAndAppendEvent(evt)
	c.Header("Cache-Control", "no-store")
	c.Header("Pragma", "no-cache")
	c.Header("X-Content-Type-Options", "nosniff")
	c.JSON(http.StatusBadRequest, map[string]any{"error": "invalid request path"})
	c.Abort()
	return true
}

func ensureProxyRouteTransportSelection(c *proxyServeContext, classification proxyRouteClassification, reqID, clientIP, country string) bool {
	if c == nil || c.Request == nil {
		return false
	}
	if _, ok := proxyRouteTransportSelectionFromContext(c.Request.Context()); ok {
		return true
	}
	return attachProxyRouteTransportSelection(c, classification, reqID, clientIP, country)
}

func proxyRouteMayBypassEdgeDeviceApprovalGate(classification proxyRouteClassification) bool {
	if classification.Source != proxyRouteResolutionRoute {
		return false
	}
	switch strings.TrimSpace(classification.RouteName) {
	case "center-api", "center-manage-api", "center-ui":
		return true
	default:
		return false
	}
}

func proxyRouteBypassesEdgeDeviceApprovalGate(classification proxyRouteClassification, selection proxyRouteTransportSelection) bool {
	if !proxyRouteMayBypassEdgeDeviceApprovalGate(classification) {
		return false
	}
	if strings.TrimSpace(selection.SelectedUpstream) != centerProtectedUpstreamName {
		return false
	}
	return proxyRouteTargetIsLocalLoopback(selection.Target)
}

func proxyRouteTargetIsLocalLoopback(target *url.URL) bool {
	if target == nil {
		return false
	}
	scheme := strings.ToLower(strings.TrimSpace(target.Scheme))
	if scheme != "http" && scheme != "https" {
		return false
	}
	host := strings.TrimSpace(target.Hostname())
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.IsLoopback()
}

func genReqID() string {
	return fmt.Sprintf("%x", time.Now().UnixNano())
}

// isSafeInboundRequestID reports whether a client-supplied X-Request-ID can be
// kept as this request's ID. The ID reaches logs, response headers and file
// names, so only short tokens of [A-Za-z0-9._:-] pass; anything else gets a
// generated ID instead.
func isSafeInboundRequestID(id string) bool {
	if id == "" || len(id) > maxDBRequestIDBytes {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '-', c == '_', c == '.', c == ':':
		default:
			return false
		}
	}
	return true
}

func unique(in []string) []string {
	m := map[string]struct{}{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := m[s]; !ok && s != "" {
			m[s] = struct{}{}
			out = append(out, s)
		}
	}

	return out
}

func emitJSONLog(obj map[string]any) {
	raw, err := encodeJSONLogRaw(obj)
	if err != nil {
		return
	}
	log.Println(string(raw))
	ObserveNotificationLogEvent(obj)
}

func emitJSONLogAndAppendEvent(obj map[string]any) {
	raw, err := encodeJSONLogRaw(obj)
	if err != nil {
		return
	}
	enqueueEncodedWAFEvent(raw)
}

func encodeJSONLogRaw(obj map[string]any) ([]byte, error) {
	return json.Marshal(obj)
}

func proxyRuntimeHealth() *upstreamHealthMonitor {
	rt := proxyRuntimeInstance()
	if rt == nil {
		return nil
	}
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	return rt.health
}

func releaseProxyRouteSelection(selection proxyRouteTransportSelection) {
	if selection.HealthKey == "" {
		return
	}
	if health := proxyRuntimeHealth(); health != nil {
		health.ReleaseTarget(selection.HealthKey)
	}
}

func appendEncodedEventsToDB(raws [][]byte) error {
	if len(raws) == 0 {
		return nil
	}
	store := getLogsStatsStore()
	if store == nil {
		return errConfigDBStoreRequired
	}
	return store.AppendWAFEventLines(raws)
}

func requestPath(r *http.Request) string {
	if r == nil || r.URL == nil {
		return ""
	}
	return r.URL.Path
}

func requestRemoteIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	host := strings.TrimSpace(r.RemoteAddr)
	if host == "" {
		return ""
	}
	if idx := strings.LastIndex(host, ":"); idx > 0 {
		return host[:idx]
	}
	return host
}
