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
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"tukuyomi/internal/config"
	"tukuyomi/internal/waf"
)

func TestCloneProxyTransportRequestWithContextIsolatesHeaderMap(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://proxy.local/demo", nil)
	req.Header.Set("Traceparent", "old")
	req.Header.Set("X-Request", "one")
	ctx := context.WithValue(req.Context(), ctxKey("transport-clone-test"), "value")

	out := cloneProxyTransportRequestWithContext(req, ctx)
	if out == req {
		t.Fatal("transport request clone returned original request")
	}
	if out.Context() != ctx {
		t.Fatal("transport request clone did not attach requested context")
	}

	out.Header.Set("Traceparent", "new")
	out.Header.Set("X-Added", "yes")

	if got := req.Header.Get("Traceparent"); got != "old" {
		t.Fatalf("source traceparent=%q want old", got)
	}
	if got := req.Header.Get("X-Added"); got != "" {
		t.Fatalf("source X-Added=%q want empty", got)
	}
	if got := out.Header.Get("X-Request"); got != "one" {
		t.Fatalf("clone X-Request=%q want one", got)
	}
}

func TestCloneProxyRetryRequestDoesNotMutateSourceRequest(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://proxy.local/original?keep=1", nil)
	req.Host = "proxy.local"
	req.Header.Set("Traceparent", "old")
	originalURL := req.URL.String()
	originalHost := req.Host

	classification := proxyRouteClassification{
		Source:         proxyRouteResolutionRoute,
		OriginalHost:   "proxy.local",
		RewrittenHost:  "backend.host",
		RewrittenPath:  "/rewritten",
		RewrittenQuery: "q=1",
	}
	candidate := proxyRouteTargetCandidate{
		Name:   "backend",
		Target: mustURL("http://backend.local/base?from=target"),
	}

	out, cancel, err := cloneProxyRetryRequest(req, req.Context(), classification, candidate, 0, proxyRetryPolicy{})
	if err != nil {
		t.Fatalf("cloneProxyRetryRequest: %v", err)
	}
	if cancel != nil {
		t.Fatal("cloneProxyRetryRequest returned unexpected cancel for no timeout policy")
	}
	if out == req {
		t.Fatal("retry request clone returned original request")
	}

	out.Header.Set("Traceparent", "new")
	out.URL.Path = "/mutated"

	if got := req.URL.String(); got != originalURL {
		t.Fatalf("source URL=%q want %q", got, originalURL)
	}
	if got := req.Host; got != originalHost {
		t.Fatalf("source Host=%q want %q", got, originalHost)
	}
	if got := req.Header.Get("Traceparent"); got != "old" {
		t.Fatalf("source traceparent=%q want old", got)
	}
	if got := out.URL.Scheme; got != "http" {
		t.Fatalf("retry URL scheme=%q want http", got)
	}
	if got := out.URL.Host; got != "backend.local" {
		t.Fatalf("retry URL host=%q want backend.local", got)
	}
	if got := out.Host; got != "backend.host" {
		t.Fatalf("retry Host=%q want backend.host", got)
	}
}

func TestPrepareTukuyomiProxyRequestDoesNotMutateSourceRequest(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "http://proxy.local/original?keep=1", strings.NewReader("body"))
	req.Host = "proxy.local"
	req.Header.Set("Connection", "keep-alive")
	req.Header.Set("X-Custom", "one")
	req.Header.Set("X-Remove", "drop-me")
	originalURL := req.URL.String()
	originalHost := req.Host

	classification := proxyRouteClassification{
		Source:         proxyRouteResolutionRoute,
		OriginalHost:   "proxy.local",
		RewrittenHost:  "backend.host",
		RewrittenPath:  "/rewritten",
		RewrittenQuery: "q=1",
		RequestHeaderOps: ProxyRouteHeaderOperations{
			Set:    map[string]string{"X-Route": "yes"},
			Remove: []string{"X-Remove"},
		},
	}
	selection := proxyRouteTransportSelection{
		SelectedUpstream: "primary",
		HealthKey:        "primary",
		Target:           mustURL("http://backend.local/base"),
		RewrittenHost:    "backend.host",
	}
	ctx := withProxyRouteClassification(req.Context(), classification)
	ctx = withProxyRouteTransportSelection(ctx, selection)
	req = req.WithContext(ctx)

	out, _, err := prepareTukuyomiProxyRequest(req)
	if err != nil {
		t.Fatalf("prepareTukuyomiProxyRequest: %v", err)
	}
	if out == req {
		t.Fatal("outbound request reused inbound request pointer")
	}
	if out.URL == req.URL {
		t.Fatal("outbound request reused inbound URL pointer")
	}

	out.URL.Path = "/mutated"
	out.Header.Set("X-Custom", "two")
	out.Header.Set("Connection", "mutated")

	if got := req.URL.String(); got != originalURL {
		t.Fatalf("source URL=%q want %q", got, originalURL)
	}
	if got := req.Host; got != originalHost {
		t.Fatalf("source Host=%q want %q", got, originalHost)
	}
	if got := req.Header.Get("X-Custom"); got != "one" {
		t.Fatalf("source X-Custom=%q want one", got)
	}
	if got := req.Header.Get("Connection"); got != "keep-alive" {
		t.Fatalf("source Connection=%q want keep-alive", got)
	}
	if got := req.Header.Get("X-Remove"); got != "drop-me" {
		t.Fatalf("source X-Remove=%q want drop-me", got)
	}
	if got := out.URL.Host; got != "backend.local" {
		t.Fatalf("outbound URL host=%q want backend.local", got)
	}
	if got := out.Host; got != "backend.host" {
		t.Fatalf("outbound Host=%q want backend.host", got)
	}
	if got := out.Header.Get("X-Route"); got != "yes" {
		t.Fatalf("outbound X-Route=%q want yes", got)
	}
	if got := out.Header.Get("X-Remove"); got != "" {
		t.Fatalf("outbound X-Remove=%q want empty", got)
	}
}

func TestProxyRequestWithoutBodyIsSentWithoutBody(t *testing.T) {
	const (
		noFraming = ""
		zero      = "Content-Length: 0\r\n"
		chunked   = "Transfer-Encoding: chunked\r\n"
		emptyBody = "0\r\n\r\n"
	)
	for _, tc := range []struct {
		name, method, header, body string
		framing, sent              string
	}{
		{"GET", "GET", "", "", noFraming, ""},
		{"GET with a zero length", "GET", "Content-Length: 0\r\n", "", noFraming, ""},
		{"HEAD", "HEAD", "", "", noFraming, ""},
		{"DELETE", "DELETE", "", "", noFraming, ""},
		{"OPTIONS", "OPTIONS", "", "", noFraming, ""},
		{"WebSocket", "GET", "Connection: Upgrade\r\nUpgrade: websocket\r\n", "", noFraming, ""},
		{"POST", "POST", "", "", zero, ""},
		{"POST with a zero length", "POST", "Content-Length: 0\r\n", "", zero, ""},
		{"PUT", "PUT", "", "", zero, ""},
		{"PATCH", "PATCH", "", "", zero, ""},
		{"empty chunked body", "POST", chunked, emptyBody, chunked, emptyBody},
		{"chunked GET", "GET", chunked, "2\r\nhi\r\n0\r\n\r\n", chunked, "2\r\nhi\r\n0\r\n\r\n"},
		{"DELETE with a body", "DELETE", "Content-Length: 2\r\n", "hi", "Content-Length: 2\r\n", "hi"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := nativeHTTP1BuildRequestFromString(t, tc.method+" /a HTTP/1.1\r\nHost: example.com\r\n"+tc.header+"\r\n"+tc.body)
			in = attachProxyRequestBodyCounter(in)
			out, _, err := prepareTukuyomiProxyRequest(in)
			if err != nil {
				t.Fatalf("prepareTukuyomiProxyRequest: %v", err)
			}
			var wire bytes.Buffer
			if err := nativeHTTP1WriteRequest(&wire, out); err != nil {
				t.Fatalf("nativeHTTP1WriteRequest: %v", err)
			}
			head, sent, _ := strings.Cut(wire.String(), "\r\n\r\n")
			var framing string
			for _, line := range strings.SplitAfter(head+"\r\n", "\r\n") {
				if strings.HasPrefix(line, "Content-Length:") || strings.HasPrefix(line, "Transfer-Encoding:") {
					framing += line
				}
			}
			if framing != tc.framing || sent != tc.sent {
				t.Fatalf("sent framing %q and body %q, want %q and %q", framing, sent, tc.framing, tc.sent)
			}
			if bodyless := tc.sent == ""; nativeHTTP2RequestHasBody(out) == bodyless {
				t.Fatalf("HTTP/2 upstream gets a body = %v", bodyless)
			}
		})
	}
}

// The HTTP/2 and HTTP/3 servers report ContentLength -1 while a body may
// follow, so only a request known to be empty is sent without one.
func TestProxyRequestOfUnknownLengthKeepsItsBody(t *testing.T) {
	for _, tc := range []struct {
		length  int64
		hasBody bool
	}{{-1, true}, {0, false}} {
		in := httptest.NewRequest(http.MethodGet, "http://proxy.local/", io.NopCloser(strings.NewReader("")))
		in.Proto, in.ProtoMajor, in.ProtoMinor = "HTTP/3.0", 3, 0
		in.ContentLength = tc.length
		out, _, err := prepareTukuyomiProxyRequest(in)
		if err != nil {
			t.Fatalf("prepareTukuyomiProxyRequest: %v", err)
		}
		if nativeHTTP2RequestHasBody(out) != tc.hasBody || out.ContentLength != tc.length {
			t.Fatalf("ContentLength %d: has body = %v, length = %d", tc.length, !tc.hasBody, out.ContentLength)
		}
	}
}

func TestPrepareTukuyomiProxyRequestKeepsProxyHeadersListedInConnection(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://proxy.local/original", nil)
	req.Host = "proxy.local"
	req.Header.Set("Connection", "X-Forwarded-For, X-Forwarded-Host, X-Forwarded-Proto, X-Route, X-Hop")
	req.Header.Set("X-Forwarded-For", "198.51.100.7")
	req.Header.Set("X-Hop", "drop-me")

	classification := proxyRouteClassification{
		Source:        proxyRouteResolutionRoute,
		OriginalHost:  "proxy.local",
		RewrittenPath: "/original",
		RequestHeaderOps: ProxyRouteHeaderOperations{
			Set: map[string]string{"X-Route": "yes"},
		},
	}
	selection := proxyRouteTransportSelection{
		SelectedUpstream: "primary",
		HealthKey:        "primary",
		Target:           mustURL("http://backend.local/base"),
	}
	ctx := withProxyRouteClassification(req.Context(), classification)
	ctx = withProxyRouteTransportSelection(ctx, selection)
	req = req.WithContext(ctx)

	out, _, err := prepareTukuyomiProxyRequest(req)
	if err != nil {
		t.Fatalf("prepareTukuyomiProxyRequest: %v", err)
	}
	clientIP, _, err := net.SplitHostPort(req.RemoteAddr)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", req.RemoteAddr, err)
	}
	if got := out.Header.Get("X-Forwarded-For"); got != clientIP {
		t.Fatalf("outbound X-Forwarded-For=%q want %q", got, clientIP)
	}
	if got := out.Header.Get("X-Forwarded-Host"); got != "proxy.local" {
		t.Fatalf("outbound X-Forwarded-Host=%q want proxy.local", got)
	}
	if got := out.Header.Get("X-Forwarded-Proto"); got != "http" {
		t.Fatalf("outbound X-Forwarded-Proto=%q want http", got)
	}
	if got := out.Header.Get("X-Route"); got != "yes" {
		t.Fatalf("outbound X-Route=%q want yes", got)
	}
	if got := out.Header.Get("X-Hop"); got != "" {
		t.Fatalf("outbound X-Hop=%q want removed", got)
	}
	if got := out.Header.Get("Connection"); got != "" {
		t.Fatalf("outbound Connection=%q want removed", got)
	}
}

func forwardRequestTrailersForTest(t *testing.T) {
	t.Helper()
	prev := config.ServerForwardRequestTrailers
	config.ServerForwardRequestTrailers = true
	t.Cleanup(func() { config.ServerForwardRequestTrailers = prev })
}

// By default the upstream gets the body without the trailers, which the WAF
// has not seen.
func TestProxyDropsRequestTrailersByDefault(t *testing.T) {
	for _, client := range startProxyTrailerTestClients(t) {
		for _, up := range proxyTrailerTestUpstreams() {
			for _, size := range []int{0, 10, 70000} {
				t.Run(client.name+"/"+up.name+"/size="+strconv.Itoa(size), func(t *testing.T) {
					got := make(chan string, 1)
					url := up.start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						n, err := io.Copy(io.Discard, r.Body)
						got <- fmt.Sprint("bytes=", n, " err=", err, " trailers=", len(r.Trailer), " announced=", r.Header.Get("Trailer"))
					}))
					initProxyRuntimeForShortBodyTest(t, up.proxyConfig(url, 1, `"buffer_request_body": false`))
					req, _ := http.NewRequest(http.MethodPost, client.url+"/upload", nil)
					req.Trailer = http.Header{"X-End": nil}
					data := strings.NewReader(strings.Repeat("a", size))
					req.Body = io.NopCloser(readerFunc(func(p []byte) (int, error) {
						n, err := data.Read(p)
						if err == io.EOF {
							req.Trailer.Set("X-End", "<script>")
						}
						return n, err
					}))
					req.ContentLength = -1
					res, err := client.transport.RoundTrip(req)
					if err != nil {
						t.Fatal(err)
					}
					_ = res.Body.Close()
					if want := fmt.Sprint("bytes=", size, " err=<nil> trailers=0 announced="); res.StatusCode != http.StatusOK || <-got != want {
						t.Fatalf("status=%d, want 200 and %q", res.StatusCode, want)
					}
				})
			}
		}
	}
}

func TestProxyRequestWithEmptyBodyKeepsTrailers(t *testing.T) {
	forwardRequestTrailersForTest(t)
	for _, tc := range []struct {
		major  int
		length int64
	}{{2, -1}, {2, 0}, {3, -1}, {3, 0}} {
		req := httptest.NewRequest(http.MethodPost, "http://proxy.local/upload", nil)
		req.ProtoMajor, req.ProtoMinor = tc.major, 0
		req.Trailer = http.Header{"X-End": nil}
		req.ContentLength = tc.length
		if tc.length == 0 {
			req.Header.Set("Content-Length", "0")
		}
		req.Body = io.NopCloser(readerFunc(func([]byte) (int, error) {
			// At EOF HTTP/2 fills the map, while HTTP/3 replaces it.
			if tc.major == 3 {
				req.Trailer = make(http.Header)
			}
			req.Trailer.Set("X-End", "done")
			return 0, io.EOF
		}))
		WithProxyResponseAbort(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := waf.CheckRequestBodyPresence(r); err != nil {
				t.Fatal(err)
			}
			out, _, err := prepareTukuyomiProxyRequest(r)
			if err != nil {
				t.Fatal(err)
			}
			if !nativeHTTP2RequestHasBody(out) || out.Trailer.Get("X-End") != "done" {
				t.Fatalf("HTTP/%d to HTTP/2: body=%T trailers=%v", tc.major, out.Body, out.Trailer)
			}
			var wire bytes.Buffer
			if err := nativeHTTP1WriteRequest(&wire, out); err != nil {
				t.Fatal(err)
			}
			upstream, err := http.ReadRequest(bufio.NewReader(&wire))
			if err != nil {
				t.Fatal(err)
			}
			defer upstream.Body.Close()
			body, err := io.ReadAll(upstream.Body)
			if err != nil || len(body) != 0 || upstream.Trailer.Get("X-End") != "done" {
				t.Fatalf("HTTP/%d to HTTP/1: body=%q trailers=%v err=%v", tc.major, body, upstream.Trailer, err)
			}
		})).ServeHTTP(httptest.NewRecorder(), req)
	}
}

// The trailers of an HTTP/2 or HTTP/3 request arrive after its body. A copy of
// the map made before the body is read has none of them, so the transports
// ask the client request when they reach the end of the body.
func TestProxyRequestWithBodyKeepsTrailers(t *testing.T) {
	forwardRequestTrailersForTest(t)
	for _, tc := range []struct {
		name     string
		major    int
		length   int64
		announce bool
	}{
		{"HTTP/2 announced", 2, -1, true},
		{"HTTP/2 announced with length", 2, 3, true},
		{"HTTP/3 announced", 3, -1, true},
		{"HTTP/3 not announced", 3, -1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "http://proxy.local/upload", nil)
			req.ProtoMajor, req.ProtoMinor = tc.major, 0
			req.ContentLength = tc.length
			if tc.announce {
				req.Trailer = http.Header{"X-End": nil}
			}
			data := strings.NewReader("abc")
			req.Body = io.NopCloser(readerFunc(func(p []byte) (int, error) {
				n, err := data.Read(p)
				if err == io.EOF {
					// At EOF HTTP/2 fills the map, while HTTP/3 replaces it.
					if tc.major == 3 {
						req.Trailer = make(http.Header)
					}
					req.Trailer.Set("X-End", "done")
				}
				return n, err
			}))
			serve := WithProxyResponseAbort
			if tc.major == 2 {
				// serveHTTP2Conn does the same for HTTP/2.
				serve = func(next http.Handler) http.Handler {
					return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						ctx, state := withNewProxyRequestContextState(r.Context())
						state.RequestTrailer = &r.Trailer
						next.ServeHTTP(w, r.WithContext(ctx))
					})
				}
			}
			serve(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				out, _, err := prepareTukuyomiProxyRequest(r)
				if err != nil {
					t.Fatal(err)
				}
				if tc.announce && out.ContentLength != -1 {
					t.Fatalf("ContentLength=%d, want -1 to send the trailers after a chunked body", out.ContentLength)
				}
				if !tc.announce && out.ContentLength != tc.length {
					t.Fatalf("ContentLength=%d, want %d", out.ContentLength, tc.length)
				}
				var wire bytes.Buffer
				if err := nativeHTTP1WriteRequest(&wire, out); err != nil {
					t.Fatal(err)
				}
				upstream, err := http.ReadRequest(bufio.NewReader(&wire))
				if err != nil {
					t.Fatal(err)
				}
				defer upstream.Body.Close()
				body, err := io.ReadAll(upstream.Body)
				if err != nil || string(body) != "abc" || upstream.Trailer.Get("X-End") != "done" {
					t.Fatalf("HTTP/%d to HTTP/1: body=%q trailers=%v err=%v", tc.major, body, upstream.Trailer, err)
				}
			})).ServeHTTP(httptest.NewRecorder(), req)
		})
	}
}

// proxyTrailerTestClient is a way to reach the Gateway with trailers: a real
// HTTP/2 client over TLS, or a real HTTP/3 client over QUIC.
type proxyTrailerTestClient struct {
	name      string
	major     int
	url       string
	transport http.RoundTripper
}

func startProxyTrailerTestClients(t *testing.T) []proxyTrailerTestClient {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	r.NoRoute(ProxyHandler)
	tlsConfig := &tls.Config{Certificates: []tls.Certificate{nativeHTTP1TestCertificate(t)}}
	srv, addr := nativeHTTP1StartConfiguredTLSHTTP2Server(t, &nativeHTTP1Server{Handler: r}, tlsConfig)
	t.Cleanup(func() { srv.Close() })
	h2 := &http2.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	t.Cleanup(h2.CloseIdleConnections)

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	// quic-go keeps Host in the header map as well. The HTTP/3 listener removes
	// it before the handler runs.
	h3Srv := &http3.Server{TLSConfig: tlsConfig.Clone(), Handler: WithProxyResponseAbort(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		delete(req.Header, "Host")
		r.ServeHTTP(w, req)
	}))}
	go func() {
		if err := h3Srv.Serve(pc); err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("Serve: %v", err)
		}
	}()
	t.Cleanup(func() { _ = h3Srv.Close() })
	h3 := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	t.Cleanup(func() { _ = h3.Close() })
	return []proxyTrailerTestClient{
		{"HTTP/2", 2, "https://" + addr, h2},
		{"HTTP/3", 3, "https://" + pc.LocalAddr().String(), h3},
	}
}

// proxyTrailerTestUpstream is an upstream for the trailer tests. config
// returns the fields of the upstream object and of the proxy settings for it.
type proxyTrailerTestUpstream struct {
	name  string
	major int // protocol that the upstream is expected to see
	start func(t *testing.T, handler http.Handler) (url string)
	extra string // proxy settings that go with it
	mode  string
}

func proxyTrailerTestUpstreams() []proxyTrailerTestUpstream {
	return []proxyTrailerTestUpstream{
		{"HTTP/1", 1, func(t *testing.T, h http.Handler) string {
			s := httptest.NewServer(h)
			t.Cleanup(s.Close)
			return s.URL
		}, "", proxyHTTP2ModeDefault},
		{"h2c", 2, func(t *testing.T, h http.Handler) string {
			s := httptest.NewServer(h2c.NewHandler(h, &http2.Server{}))
			t.Cleanup(s.Close)
			return s.URL
		}, "", proxyHTTP2ModeH2C},
		{"TLS HTTP/2", 2, func(t *testing.T, h http.Handler) string {
			s := httptest.NewUnstartedServer(h)
			s.EnableHTTP2 = true
			s.StartTLS()
			t.Cleanup(s.Close)
			return s.URL
		}, `"tls_insecure_skip_verify": true, "force_http2": true,`, proxyHTTP2ModeDefault},
	}
}

func (u proxyTrailerTestUpstream) proxyConfig(url string, members int, extra string) string {
	var upstreams, names []string
	for i := range members {
		name := string(rune('a' + i))
		upstreams = append(upstreams, `{ "name": `+strconv.Quote(name)+`, "url": `+strconv.Quote(url)+`, "weight": 1, "enabled": true, "http2_mode": `+strconv.Quote(u.mode)+` }`)
		names = append(names, strconv.Quote(name))
	}
	return `{
  ` + u.extra + `
  "upstreams": [` + strings.Join(upstreams, ",") + `],
  "backend_pools": [{ "name": "origin", "members": [` + strings.Join(names, ",") + `] }],
  "default_route": {"name":"fallback","action":{"backend_pool":"origin"}},
  ` + extra + `
}`
}

// A client that sends a body and then trailers over HTTP/2 or HTTP/3, through
// the buffering and the streaming path, to a single target and to a pool that
// retries, reaches an HTTP/1, an h2c and a TLS HTTP/2 upstream with the body
// and the trailers.
func TestProxyRequestTrailersReachUpstream(t *testing.T) {
	forwardRequestTrailersForTest(t)
	type seen struct {
		proto   int
		length  string
		bytes   int64
		trailer string
	}
	clients := startProxyTrailerTestClients(t)
	for _, client := range clients {
		for _, up := range proxyTrailerTestUpstreams() {
			for _, buffer := range []string{"false", "true"} {
				for _, retries := range []string{"0", "1"} {
					for _, size := range []int{10, 70000} {
						t.Run(client.name+"/"+up.name+"/buffer="+buffer+"/retries="+retries+"/size="+strconv.Itoa(size), func(t *testing.T) {
							got := make(chan seen, 1)
							url := up.start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
								n, _ := io.Copy(io.Discard, r.Body)
								got <- seen{r.ProtoMajor, r.Header.Get("Content-Length"), n, r.Trailer.Get("X-End")}
								_, _ = io.WriteString(w, "ok")
							}))
							initProxyRuntimeForShortBodyTest(t, up.proxyConfig(url, 2, `"buffer_request_body": `+buffer+`, "retry_attempts": `+retries))

							req, _ := http.NewRequest(http.MethodPost, client.url+"/upload", nil)
							req.Trailer = http.Header{"X-End": nil}
							data := strings.NewReader(strings.Repeat("a", size))
							req.Body = io.NopCloser(readerFunc(func(p []byte) (int, error) {
								n, err := data.Read(p)
								if err == io.EOF {
									req.Trailer.Set("X-End", "done")
								}
								return n, err
							}))
							req.ContentLength = -1
							res, err := client.transport.RoundTrip(req)
							if err != nil {
								t.Fatal(err)
							}
							_, _ = io.Copy(io.Discard, res.Body)
							_ = res.Body.Close()
							want := seen{up.major, "", int64(size), "done"}
							if res.StatusCode != http.StatusOK || res.ProtoMajor != client.major {
								t.Fatalf("response HTTP/%d status=%d, want HTTP/%d 200", res.ProtoMajor, res.StatusCode, client.major)
							}
							if g := <-got; g != want {
								t.Fatalf("upstream saw %+v, want %+v", g, want)
							}
						})
					}
				}
			}
		}
	}
}

// A route that retries sends a request whose body was buffered to the next
// target, and the trailers go with it: the first target does not answer.
func TestProxyRequestTrailersReachTargetOfRetry(t *testing.T) {
	forwardRequestTrailersForTest(t)
	clients := startProxyTrailerTestClients(t)
	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadURL := "http://" + closed.Addr().String()
	_ = closed.Close()
	for _, client := range clients {
		for _, up := range proxyTrailerTestUpstreams() {
			t.Run(client.name+"/"+up.name, func(t *testing.T) {
				trailers := make(chan string, 8)
				url := up.start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.Copy(io.Discard, r.Body)
					trailers <- r.Trailer.Get("X-End")
				}))
				cfg := up.proxyConfig(url, 2, `"buffer_request_body": true, "retry_attempts": 1, "retry_methods": ["POST"]`)
				// The first member of the pool does not answer.
				cfg = strings.Replace(cfg, strconv.Quote(url), strconv.Quote(deadURL), 1)
				initProxyRuntimeForShortBodyTest(t, cfg)
				// The pool alternates, so the dead member comes first for some of them.
				for range 4 {
					req, _ := http.NewRequest(http.MethodPost, client.url+"/upload", nil)
					req.Trailer = http.Header{"X-End": nil}
					data := strings.NewReader("abc")
					req.Body = io.NopCloser(readerFunc(func(p []byte) (int, error) {
						n, err := data.Read(p)
						if err == io.EOF {
							req.Trailer.Set("X-End", "done")
						}
						return n, err
					}))
					req.ContentLength = -1
					res, err := client.transport.RoundTrip(req)
					if err != nil {
						t.Fatal(err)
					}
					_, _ = io.Copy(io.Discard, res.Body)
					_ = res.Body.Close()
					if res.StatusCode != http.StatusOK {
						t.Fatalf("status=%d, want 200", res.StatusCode)
					}
					if got := <-trailers; got != "done" {
						t.Fatalf("trailer at the upstream %q, want done", got)
					}
				}
			})
		}
	}
}

// A request without trailers is forwarded as it always was: a known length
// stays a Content-Length, and an unknown length stays chunked towards an
// HTTP/1 upstream.
func TestProxyRequestWithoutTrailersKeepsItsFraming(t *testing.T) {
	type seen struct {
		length   string
		chunked  bool
		bytes    int64
		trailers int
	}
	clients := startProxyTrailerTestClients(t)
	for _, client := range clients {
		for _, up := range proxyTrailerTestUpstreams() {
			for _, buffer := range []string{"false", "true"} {
				for _, known := range []bool{true, false} {
					t.Run(client.name+"/"+up.name+"/buffer="+buffer+"/known length="+strconv.FormatBool(known), func(t *testing.T) {
						got := make(chan seen, 1)
						url := up.start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
							n, _ := io.Copy(io.Discard, r.Body)
							got <- seen{r.Header.Get("Content-Length"), len(r.TransferEncoding) > 0, n, len(r.Trailer)}
						}))
						initProxyRuntimeForShortBodyTest(t, up.proxyConfig(url, 1, `"buffer_request_body": `+buffer))
						req, _ := http.NewRequest(http.MethodPost, client.url+"/upload", io.NopCloser(strings.NewReader("hello")))
						req.ContentLength = -1
						if known {
							req.ContentLength = 5
						}
						res, err := client.transport.RoundTrip(req)
						if err != nil {
							t.Fatal(err)
						}
						_, _ = io.Copy(io.Discard, res.Body)
						_ = res.Body.Close()
						want := seen{bytes: 5}
						if known || buffer == "true" {
							want.length = "5"
						} else {
							// An HTTP/2 upstream has no framing of its own.
							want.chunked = up.major == 1
						}
						if g := <-got; res.StatusCode != http.StatusOK || g != want {
							t.Fatalf("status=%d upstream saw %+v, want %+v", res.StatusCode, g, want)
						}
					})
				}
			}
		}
	}
}

// gRPC-like traffic: the client and the upstream take turns on one stream, the
// client ends its messages with trailers and the upstream ends its answer with
// trailers. Neither side may wait for the other to finish first.
func TestProxyStreamingRequestAndResponseTrailers(t *testing.T) {
	forwardRequestTrailersForTest(t)
	clients := startProxyTrailerTestClients(t)
	for _, client := range clients {
		for _, up := range proxyTrailerTestUpstreams()[1:] {
			t.Run(client.name+"/"+up.name, func(t *testing.T) {
				requestTrailer := make(chan string, 1)
				url := up.start(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.Header().Set("Content-Type", "application/grpc")
					w.Header().Set("Trailer", "Grpc-Status, Grpc-Message")
					rc := http.NewResponseController(w)
					lines := bufio.NewReader(r.Body)
					for {
						line, err := lines.ReadString('\n')
						if err != nil {
							break
						}
						_, _ = io.WriteString(w, "re:"+line)
						_ = rc.Flush()
					}
					requestTrailer <- r.Trailer.Get("Grpc-Status-Request")
					w.Header().Set("Grpc-Status", "0")
					w.Header().Set("Grpc-Message", "done")
				}))
				initProxyRuntimeForShortBodyTest(t, up.proxyConfig(url, 1, `"buffer_request_body": false`))

				pr, pw := io.Pipe()
				req, _ := http.NewRequest(http.MethodPost, client.url+"/pkg.Service/Method", pr)
				req.Header.Set("Content-Type", "application/grpc")
				req.Header.Set("Te", "trailers")
				req.Trailer = http.Header{"Grpc-Status-Request": nil}
				req.ContentLength = -1
				type result struct {
					res *http.Response
					err error
				}
				resCh := make(chan result, 1)
				go func() {
					res, err := client.transport.RoundTrip(req)
					resCh <- result{res, err}
				}()
				write := func(msg string) {
					if _, err := io.WriteString(pw, msg); err != nil {
						t.Errorf("write %q: %v", msg, err)
					}
				}
				// The first message must come back before the request ends.
				write("one\n")
				var res *http.Response
				select {
				case r := <-resCh:
					if r.err != nil {
						t.Fatal(r.err)
					}
					res = r.res
				case <-time.After(10 * time.Second):
					t.Fatal("no response headers while the request is still open")
				}
				defer res.Body.Close()
				answers := bufio.NewReader(res.Body)
				expect := func(want string) {
					t.Helper()
					line, err := answers.ReadString('\n')
					if err != nil || line != want {
						t.Fatalf("answer %q, err=%v, want %q", line, err, want)
					}
				}
				expect("re:one\n")
				write("two\n")
				expect("re:two\n")
				req.Trailer.Set("Grpc-Status-Request", "ok")
				_ = pw.Close()
				if rest, err := io.ReadAll(answers); err != nil || len(rest) != 0 {
					t.Fatalf("rest of the answer %q, err=%v", rest, err)
				}
				if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "application/grpc" {
					t.Fatalf("status=%d headers=%v", res.StatusCode, res.Header)
				}
				if status, message := res.Trailer.Get("Grpc-Status"), res.Trailer.Get("Grpc-Message"); status != "0" || message != "done" {
					t.Fatalf("response trailers %v, want Grpc-Status 0 and Grpc-Message done", res.Trailer)
				}
				if got := <-requestTrailer; got != "ok" {
					t.Fatalf("request trailer at the upstream %q, want ok", got)
				}
			})
		}
	}
}

// Trailers that the client sent can be larger than the upstream accepts. They
// are written after the body, but the upstream did not fail.
func TestProxyHTTP2RequestTrailersOverUpstreamLimitAreNotChargedToUpstream(t *testing.T) {
	forwardRequestTrailersForTest(t)
	gin.SetMode(gin.TestMode)
	initConfigDBStoreForTest(t)
	cert := nativeHTTP1TestCertificate(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstream := &http.Server{
		Handler: h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			_, _ = io.WriteString(w, "ok")
		}), &http2.Server{}),
		MaxHeaderBytes: 8 << 10,
	}
	go func() { _ = upstream.Serve(ln) }()
	defer upstream.Close()
	raw := `{
  "upstreams": [{ "name": "a", "url": ` + strconv.Quote("http://"+ln.Addr().String()) + `, "weight": 1, "enabled": true, "http2_mode": "h2c" }],
  "default_route": {"name":"fallback","action":{"upstream":"a"}},
  "passive_health_enabled": true,
  "passive_failure_threshold": 1,
  "circuit_breaker_enabled": true,
  "circuit_breaker_open_sec": 30
}`
	importProxyRuntimeDBForTest(t, raw)
	initProxyRuntimeForShortBodyTest(t, raw)
	r := gin.New()
	r.NoRoute(ProxyHandler)
	srv, addr := nativeHTTP1StartConfiguredTLSHTTP2Server(t, &nativeHTTP1Server{Handler: r}, &tls.Config{Certificates: []tls.Certificate{cert}})
	defer srv.Close()
	tr := &http2.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer tr.CloseIdleConnections()

	for _, trailer := range []string{strings.Repeat("b", 16000), "small"} {
		req, _ := http.NewRequest(http.MethodPost, "https://"+addr+"/upload", nil)
		req.Trailer = http.Header{"X-Big": nil}
		data := strings.NewReader(strings.Repeat("a", 20000))
		req.Body = io.NopCloser(readerFunc(func(p []byte) (int, error) {
			n, err := data.Read(p)
			if err == io.EOF {
				req.Trailer.Set("X-Big", trailer)
			}
			return n, err
		}))
		req.ContentLength = -1
		res, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		want := http.StatusOK
		if len(trailer) > 100 {
			want = http.StatusBadGateway
		}
		if failures, open := proxyBackendHealthForTest(t); res.StatusCode != want || failures != 0 || open {
			t.Fatalf("trailer of %d bytes: status=%d passive failures=%d open circuit=%v, want %d, 0 and none", len(trailer), res.StatusCode, failures, open, want)
		}
	}
}

func TestProxyHTTP2ForbiddenTrailerIsClientBuildError(t *testing.T) {
	forwardRequestTrailersForTest(t)
	engine := &tukuyomiProxyEngine{transport: testRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
		if _, err := nativeHTTP2RequestHeaderFields(req); err != nil {
			return nil, nativeRequestBuildError{Err: err}
		}
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Request: req, Body: http.NoBody}, nil
	})}
	for _, name := range []string{"Te", "Keep-Alive", "X-Digest"} {
		t.Run(name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "http://example.test/upload", strings.NewReader("body"))
			req = req.WithContext(withProxyRouteDecision(req.Context(), proxyRouteDecision{OriginalHost: req.Host, Target: mustURL("http://app.test")}))
			req.Trailer = http.Header{name: nil}
			rec := httptest.NewRecorder()
			engine.ServeHTTP(rec, req)
			if name == "X-Digest" {
				if rec.Code != http.StatusOK || proxyClientRequestBuildError(req, nativeRequestBuildError{Err: errors.New("invalid transport profile")}) != nil {
					t.Fatal("valid trailer blamed for upstream error")
				}
				return
			}
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("trailer %q: status=%d want 400", name, rec.Code)
			}
			if proxyClientRequestBuildError(req, io.ErrUnexpectedEOF) != nil {
				t.Fatal("transport failure blamed on client")
			}
		})
	}
}
