package handler

import (
	"bufio"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"sync"
	"tukuyomi/internal/config"
)

func TestServeProxySupportsCustomErrorHTML(t *testing.T) {
	tmp := t.TempDir()
	proxyPath := filepath.Join(tmp, "proxy.json")
	htmlPath := filepath.Join(tmp, "proxy-error.html")
	htmlBody := "<html><body><h1>backend unavailable</h1></body></html>"
	if err := os.WriteFile(htmlPath, []byte(htmlBody), 0o644); err != nil {
		t.Fatalf("write html file: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	raw := `{
  "upstreams": [
    { "name": "primary", "url": "http://` + addr + `", "weight": 1, "enabled": true }
  ],
  "dial_timeout": 1,
  "response_header_timeout": 1,
  "idle_conn_timeout": 90,
  "max_idle_conns": 100,
  "max_idle_conns_per_host": 100,
  "max_conns_per_host": 200,
  "force_http2": false,
  "disable_compression": false,
  "expect_continue_timeout": 1,
  "tls_insecure_skip_verify": false,
  "tls_client_cert": "",
  "tls_client_key": "",
  "buffer_request_body": false,
  "max_response_buffer_bytes": 0,
  "flush_interval_ms": 0,
  "health_check_path": "",
  "health_check_interval_sec": 15,
  "health_check_timeout_sec": 2,
  "error_html_file": "` + htmlPath + `"
}`
	if err := os.WriteFile(proxyPath, []byte(raw), 0o644); err != nil {
		t.Fatalf("write proxy config: %v", err)
	}

	if err := InitProxyRuntime(proxyPath, 1); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	reqHTML := httptest.NewRequest(http.MethodGet, "http://example.test/app", nil)
	reqHTML.Header.Set("Accept", "text/html")
	recHTML := httptest.NewRecorder()
	ServeProxy(recHTML, reqHTML)
	resHTML := recHTML.Result()
	bodyHTML, _ := io.ReadAll(resHTML.Body)
	resHTML.Body.Close()
	if resHTML.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("unexpected html status: %d", resHTML.StatusCode)
	}
	if ct := resHTML.Header.Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("unexpected html content-type: %q", ct)
	}
	if string(bodyHTML) != htmlBody {
		t.Fatalf("unexpected html body: %q", string(bodyHTML))
	}

	reqJSON := httptest.NewRequest(http.MethodGet, "http://example.test/app", nil)
	reqJSON.Header.Set("Accept", "application/json")
	recJSON := httptest.NewRecorder()
	ServeProxy(recJSON, reqJSON)
	resJSON := recJSON.Result()
	bodyJSON, _ := io.ReadAll(resJSON.Body)
	resJSON.Body.Close()
	if resJSON.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("unexpected json status: %d", resJSON.StatusCode)
	}
	if ct := resJSON.Header.Get("Content-Type"); !strings.Contains(ct, "text/plain") {
		t.Fatalf("unexpected plain-text content-type: %q", ct)
	}
	if !strings.Contains(string(bodyJSON), "Service Unavailable") {
		t.Fatalf("unexpected plain-text body: %q", string(bodyJSON))
	}
}

func TestServeProxyRedirectsGETRequestsToMaintenanceURL(t *testing.T) {
	tmp := t.TempDir()
	proxyPath := filepath.Join(tmp, "proxy.json")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	raw := `{
  "upstreams": [
    { "name": "primary", "url": "http://` + addr + `", "weight": 1, "enabled": true }
  ],
  "dial_timeout": 1,
  "response_header_timeout": 1,
  "idle_conn_timeout": 90,
  "max_idle_conns": 100,
  "max_idle_conns_per_host": 100,
  "max_conns_per_host": 200,
  "force_http2": false,
  "disable_compression": false,
  "expect_continue_timeout": 1,
  "tls_insecure_skip_verify": false,
  "tls_client_cert": "",
  "tls_client_key": "",
  "buffer_request_body": false,
  "max_response_buffer_bytes": 0,
  "flush_interval_ms": 0,
  "health_check_path": "",
  "health_check_interval_sec": 15,
  "health_check_timeout_sec": 2,
  "error_redirect_url": "/maintenance"
}`
	if err := os.WriteFile(proxyPath, []byte(raw), 0o644); err != nil {
		t.Fatalf("write proxy config: %v", err)
	}

	if err := InitProxyRuntime(proxyPath, 1); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://example.test/app", nil)
	req.Header.Set("Accept", "text/html")
	rec := httptest.NewRecorder()
	ServeProxy(rec, req)
	res := rec.Result()
	res.Body.Close()
	if res.StatusCode != http.StatusFound {
		t.Fatalf("unexpected redirect status: %d", res.StatusCode)
	}
	if got := res.Header.Get("Location"); got != "/maintenance" {
		t.Fatalf("unexpected redirect location: %q", got)
	}
}

// startShortBodyUpstreamForTest answers every request with wire as it is, then
// closes the connection, so wire can end before its declared body does.
func startShortBodyUpstreamForTest(t *testing.T, wire string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen raw upstream: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				br := bufio.NewReader(conn)
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if line == "\r\n" {
						break
					}
				}
				_, _ = io.WriteString(conn, wire)
			}()
		}
	}()
	return "http://" + ln.Addr().String()
}

func shortBodyProxyConfig(upstreamURL string, extra string) string {
	return `{
  "upstreams": [
    { "name": "primary", "url": ` + strconv.Quote(upstreamURL) + `, "weight": 1, "enabled": true }
  ],
  "default_route": {"name":"fallback","action":{"upstream":"primary"}},
  ` + extra + `
}`
}

func initProxyRuntimeForShortBodyTest(t *testing.T, raw string) {
	t.Helper()
	proxyCfgPath := filepath.Join(t.TempDir(), "proxy.json")
	if err := os.WriteFile(proxyCfgPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write proxy config: %v", err)
	}
	if err := InitProxyRuntime(proxyCfgPath, 8); err != nil {
		t.Fatalf("init proxy runtime: %v", err)
	}
}

// A response the proxy buffers is rewritten with the length it read, so a body
// the upstream cut short must fail the request instead of becoming a 200.
func TestProxyBufferedResponseRejectsShortUpstreamBody(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const bufferedProxy = `"max_response_buffer_bytes": 1048576`
	const compressedProxy = `"max_response_buffer_bytes": 1048576,
  "response_compression": {"enabled": true, "algorithms": ["gzip"], "min_bytes": 1, "mime_types": ["text/*"]}`
	cases := []struct {
		name  string
		proxy string
		wire  string
	}{
		{"content length", bufferedProxy, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 1000\r\n\r\n" + strings.Repeat("A", 100)},
		{"content length, compressed", compressedProxy, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 1000\r\n\r\n" + strings.Repeat("A", 100)},
		{"chunk cut before its CRLF", bufferedProxy, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello"},
		{"chunk cut inside its data", bufferedProxy, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n64\r\n" + strings.Repeat("A", 30)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			initProxyRuntimeForShortBodyTest(t, shortBodyProxyConfig(startShortBodyUpstreamForTest(t, tc.wire), tc.proxy))
			r := gin.New()
			r.NoRoute(ProxyHandler)
			srv := httptest.NewServer(r)
			defer srv.Close()

			req, _ := http.NewRequest(http.MethodGet, srv.URL+"/short", nil)
			req.Header.Set("Accept-Encoding", "gzip")
			res, err := (&http.Client{Transport: &http.Transport{DisableCompression: true}}).Do(req)
			if err != nil {
				t.Fatalf("request failed: %v", err)
			}
			defer res.Body.Close()
			body, _ := io.ReadAll(res.Body)
			if res.StatusCode != http.StatusBadGateway {
				t.Fatalf("status=%d content-length=%d body=%d bytes, want 502", res.StatusCode, res.ContentLength, len(body))
			}
		})
	}
}

// Without buffering the declared length goes to the client, which can see that
// the body is short. This must keep failing the client.
func TestProxyStreamedResponseShortUpstreamBodyFailsClient(t *testing.T) {
	gin.SetMode(gin.TestMode)
	initProxyRuntimeForShortBodyTest(t, shortBodyProxyConfig(startShortBodyUpstreamForTest(t,
		"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 1000\r\n\r\n"+strings.Repeat("A", 100)),
		`"max_response_buffer_bytes": 0`))
	r := gin.New()
	r.NoRoute(ProxyHandler)
	srv := httptest.NewServer(r)
	defer srv.Close()

	res, err := http.Get(srv.URL + "/short")
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err == nil {
		t.Fatalf("read %d of %d bytes without an error", len(body), res.ContentLength)
	}
}

// A client that closes before the end of its body must not reach the upstream
// as a complete request: neither as a shorter one (buffer_request_body
// rewrites the length to what it read) nor as a chunked body whose last chunk
// lacks its CRLF. The WAF engine is loaded, so bodies of inspected types take
// the WAF path, which replays the prefix it read.
func TestProxyRejectsShortClientRequestBody(t *testing.T) {
	r, _ := startBodyInspectionProxyForTest(t, 1024, config.WAFRequestBodyOversizeInspectPrefix)
	var completeRequests atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err == nil {
			completeRequests.Add(1)
		}
	}))
	defer upstream.Close()
	srv, addr := nativeHTTP1StartConfiguredTestServer(t, &nativeHTTP1Server{Handler: r})
	defer srv.Close()

	const (
		formType = "Content-Type: application/x-www-form-urlencoded\r\n"
		jsonType = "Content-Type: application/json\r\n"
		// Parses on its own, so the WAF has no parse error to block on.
		completeJSON = `{"a":"A"}`
	)
	requests := []struct{ name, header, body string }{
		{"content length", "Content-Length: 1000\r\n", strings.Repeat("A", 100)},
		{"chunk cut before its CRLF", "Transfer-Encoding: chunked\r\n", "5\r\nhello"},
		{"form, content length", formType + "Content-Length: 1000\r\n", "a=" + strings.Repeat("A", 18)},
		{"form, chunk cut before its CRLF", formType + "Transfer-Encoding: chunked\r\n", "14\r\na=" + strings.Repeat("A", 18)},
		{"JSON, content length", jsonType + "Content-Length: 1000\r\n", completeJSON},
		{"JSON, chunk cut before its CRLF", jsonType + "Transfer-Encoding: chunked\r\n", "9\r\n" + completeJSON},
	}
	for _, buffered := range []bool{true, false} {
		// Buffered or not, the client did not finish its body.
		wantStatus := http.StatusBadRequest
		raw := shortBodyProxyConfig(upstream.URL, `"buffer_request_body": `+strconv.FormatBool(buffered))
		importProxyRuntimeDBForTest(t, raw)
		initProxyRuntimeForShortBodyTest(t, raw)

		for _, tc := range requests {
			t.Run("buffer_request_body="+strconv.FormatBool(buffered)+"/"+tc.name, func(t *testing.T) {
				completeRequests.Store(0)
				conn, err := net.Dial("tcp", addr)
				if err != nil {
					t.Fatalf("Dial: %v", err)
				}
				defer conn.Close()
				if _, err := io.WriteString(conn, "POST /upload HTTP/1.1\r\nHost: example.com\r\n"+tc.header+"\r\n"+tc.body); err != nil {
					t.Fatalf("write request: %v", err)
				}
				_ = conn.(*net.TCPConn).CloseWrite()
				_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
				resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
				if err != nil {
					t.Fatalf("ReadResponse: %v", err)
				}
				_ = resp.Body.Close()
				if resp.StatusCode != wantStatus {
					t.Fatalf("status=%d want %d", resp.StatusCode, wantStatus)
				}
				time.Sleep(100 * time.Millisecond)
				if got := completeRequests.Load(); got != 0 {
					t.Fatalf("upstream received %d complete requests for a body the client never finished", got)
				}
			})
		}
	}
}

// shortBodyStreamCases are upstream responses cut before their declared end.
var shortBodyStreamCases = []struct{ name, wire string }{
	{"content length", "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 1000\r\n\r\n" + strings.Repeat("A", 100)},
	{"chunk cut before its CRLF", "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello"},
	{"chunk cut inside its data", "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n64\r\n" + strings.Repeat("A", 30)},
}

// Without buffering the status is already sent when the upstream body ends
// early, so the response must end with an error for the client instead of a
// final chunk that makes it look complete.
func TestProxyStreamedResponseAbortsShortUpstreamBodyOverHTTP1(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range shortBodyStreamCases {
		t.Run(tc.name, func(t *testing.T) {
			initProxyRuntimeForShortBodyTest(t, shortBodyProxyConfig(startShortBodyUpstreamForTest(t, tc.wire), `"max_response_buffer_bytes": 0`))
			r := gin.New()
			r.NoRoute(ProxyHandler)
			srv, addr := nativeHTTP1StartConfiguredTestServer(t, &nativeHTTP1Server{Handler: r})
			defer srv.Close()

			conn, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := io.WriteString(conn, "GET /short HTTP/1.1\r\nHost: example.com\r\n\r\n"); err != nil {
				t.Fatalf("write request: %v", err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatalf("ReadResponse: %v", err)
			}
			body, err := io.ReadAll(resp.Body)
			if err == nil {
				t.Fatalf("read a complete %d byte body for a cut upstream response", len(body))
			}
		})
	}
}

func TestProxyStreamedResponseAbortsShortUpstreamBodyOverHTTP2(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cert := nativeHTTP1TestCertificate(t)
	for _, tc := range shortBodyStreamCases {
		t.Run(tc.name, func(t *testing.T) {
			initProxyRuntimeForShortBodyTest(t, shortBodyProxyConfig(startShortBodyUpstreamForTest(t, tc.wire), `"max_response_buffer_bytes": 0`))
			r := gin.New()
			r.NoRoute(ProxyHandler)
			srv, addr := nativeHTTP1StartConfiguredTLSHTTP2Server(t, &nativeHTTP1Server{Handler: r}, &tls.Config{Certificates: []tls.Certificate{cert}})
			defer srv.Close()

			tr := &http2.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
			defer tr.CloseIdleConnections()
			req, _ := http.NewRequest(http.MethodGet, "https://"+addr+"/short", nil)
			resp, err := tr.RoundTrip(req)
			if err != nil {
				// The stream was reset before the response header reached
				// the client: aborted as well.
				return
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err == nil {
				t.Fatalf("read a complete %d byte body for a cut upstream response", len(body))
			}
		})
	}
}

func TestWithProxyResponseAbortPanicsOnlyForAbortedResponses(t *testing.T) {
	for _, aborted := range []bool{false, true} {
		h := WithProxyResponseAbort(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			if aborted {
				markProxyResponseAborted(r.Context())
			}
		}))
		var recovered any
		func() {
			defer func() { recovered = recover() }()
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
		}()
		if aborted && recovered != http.ErrAbortHandler {
			t.Fatalf("aborted response: recovered %v, want http.ErrAbortHandler", recovered)
		}
		if !aborted && recovered != nil {
			t.Fatalf("complete response: recovered %v, want no panic", recovered)
		}
	}
}

// proxyBackendHealthForTest sums the passive failures of all backends and
// reports whether any circuit is open.
func proxyBackendHealthForTest(t *testing.T) (passiveFailures int, open bool) {
	t.Helper()
	_, _, _, health, _ := ProxyRulesSnapshot()
	if len(health.Backends) == 0 {
		t.Fatal("no backends in the health status")
	}
	for _, b := range health.Backends {
		passiveFailures += b.PassiveFailures
		open = open || b.CircuitState == "open"
	}
	return passiveFailures, open
}

// A client that stops its upload is not an upstream failure: it gets 400,
// the upstream keeps a clean passive health record and the circuit stays
// closed. An upstream that fails the same request is still counted.
func TestProxyClientUploadCutIsNotChargedToUpstream(t *testing.T) {
	gin.SetMode(gin.TestMode)
	initConfigDBStoreForTest(t)
	var failUpstream atomic.Bool
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				req, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, req.Body)
				if failUpstream.Load() {
					return // close without a response
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
			}()
		}
	}()
	const health = `"buffer_request_body": false,
  "passive_health_enabled": true,
  "passive_failure_threshold": 1,
  "circuit_breaker_enabled": true,
  "circuit_breaker_open_sec": 30`
	upstreamURL := strconv.Quote("http://" + ln.Addr().String())
	configs := map[string]string{
		// One target takes the single-target path of the transport.
		"single upstream": shortBodyProxyConfig("http://"+ln.Addr().String(), health),
		// A pool takes the path that walks the ordered targets.
		"backend pool": `{
  "upstreams": [
    { "name": "a", "url": ` + upstreamURL + `, "weight": 1, "enabled": true },
    { "name": "b", "url": ` + upstreamURL + `, "weight": 1, "enabled": true }
  ],
  "backend_pools": [{ "name": "origin", "members": ["a", "b"] }],
  "default_route": {"name": "fallback", "action": {"backend_pool": "origin"}},
  ` + health + `
}`,
	}
	send := func(t *testing.T, addr, header, body string, cut bool) int {
		t.Helper()
		conn, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "POST /upload HTTP/1.1\r\nHost: example.com\r\n"+header+"\r\n"+body)
		if cut {
			_ = conn.(*net.TCPConn).CloseWrite()
		}
		_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("ReadResponse: %v", err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	for cfgName, raw := range configs {
		for _, tc := range []struct{ name, header, body string }{
			{"chunk cut inside data", "Transfer-Encoding: chunked\r\n", "64\r\n" + strings.Repeat("A", 30)},
			{"chunk cut at a boundary", "Transfer-Encoding: chunked\r\n", "5\r\nhello\r\n"},
			{"chunk cut before CRLF", "Transfer-Encoding: chunked\r\n", "5\r\nhello"},
			{"content length cut", "Content-Length: 1000\r\n", strings.Repeat("A", 100)},
		} {
			t.Run(cfgName+"/"+tc.name, func(t *testing.T) {
				failUpstream.Store(false)
				importProxyRuntimeDBForTest(t, raw)
				initProxyRuntimeForShortBodyTest(t, raw)
				r := gin.New()
				r.NoRoute(ProxyHandler)
				srv, addr := nativeHTTP1StartConfiguredTestServer(t, &nativeHTTP1Server{Handler: r})
				defer srv.Close()

				if got := send(t, addr, tc.header, tc.body, true); got != http.StatusBadRequest {
					t.Fatalf("cut upload: status=%d want 400", got)
				}
				if failures, open := proxyBackendHealthForTest(t); failures != 0 || open {
					t.Fatalf("after a cut upload: passive failures=%d open circuit=%v, want 0 and none", failures, open)
				}
				if got := send(t, addr, "Content-Length: 2\r\n", "ok", false); got != http.StatusOK {
					t.Fatalf("complete upload: status=%d want 200", got)
				}
				failUpstream.Store(true)
				if got := send(t, addr, "Content-Length: 2\r\n", "ok", false); got != http.StatusBadGateway {
					t.Fatalf("failing upstream: status=%d want 502", got)
				}
				if failures, _ := proxyBackendHealthForTest(t); failures != 1 {
					t.Fatalf("after an upstream failure: passive failures=%d want 1", failures)
				}
			})
		}
	}
}

func TestProxyRejectedHTTP1HostDoesNotAffectUpstreamHealth(t *testing.T) {
	initConfigDBStoreForTest(t)
	raw := shortBodyProxyConfig("http://127.0.0.1:8080", `"passive_health_enabled": true,
  "passive_failure_threshold": 3,
  "circuit_breaker_enabled": true,
  "circuit_breaker_open_sec": 30`)
	importProxyRuntimeDBForTest(t, raw)
	initProxyRuntimeForShortBodyTest(t, raw)
	before := requestHostRejectedTotal.Load()
	for i := 0; i < 3; i++ {
		serverConn, clientConn := net.Pipe()
		ln := &nativeHTTP1SingleConnListener{conn: serverConn, done: make(chan struct{})}
		srv := &nativeHTTP1Server{Handler: http.HandlerFunc(ServeProxyHTTP)}
		go srv.Serve(ln)
		defer srv.Close()
		defer clientConn.Close()
		_ = clientConn.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := io.WriteString(clientConn, "GET / HTTP/1.1\r\nHost: a b\r\n\r\n"); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(clientConn), nil)
		if err != nil {
			t.Fatalf("ReadResponse: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest || srv.parseErrors.Load() != 1 {
			t.Fatalf("status=%d parse errors=%d want 400 and one parse error", resp.StatusCode, srv.parseErrors.Load())
		}
	}
	if got := requestHostRejectedTotal.Load() - before; got != 0 {
		t.Fatalf("proxy Host counter grew by %d for HTTP/1 parse errors", got)
	}
	for _, u := range ProxyTransportMetricsSnapshot().Upstreams {
		if u.RequestsTotal != 0 {
			t.Fatalf("upstream attempts=%d want 0", u.RequestsTotal)
		}
	}
	if failures, open := proxyBackendHealthForTest(t); failures != 0 || open {
		t.Fatalf("passive failures=%d open circuit=%v, want 0 and none", failures, open)
	}
}

// A request that cannot be written for the upstream never reaches it, so it
// is not an upstream failure, whether the client or the configuration made it
// unusable: the upstream keeps a clean passive health record, the circuit
// stays closed, and other requests are served. The client's own mistakes get
// 400 without a retry; the rest stays 502. An upstream that fails a request is
// still counted.
func TestProxyUnsendableRequestIsNotChargedToUpstream(t *testing.T) {
	forwardRequestTrailersForTest(t)
	gin.SetMode(gin.TestMode)
	initConfigDBStoreForTest(t)
	var failUpstream atomic.Bool
	var upstreamHits atomic.Int32
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	// Serves HTTP/1.1 and cleartext HTTP/2 on one port.
	upstream := &http.Server{
		Handler: h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			upstreamHits.Add(1)
			_, _ = io.Copy(io.Discard, r.Body)
			if failUpstream.Load() {
				panic(http.ErrAbortHandler) // no response
			}
			_, _ = io.WriteString(w, "ok")
		}), &http2.Server{}),
		MaxHeaderBytes: 8 << 10,
	}
	go func() { _ = upstream.Serve(ln) }()
	defer upstream.Close()

	proxyConfig := func(mode, action string) string {
		upstreamFields := `"url": ` + strconv.Quote("http://"+ln.Addr().String()) + `, "weight": 1, "enabled": true, "http2_mode": ` + strconv.Quote(mode)
		return `{
  "upstreams": [
    { "name": "a", ` + upstreamFields + ` },
    { "name": "b", ` + upstreamFields + ` }
  ],
  "backend_pools": [{ "name": "origin", "members": ["a", "b"] }],
  "routes": [
    { "name": "bad-header", "match": {"path": {"type": "exact", "value": "/bad-header"}},
      "action": {` + action + `, "request_headers": {"set": {"X-Token": "a\nb"}}} },
    { "name": "bad-host", "match": {"path": {"type": "exact", "value": "/bad-host"}},
      "action": {` + action + `, "host_rewrite": "a?b c"} }
  ],
  "default_route": {"name": "fallback", "action": {` + action + `}},
  "retry_attempts": 1,
  "passive_health_enabled": true,
  "passive_failure_threshold": 1,
  "circuit_breaker_enabled": true,
  "circuit_breaker_open_sec": 30
}`
	}
	overHTTP1 := func(raw string) func(*testing.T, string, string) int {
		return func(t *testing.T, addr, _ string) int {
			t.Helper()
			conn, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
			_, _ = io.WriteString(conn, raw)
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatalf("ReadResponse: %v", err)
			}
			_ = resp.Body.Close()
			return resp.StatusCode
		}
	}
	// The HTTP/1 server rejects these itself; the HTTP/2 server does not.
	overHTTP2 := func(mutate func(*http.Request)) func(*testing.T, string, string) int {
		return func(t *testing.T, _, tlsAddr string) int {
			t.Helper()
			tr := &http2.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
			defer tr.CloseIdleConnections()
			req, _ := http.NewRequest(http.MethodGet, "https://"+tlsAddr+"/", nil)
			mutate(req)
			resp, err := tr.RoundTrip(req)
			if err != nil {
				t.Fatalf("RoundTrip: %v", err)
			}
			_ = resp.Body.Close()
			return resp.StatusCode
		}
	}
	plain := overHTTP1("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
	// Exercise the upstream writers directly, since the HTTP/1 parser now
	// rejects invalid hosts before transport selection.
	withHost := func(host string) func(*testing.T, string, string) int {
		return func(t *testing.T, _, _ string) int {
			t.Helper()
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Host = host
			rec := httptest.NewRecorder()
			ServeProxyHTTP(rec, req)
			return rec.Code
		}
	}

	const http1, http2Only = proxyHTTP2ModeDefault, proxyHTTP2ModeH2C
	cases := []struct {
		name       string
		modes      []string
		send       func(*testing.T, string, string) int
		wantStatus int
		retried    bool // by the next target of a pool
	}{
		{"space in Host", []string{http1, http2Only}, withHost("a b"), http.StatusBadRequest, false},
		{"tab in Host", []string{http1, http2Only}, withHost("a\tb"), http.StatusBadRequest, false},
		// An HTTP/2 upstream resets the stream for these; HTTP/1 sends them.
		{"slash in Host", []string{http2Only}, withHost("a/b"), http.StatusBadRequest, false},
		{"user information in Host", []string{http2Only}, withHost("u@example.com"), http.StatusBadRequest, false},
		{"non-ASCII Host", []string{http2Only}, withHost("\xe6\x97\xa5.example"), http.StatusBadRequest, false},
		{"space in query", []string{http1}, overHTTP2(func(r *http.Request) { r.URL.RawQuery = "a b" }), http.StatusBadRequest, false},
		{"space in trailer name", []string{http1, http2Only}, overHTTP2(func(r *http.Request) { r.Header["Trailer"] = []string{"a b"} }), http.StatusBadRequest, false},
		// Usable requests that this upstream's protocol or limits refuse.
		{"CONNECT", []string{http2Only}, overHTTP1("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"), http.StatusBadGateway, false}, // not a method to retry
		{"Upgrade", []string{http2Only}, overHTTP1("GET / HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"), http.StatusBadGateway, true},
		{"headers over the upstream limit", []string{http2Only}, overHTTP1("GET / HTTP/1.1\r\nHost: example.com\r\nX-Big: " + strings.Repeat("a", 16<<10) + "\r\n\r\n"), http.StatusBadGateway, true},
		// The configuration, not the client, makes these unusable.
		{"configured header value", []string{http1, http2Only}, overHTTP1("GET /bad-header HTTP/1.1\r\nHost: example.com\r\n\r\n"), http.StatusBadGateway, true},
		{"configured host rewrite", []string{http1, http2Only}, overHTTP1("GET /bad-host HTTP/1.1\r\nHost: example.com\r\n\r\n"), http.StatusBadGateway, true},
	}
	cert := nativeHTTP1TestCertificate(t)
	// One target takes the single-target path of the transport, a pool the
	// path that walks the ordered targets.
	for targetName, target := range map[string]struct {
		action   string
		attempts uint64
	}{
		"single upstream": {`"upstream": "a"`, 1},
		"backend pool":    {`"backend_pool": "origin"`, 2},
	} {
		for _, tc := range cases {
			for _, mode := range tc.modes {
				t.Run(targetName+"/"+tc.name+"/"+mode, func(t *testing.T) {
					failUpstream.Store(false)
					upstreamHits.Store(0)
					raw := proxyConfig(mode, target.action)
					importProxyRuntimeDBForTest(t, raw)
					initProxyRuntimeForShortBodyTest(t, raw)
					r := gin.New()
					r.NoRoute(ProxyHandler)
					srv, addr := nativeHTTP1StartConfiguredTestServer(t, &nativeHTTP1Server{Handler: r})
					defer srv.Close()
					tlsSrv, tlsAddr := nativeHTTP1StartConfiguredTLSHTTP2Server(t, &nativeHTTP1Server{Handler: r}, &tls.Config{Certificates: []tls.Certificate{cert}})
					defer tlsSrv.Close()

					if got := tc.send(t, addr, tlsAddr); got != tc.wantStatus {
						t.Fatalf("unsendable request: status=%d want %d", got, tc.wantStatus)
					}
					if hits := upstreamHits.Load(); hits != 0 {
						t.Fatalf("the upstream got %d requests, want none", hits)
					}
					if failures, open := proxyBackendHealthForTest(t); failures != 0 || open {
						t.Fatalf("after an unsendable request: passive failures=%d open circuit=%v, want 0 and none", failures, open)
					}
					wantAttempts := uint64(1)
					if tc.retried {
						wantAttempts = target.attempts
					}
					var attempts, transportErrors uint64
					for _, u := range ProxyTransportMetricsSnapshot().Upstreams {
						attempts += u.RequestsTotal
						transportErrors += u.ErrorsTransportTotal
					}
					if attempts != wantAttempts {
						t.Fatalf("attempts=%d want %d", attempts, wantAttempts)
					}
					if tc.wantStatus == http.StatusBadRequest && transportErrors != 0 {
						t.Fatalf("transport errors=%d want 0", transportErrors)
					}
					if got := plain(t, addr, tlsAddr); got != http.StatusOK {
						t.Fatalf("next request: status=%d want 200", got)
					}
					failUpstream.Store(true)
					if got := plain(t, addr, tlsAddr); got != http.StatusBadGateway {
						t.Fatalf("failing upstream: status=%d want 502", got)
					}
					if failures, _ := proxyBackendHealthForTest(t); failures != int(target.attempts) {
						t.Fatalf("after an upstream failure: passive failures=%d want %d", failures, target.attempts)
					}
				})
			}
		}
	}
}

type failingRequestBodyForTest struct{}

func (failingRequestBodyForTest) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
func (failingRequestBodyForTest) Close() error             { return nil }

// Only an error from the client body counts as the client's. Once the
// transport closes the body (it does when the upstream fails), a read error
// is the transport's.
func TestProxyRequestBodyReadErrorIgnoresReadsAfterClose(t *testing.T) {
	for _, closeFirst := range []bool{false, true} {
		req := httptest.NewRequest(http.MethodPost, "http://example.com/", nil)
		req.Body = failingRequestBodyForTest{}
		req = attachProxyRequestBodyCounter(req)
		if closeFirst {
			_ = req.Body.Close()
		}
		_, _ = req.Body.Read(make([]byte, 8))
		got := proxyRequestBodyReadError(req)
		if closeFirst && got != nil {
			t.Fatalf("read after close: recorded %v, want nil", got)
		}
		if !closeFirst && !errors.Is(got, io.ErrUnexpectedEOF) {
			t.Fatalf("client read error: recorded %v, want io.ErrUnexpectedEOF", got)
		}
	}
}

// An HTTP/2 upstream may answer before it has read the request. Clients that
// share its connection must all get their whole response.
func TestProxyHTTP2UpstreamAnswersBeforeReadingRequests(t *testing.T) {
	gin.SetMode(gin.TestMode)
	initConfigDBStoreForTest(t)
	want := strings.Repeat("x", 3000)
	answer := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, want) })
	plain := httptest.NewServer(h2c.NewHandler(answer, &http2.Server{}))
	defer plain.Close()
	encrypted := httptest.NewUnstartedServer(answer)
	encrypted.EnableHTTP2 = true
	encrypted.StartTLS()
	defer encrypted.Close()
	cert := nativeHTTP1TestCertificate(t)
	for name, upstream := range map[string]string{
		"h2c":   `{"upstreams": [{"name": "a", "url": ` + strconv.Quote(plain.URL) + `, "weight": 1, "enabled": true, "http2_mode": "h2c_prior_knowledge"}],`,
		"https": `{"tls_insecure_skip_verify": true, "force_http2": true, "upstreams": [{"name": "a", "url": ` + strconv.Quote(encrypted.URL) + `, "weight": 1, "enabled": true}],`,
	} {
		t.Run(name, func(t *testing.T) {
			raw := upstream + ` "default_route": {"name": "fallback", "action": {"upstream": "a"}}}`
			importProxyRuntimeDBForTest(t, raw)
			initProxyRuntimeForShortBodyTest(t, raw)
			r := gin.New()
			r.NoRoute(ProxyHandler)
			srv, addr := nativeHTTP1StartConfiguredTestServer(t, &nativeHTTP1Server{Handler: r})
			defer srv.Close()
			tlsSrv, tlsAddr := nativeHTTP1StartConfiguredTLSHTTP2Server(t, &nativeHTTP1Server{Handler: r}, &tls.Config{Certificates: []tls.Certificate{cert}})
			defer tlsSrv.Close()
			http1Client := &http.Transport{MaxIdleConnsPerHost: 16}
			defer http1Client.CloseIdleConnections()
			http2Client := &http2.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
			defer http2Client.CloseIdleConnections()
			var wg sync.WaitGroup
			for worker := range 16 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					client, target := http.RoundTripper(http1Client), "http://"+addr+"/"
					if worker%2 == 1 {
						client, target = http2Client, "https://"+tlsAddr+"/"
					}
					for i := range 25 {
						req, _ := http.NewRequest(http.MethodGet, target, nil)
						if i%2 == 1 {
							req, _ = http.NewRequest(http.MethodPost, target, strings.NewReader("hello"))
						}
						resp, err := client.RoundTrip(req)
						if err != nil {
							t.Errorf("%s %s: %v", req.Method, target, err)
							return
						}
						body, err := io.ReadAll(resp.Body)
						_ = resp.Body.Close()
						if resp.StatusCode != http.StatusOK || err != nil || string(body) != want {
							t.Errorf("%s %s: status=%d bytes=%d err=%v", req.Method, target, resp.StatusCode, len(body), err)
							return
						}
					}
				}()
			}
			wg.Wait()
		})
	}
}

func TestProxyBufferedHeadResponseKeepsContentLength(t *testing.T) {
	prev := proxyRt
	defer func() { proxyRt = prev }()
	proxyRt = &proxyRuntime{effectiveCfg: normalizeProxyRulesConfig(ProxyRulesConfig{MaxResponseBufferBytes: 8})}
	for _, length := range []string{"", "5", "100"} {
		req := httptest.NewRequest(http.MethodHead, "/doc", nil)
		res := &http.Response{Request: req, StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody}
		if length != "" {
			res.Header.Set("Content-Length", length)
			res.ContentLength, _ = strconv.ParseInt(length, 10, 64)
		}
		if err := onProxyResponse(res); err != nil {
			t.Fatalf("Content-Length %q: %v", length, err)
		}
		if got := res.Header.Get("Content-Length"); got != length {
			t.Errorf("Content-Length=%q want %q", got, length)
		}
	}
}

func TestProxyConfigRejectsErrorHTMLFileThatIsNotAHTMLFile(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret.conf")
	if err := os.WriteFile(secret, []byte("password=hunter2"), 0o600); err != nil {
		t.Fatal(err)
	}
	raw := `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8080", "weight": 1, "enabled": true }
  ],
  "error_html_file": "` + secret + `"
}`
	const rule = "error_html_file must name a regular .html or .htm file of at most 1 MiB"
	if _, err := ValidateProxyRulesRaw(raw); err == nil || !strings.Contains(err.Error(), rule) {
		t.Fatalf("validate: err=%v", err)
	}
	if _, _, _, err := NormalizeProxyRulesRawStandalone(raw); err == nil || !strings.Contains(err.Error(), rule) {
		t.Fatalf("standalone normalize (Center): err=%v", err)
	}
	// A stored configuration that breaks the rule stops the Gateway at startup,
	// like any other invalid proxy setting.
	path := filepath.Join(dir, "proxy.json")
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	err := InitProxyRuntime(path, 1)
	if err == nil || !strings.Contains(err.Error(), "invalid proxy config") || !strings.Contains(err.Error(), rule) {
		t.Fatalf("startup: err=%v", err)
	}
	if strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("startup error carries the file content: %v", err)
	}
}

// A malformed header line of an upstream response may be a cookie or another
// credential. The error that reaches the log must not carry it.
func TestProxyUpstreamMalformedHeaderLineIsNotLogged(t *testing.T) {
	gin.SetMode(gin.TestMode)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	const secret = "sid-4f9c2d71-secret"
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				_, _ = bufio.NewReader(conn).ReadString('\n')
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nSet-Cookie sid="+secret+"\r\nContent-Length: 0\r\n\r\n")
			}()
		}
	}()
	initProxyRuntimeForShortBodyTest(t, shortBodyProxyConfig("http://"+ln.Addr().String(), `"max_response_buffer_bytes": 0`))

	logged := &lockedLogBuffer{}
	prev := log.Writer()
	log.SetOutput(logged)
	defer log.SetOutput(prev)

	r := gin.New()
	r.NoRoute(ProxyHandler)
	srv := httptest.NewServer(r)
	defer srv.Close()
	res, err := http.Get(srv.URL + "/page")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != http.StatusBadGateway {
		t.Fatalf("status=%d body=%q, want 502", res.StatusCode, body)
	}
	// The failure is logged after the response is written, and the event is
	// written asynchronously.
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if text := logged.String(); strings.Contains(text, "upstream unavailable") && strings.Contains(text, `"event":"proxy_error"`) {
			break
		}
	}
	if !strings.Contains(logged.String(), "upstream unavailable") || !strings.Contains(logged.String(), `"event":"proxy_error"`) {
		t.Fatalf("the failure was not logged: %q", logged.String())
	}
	if strings.Contains(logged.String(), secret) || strings.Contains(string(body), secret) {
		t.Fatalf("a header line of the upstream response reached the log or the response:\n%s", logged.String())
	}
}

// lockedLogBuffer collects log output that asynchronous writers also append to.
type lockedLogBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *lockedLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// Proxy-Connection is a hop-by-hop header, as Connection and Keep-Alive are.
// An HTTP/2 upstream rejects it, so it would turn a usable request into a 502.
func TestProxyDropsProxyConnection(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, mode := range []string{proxyHTTP2ModeDefault, proxyHTTP2ModeH2C} {
		t.Run(mode, func(t *testing.T) {
			seen := make(chan []string, 1)
			upstream := httptest.NewServer(h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				seen <- r.Header.Values("Proxy-Connection")
				if r.ProtoMajor == 1 {
					w.Header().Set("Proxy-Connection", "close")
				}
				_, _ = io.WriteString(w, "ok")
			}), &http2.Server{}))
			defer upstream.Close()
			initProxyRuntimeForShortBodyTest(t, `{
  "upstreams": [{ "name": "primary", "url": `+strconv.Quote(upstream.URL)+`, "weight": 1, "enabled": true, "http2_mode": `+strconv.Quote(mode)+` }],
  "default_route": {"name":"fallback","action":{"upstream":"primary"}}
}`)
			r := gin.New()
			r.NoRoute(ProxyHandler)
			srv := httptest.NewServer(r)
			defer srv.Close()

			req, _ := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
			req.Header.Set("Proxy-Connection", "keep-alive")
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			if res.StatusCode != http.StatusOK || len(res.Header.Values("Proxy-Connection")) != 0 {
				t.Fatalf("status=%d Proxy-Connection=%q, want 200 and none", res.StatusCode, res.Header.Values("Proxy-Connection"))
			}
			if got := <-seen; len(got) != 0 {
				t.Fatalf("the upstream got Proxy-Connection %q", got)
			}
		})
	}
}
