package handler

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/quic-go/quic-go/http3"

	"tukuyomi/internal/bypassconf"
	"tukuyomi/internal/config"
	"tukuyomi/internal/proxyaccesslog"
	"tukuyomi/internal/waf"

	"golang.org/x/net/http2"
)

func boolValue(v any) bool {
	b, _ := v.(bool)
	return b
}

type testProxyStatusWriter struct {
	http.ResponseWriter
	status int
	size   int
}

func (w testProxyStatusWriter) Status() int {
	return w.status
}

func (w testProxyStatusWriter) Size() int {
	return w.size
}

func TestProxyHandlerEmitsAccessLogWithBodyByteCounts(t *testing.T) {
	gin.SetMode(gin.TestMode)
	initConfigDBStoreForTest(t)
	trustForwardedClientIPForTest(t, "X-Forwarded-For", "127.0.0.0/8", "::1/128")

	var observedUpstreamName string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		observedUpstreamName = r.Header.Get(proxyObservabilityUpstreamNameHeader)
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatalf("read upstream body: %v", err)
		}
		if string(body) != "payload" {
			t.Fatalf("upstream body=%q want=payload", string(body))
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("pong"))
	}))
	defer upstream.Close()

	proxyCfgPath := filepath.Join(t.TempDir(), "proxy.json")
	raw := `{
  "upstreams": [
    { "name": "primary", "url": ` + strconv.Quote(upstream.URL) + `, "weight": 1, "enabled": true }
  ],
  "default_route": {"name":"fallback","action":{"upstream":"primary"}},
  "emit_upstream_name_request_header": true,
  "buffer_request_body": true
}`
	if err := os.WriteFile(proxyCfgPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write proxy config: %v", err)
	}
	importProxyRuntimeDBForTest(t, raw)
	if err := InitProxyRuntime(proxyCfgPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	r := gin.New()
	r.NoRoute(ProxyHandler)
	srv := httptest.NewServer(r)
	defer srv.Close()

	req, err := http.NewRequest(http.MethodPost, srv.URL+"/upload?mode=test", strings.NewReader("payload"))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("X-Country-Code", "jp")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusCreated {
		t.Fatalf("status=%d want=%d", res.StatusCode, http.StatusCreated)
	}
	if observedUpstreamName != "primary" {
		t.Fatalf("%s=%q want=primary", proxyObservabilityUpstreamNameHeader, observedUpstreamName)
	}

	events := readProxyLogEvents(t)
	evt := findLastProxyLogEvent(t, events, "proxy_access")
	if got := intValue(evt["status"]); got != http.StatusCreated {
		t.Fatalf("proxy_access status=%d want=%d", got, http.StatusCreated)
	}
	if got := anyToString(evt["method"]); got != http.MethodPost {
		t.Fatalf("proxy_access method=%q want=%s", got, http.MethodPost)
	}
	if got := anyToString(evt["selected_upstream"]); got != "primary" {
		t.Fatalf("proxy_access selected_upstream=%q want=primary", got)
	}
	if got := anyToString(evt["selected_upstream_url"]); got != upstream.URL {
		t.Fatalf("proxy_access selected_upstream_url=%q want=%q", got, upstream.URL)
	}
	if got := anyToString(evt["selected_upstream_admin_state"]); got != "enabled" {
		t.Fatalf("proxy_access selected_upstream_admin_state=%q want=enabled", got)
	}
	if got := anyToString(evt["selected_upstream_health_state"]); got != "unknown" {
		t.Fatalf("proxy_access selected_upstream_health_state=%q want=unknown", got)
	}
	if got := intValue(evt["selected_upstream_effective_weight"]); got != 1 {
		t.Fatalf("proxy_access selected_upstream_effective_weight=%d want=1", got)
	}
	if got := boolValue(evt["selected_upstream_effective_selectable"]); !got {
		t.Fatalf("proxy_access selected_upstream_effective_selectable=%v want=true", got)
	}
	if got := intValue(evt["selected_upstream_inflight"]); got != 0 {
		t.Fatalf("proxy_access selected_upstream_inflight=%d want=0", got)
	}
	if got := intValue(evt["request_body_bytes"]); got != len("payload") {
		t.Fatalf("proxy_access request_body_bytes=%d want=%d", got, len("payload"))
	}
	if got := intValue(evt["response_body_bytes"]); got != len("pong") {
		t.Fatalf("proxy_access response_body_bytes=%d want=%d", got, len("pong"))
	}
	if got := anyToString(evt["country"]); got != "JP" {
		t.Fatalf("proxy_access country=%q want=JP", got)
	}
	if got := anyToString(evt["country_source"]); got != "header" {
		t.Fatalf("proxy_access country_source=%q want=header", got)
	}
}

func TestProxyHandlerHTTP2AccessLogUsesActualResponseStatus(t *testing.T) {
	gin.SetMode(gin.TestMode)
	initConfigDBStoreForTest(t)

	const responseBody = "missing"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(responseBody))
	}))
	defer upstream.Close()

	proxyCfgPath := filepath.Join(t.TempDir(), "proxy.json")
	raw := `{
  "upstreams": [
    { "name": "primary", "url": ` + strconv.Quote(upstream.URL) + `, "weight": 1, "enabled": true }
  ],
  "default_route": {"name":"fallback","action":{"upstream":"primary"}}
}`
	if err := os.WriteFile(proxyCfgPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write proxy config: %v", err)
	}
	importProxyRuntimeDBForTest(t, raw)
	if err := InitProxyRuntime(proxyCfgPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	r := gin.New()
	r.NoRoute(ProxyHandler)
	cert := nativeHTTP1TestCertificate(t)
	srv, addr := nativeHTTP1StartConfiguredTLSHTTP2Server(t, &nativeHTTP1Server{Handler: r}, &tls.Config{Certificates: []tls.Certificate{cert}})
	defer srv.Close()

	tr := &http2.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	req, err := http.NewRequest(http.MethodGet, "https://"+addr+"/robots.txt", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	res, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if got := res.StatusCode; got != http.StatusNotFound {
		t.Fatalf("status=%d want=%d body=%q", got, http.StatusNotFound, string(body))
	}

	evt := findLastProxyLogEvent(t, readProxyLogEvents(t), "proxy_access")
	if got := anyToString(evt["path"]); got != "/robots.txt" {
		t.Fatalf("proxy_access path=%q want=/robots.txt", got)
	}
	if got := intValue(evt["status"]); got != http.StatusNotFound {
		t.Fatalf("proxy_access status=%d want=%d", got, http.StatusNotFound)
	}
	if got := intValue(evt["response_body_bytes"]); got != len(responseBody) {
		t.Fatalf("proxy_access response_body_bytes=%d want=%d", got, len(responseBody))
	}
}

// The public listener serves the proxy without gin, whose writer would know the
// status by itself.
func TestProxyHandlerHTTP3AccessLogUsesActualResponseStatus(t *testing.T) {
	initConfigDBStoreForTest(t)

	const responseBody = "missing"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(responseBody))
	}))
	defer upstream.Close()

	proxyCfgPath := filepath.Join(t.TempDir(), "proxy.json")
	raw := `{
  "upstreams": [
    { "name": "primary", "url": ` + strconv.Quote(upstream.URL) + `, "weight": 1, "enabled": true }
  ],
  "default_route": {"name":"fallback","action":{"upstream":"primary"}}
}`
	if err := os.WriteFile(proxyCfgPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write proxy config: %v", err)
	}
	importProxyRuntimeDBForTest(t, raw)
	if err := InitProxyRuntime(proxyCfgPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	defer pc.Close()
	srv := &http3.Server{
		TLSConfig: &tls.Config{Certificates: []tls.Certificate{nativeHTTP1TestCertificate(t)}},
		Handler:   WithProxyResponseAbort(httpHandlerFunc(ServeProxyHTTP)),
	}
	go func() { _ = srv.Serve(pc) }()
	defer srv.Close()

	tr := &http3.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer tr.Close()
	req, err := http.NewRequest(http.MethodGet, "https://"+pc.LocalAddr().String()+"/robots.txt", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	res, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if got := res.StatusCode; got != http.StatusNotFound {
		t.Fatalf("status=%d want=%d body=%q", got, http.StatusNotFound, string(body))
	}

	// The handler logs the request after it has written the response.
	var evt map[string]any
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		events := readProxyLogEvents(t)
		if countProxyLogEvents(events, "proxy_access") > 0 {
			evt = findLastProxyLogEvent(t, events, "proxy_access")
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no proxy_access event")
		}
	}
	if got := intValue(evt["status"]); got != http.StatusNotFound {
		t.Fatalf("proxy_access status=%d want=%d", got, http.StatusNotFound)
	}
	if got := intValue(evt["response_body_bytes"]); got != len(responseBody) {
		t.Fatalf("proxy_access response_body_bytes=%d want=%d", got, len(responseBody))
	}
}

func TestEmitProxyAccessLogMinimalSkipsExpandedFields(t *testing.T) {
	initConfigDBStoreForTest(t)

	proxyaccesslog.SetRuntimeMode(proxyaccesslog.ModeMinimal)
	t.Cleanup(func() {
		proxyaccesslog.SetRuntimeMode(proxyaccesslog.ModeFull)
	})

	req := httptest.NewRequest(http.MethodGet, "http://proxy.local/demo", nil)
	classification := proxyRouteClassification{
		Source:        proxyRouteResolutionRoute,
		RouteName:     "route-a",
		OriginalHost:  "proxy.local",
		OriginalPath:  "/demo",
		RewrittenPath: "/demo",
	}
	selection := proxyRouteTransportSelection{
		SelectedUpstream:    "primary",
		SelectedUpstreamURL: "http://backend.local",
	}
	ctx := withProxyRouteClassification(req.Context(), classification)
	ctx = withProxyRouteTransportSelection(ctx, selection)
	req = req.WithContext(ctx)

	rec := httptest.NewRecorder()
	emitProxyAccessLog(req, testProxyStatusWriter{ResponseWriter: rec, status: http.StatusAccepted}, "req-1", "198.51.100.10", "JP")

	events := readProxyLogEvents(t)
	evt := findLastProxyLogEvent(t, events, "proxy_access")
	if got := intValue(evt["status"]); got != http.StatusAccepted {
		t.Fatalf("proxy_access status=%d want=%d", got, http.StatusAccepted)
	}
	if got := anyToString(evt["selected_upstream"]); got != "" {
		t.Fatalf("minimal selected_upstream=%q want empty", got)
	}
	if got := intValue(evt["request_body_bytes"]); got != 0 {
		t.Fatalf("minimal request_body_bytes=%d want omitted/zero", got)
	}
}

func TestEmitProxyAccessLogCanceledRequestWithoutResponseUses499(t *testing.T) {
	gin.SetMode(gin.TestMode)
	initConfigDBStoreForTest(t)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req := httptest.NewRequest(http.MethodGet, "https://proxy.local/favicon.ico", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	ginCtx, _ := gin.CreateTestContext(rec)
	ginCtx.Request = req

	emitProxyAccessLog(ginCtx.Request, ginCtx.Writer, "req-canceled", "198.51.100.10", "JP")

	evt := findLastProxyLogEvent(t, readProxyLogEvents(t), "proxy_access")
	if got := intValue(evt["status"]); got != proxyStatusClientClosedRequest {
		t.Fatalf("proxy_access status=%d want=%d", got, proxyStatusClientClosedRequest)
	}
	if got := anyToString(evt["path"]); got != "/favicon.ico" {
		t.Fatalf("proxy_access path=%q want=/favicon.ico", got)
	}
}

func TestProxyAccessLogStatusAfterClientClosesOnNativeHTTP1(t *testing.T) {
	cases := []struct {
		name       string
		answer     bool
		wantStatus int
	}{
		{"closed after the full answer", true, http.StatusOK},
		{"closed before any answer", false, proxyStatusClientClosedRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			statuses := make(chan int, 1)
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.answer {
					w.Header().Set("Content-Length", "2")
					_, _ = w.Write([]byte("ok"))
				}
				// The server cancels the request when the client closes the connection.
				<-r.Context().Done()
				statuses <- proxyAccessLogStatus(r, w)
			})
			srv, addr := nativeHTTP1StartConfiguredTestServer(t, &nativeHTTP1Server{Handler: handler})
			defer srv.Close()

			conn, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatalf("Dial: %v", err)
			}
			defer conn.Close()
			if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: proxy.local\r\n\r\n"); err != nil {
				t.Fatalf("write request: %v", err)
			}
			if tc.answer {
				if _, err := io.ReadFull(conn, make([]byte, len("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))); err != nil {
					t.Fatalf("read answer: %v", err)
				}
			}
			_ = conn.Close()

			select {
			case got := <-statuses:
				if got != tc.wantStatus {
					t.Fatalf("access log status=%d want=%d", got, tc.wantStatus)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("the request was not canceled after the client closed the connection")
			}
		})
	}
}

// A 101 goes out on the connection that the proxy takes over, past the response
// writer. The public listener serves the proxy without gin, whose writer would
// count such a connection as answered.
func TestProxyHandlerAccessLogRecordsUpgradeAs101(t *testing.T) {
	setProxyEngineModeForTest(t, config.ProxyEngineModeTukuyomiProxy)
	for _, tc := range []struct {
		name        string
		afterSwitch func(net.Conn)
	}{
		{"upstream closes first", func(conn net.Conn) {
			defer conn.Close()
			_, _ = io.WriteString(conn, "ping")
		}},
		{"client closes first", func(conn net.Conn) {
			defer conn.Close()
			_, _ = io.WriteString(conn, "ping")
			_, _ = io.Copy(io.Discard, conn)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			initConfigDBStoreForTest(t)
			upstream := newRawUpgradeServer(t, "websocket", tc.afterSwitch)
			defer upstream.Close()

			proxyCfgPath := filepath.Join(t.TempDir(), "proxy.json")
			raw := `{
  "upstreams": [
    { "name": "primary", "url": ` + strconv.Quote(upstream.URL) + `, "weight": 1, "enabled": true }
  ],
  "default_route": {"name":"fallback","action":{"upstream":"primary"}}
}`
			if err := os.WriteFile(proxyCfgPath, []byte(raw), 0o600); err != nil {
				t.Fatalf("write proxy config: %v", err)
			}
			importProxyRuntimeDBForTest(t, raw)
			if err := InitProxyRuntime(proxyCfgPath, 2); err != nil {
				t.Fatalf("InitProxyRuntime: %v", err)
			}

			srv, addr := nativeHTTP1StartTestServer(t, httpHandlerFunc(ServeProxyHTTP))
			defer srv.Close()

			res := doUpgradeRequestWithClient(t, "http://"+addr+"/ws", "websocket", &http.Client{})
			defer res.Body.Close()
			if res.StatusCode != http.StatusSwitchingProtocols {
				t.Fatalf("status=%d want=101", res.StatusCode)
			}
			if _, err := io.ReadFull(res.Body, make([]byte, len("ping"))); err != nil {
				t.Fatalf("read tunnel: %v", err)
			}
			if err := res.Body.Close(); err != nil {
				t.Fatalf("close tunnel: %v", err)
			}

			// The handler logs the request when the tunnel has ended.
			var evt map[string]any
			for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
				events := readProxyLogEvents(t)
				if countProxyLogEvents(events, "proxy_access") > 0 {
					evt = findLastProxyLogEvent(t, events, "proxy_access")
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("no proxy_access event")
				}
			}
			if got := intValue(evt["status"]); got != http.StatusSwitchingProtocols {
				t.Fatalf("proxy_access status=%d want=101", got)
			}
		})
	}
}

func TestEmitProxyAccessLogOffSkipsAccessEvent(t *testing.T) {
	initConfigDBStoreForTest(t)

	proxyaccesslog.SetRuntimeMode(proxyaccesslog.ModeOff)
	t.Cleanup(func() {
		proxyaccesslog.SetRuntimeMode(proxyaccesslog.ModeFull)
	})

	req := httptest.NewRequest(http.MethodGet, "http://proxy.local/demo", nil)
	rec := httptest.NewRecorder()
	emitProxyAccessLog(req, testProxyStatusWriter{ResponseWriter: rec, status: http.StatusOK}, "req-1", "198.51.100.10", "JP")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := FlushProxyAccessLogAsync(ctx); err != nil {
		t.Fatalf("flush proxy access log: %v", err)
	}
	events := readProxyLogEvents(t)
	if got := countProxyLogEvents(events, "proxy_access"); got != 0 {
		t.Fatalf("access_log_mode=off wrote %d proxy_access events: %#v", got, events)
	}
}

func TestProxyHandlerBlocksRouteAccessCIDRMissBeforeUpstream(t *testing.T) {
	gin.SetMode(gin.TestMode)
	initConfigDBStoreForTest(t)

	upstreamHit := false
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHit = true
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()

	proxyCfgPath := filepath.Join(t.TempDir(), "proxy.json")
	raw := `{
  "upstreams": [
    { "name": "center", "url": ` + strconv.Quote(upstream.URL) + `, "weight": 1, "enabled": true }
  ],
  "routes": [
    {
      "name": "center-ui",
      "priority": 10,
      "match": { "path": { "type": "prefix", "value": "/center-ui" } },
      "access": { "allow_cidrs": ["203.0.113.10/32"] },
      "action": { "upstream": "center" }
    }
  ]
}`
	if err := os.WriteFile(proxyCfgPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write proxy config: %v", err)
	}
	importProxyRuntimeDBForTest(t, raw)
	if err := InitProxyRuntime(proxyCfgPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	r := gin.New()
	r.NoRoute(ProxyHandler)
	srv := httptest.NewServer(r)
	defer srv.Close()

	req, err := http.NewRequest(http.MethodGet, srv.URL+"/center-ui/", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set("X-Forwarded-For", "203.0.113.10")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("status=%d want=%d", res.StatusCode, http.StatusForbidden)
	}
	if contentType := res.Header.Get("Content-Type"); !strings.Contains(contentType, "application/json") {
		t.Fatalf("content-type=%q want application/json", contentType)
	}
	if cacheControl := res.Header.Get("Cache-Control"); cacheControl != "no-store" {
		t.Fatalf("cache-control=%q want no-store", cacheControl)
	}
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if !strings.Contains(string(body), "route source forbidden") {
		t.Fatalf("body=%q want route source forbidden", string(body))
	}
	if upstreamHit {
		t.Fatal("upstream was called despite route access block")
	}
}

func TestProxyHandlerBypassesEdgeGateForLocalCenterProtectedRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restoreEdgeRuntime := setEdgeRuntimeForTest(true, true)
	defer restoreEdgeRuntime()
	store := initConfigDBStoreForTest(t)

	identity, err := newEdgeDeviceIdentity("gateway-a", "default")
	if err != nil {
		t.Fatalf("newEdgeDeviceIdentity: %v", err)
	}
	identity.EnrollmentStatus = edgeEnrollmentStatusPending
	identity.CenterURL = "http://127.0.0.1:9092"
	if err := upsertEdgeDeviceIdentity(store, identity); err != nil {
		t.Fatalf("upsertEdgeDeviceIdentity: %v", err)
	}
	if gate := currentEdgeProxyGateState(); !gate.Locked {
		t.Fatalf("test requires locked edge gate, got %+v", gate)
	}

	centerHit := false
	center := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		centerHit = true
		w.WriteHeader(http.StatusNoContent)
	}))
	defer center.Close()

	proxyCfgPath := filepath.Join(t.TempDir(), "proxy.json")
	raw := `{
  "upstreams": [
    { "name": "center", "url": ` + strconv.Quote(center.URL) + `, "weight": 1, "enabled": true }
  ],
  "routes": [
    {
      "name": "center-ui",
      "priority": 10,
      "match": { "path": { "type": "prefix", "value": "/center-ui" } },
      "action": { "upstream": "center" }
    },
    {
      "name": "app",
      "priority": 20,
      "match": { "path": { "type": "prefix", "value": "/app" } },
      "action": { "upstream": "center" }
    }
  ]
}`
	if err := os.WriteFile(proxyCfgPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write proxy config: %v", err)
	}
	importProxyRuntimeDBForTest(t, raw)
	if err := InitProxyRuntime(proxyCfgPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	r := gin.New()
	r.NoRoute(ProxyHandler)
	srv := httptest.NewServer(r)
	defer srv.Close()

	centerRes, err := http.Get(srv.URL + "/center-ui/")
	if err != nil {
		t.Fatalf("center-ui request: %v", err)
	}
	_ = centerRes.Body.Close()
	if centerRes.StatusCode != http.StatusNoContent {
		t.Fatalf("center-ui status=%d want %d", centerRes.StatusCode, http.StatusNoContent)
	}
	if !centerHit {
		t.Fatal("center route did not reach upstream")
	}

	// The route opens the gate, but the path is still refused.
	centerHit = false
	dottedRes, err := http.Get(srv.URL + "/center-ui/../app/")
	if err != nil {
		t.Fatalf("dotted center-ui request: %v", err)
	}
	_ = dottedRes.Body.Close()
	if dottedRes.StatusCode != http.StatusBadRequest || centerHit {
		t.Fatalf("dotted center-ui status=%d want %d, reached upstream=%v", dottedRes.StatusCode, http.StatusBadRequest, centerHit)
	}

	appRes, err := http.Get(srv.URL + "/app/")
	if err != nil {
		t.Fatalf("app request: %v", err)
	}
	defer appRes.Body.Close()
	if appRes.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("app status=%d want %d", appRes.StatusCode, http.StatusServiceUnavailable)
	}
	body, err := io.ReadAll(appRes.Body)
	if err != nil {
		t.Fatalf("read app body: %v", err)
	}
	if !strings.Contains(string(body), "device_not_approved") {
		t.Fatalf("app body=%q want device_not_approved", string(body))
	}
}

func TestProxyHandlerDisabledEmitUpstreamNameHeaderStripsSpoofedHeader(t *testing.T) {
	gin.SetMode(gin.TestMode)
	initConfigDBStoreForTest(t)

	var observedUpstreamName string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		observedUpstreamName = r.Header.Get(proxyObservabilityUpstreamNameHeader)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("pong"))
	}))
	defer upstream.Close()

	proxyCfgPath := filepath.Join(t.TempDir(), "proxy.json")
	raw := `{
  "emit_upstream_name_request_header": false,
  "upstreams": [
    { "name": "primary", "url": ` + strconv.Quote(upstream.URL) + `, "weight": 1, "enabled": true }
  ],
  "routes": [
    {
      "name": "primary",
      "priority": 10,
      "action": {
        "upstream": "primary"
      }
    }
  ]
}`
	if err := os.WriteFile(proxyCfgPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write proxy config: %v", err)
	}
	importProxyRuntimeDBForTest(t, raw)
	if err := InitProxyRuntime(proxyCfgPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	r := gin.New()
	r.NoRoute(ProxyHandler)
	srv := httptest.NewServer(r)
	defer srv.Close()

	req, err := http.NewRequest(http.MethodGet, srv.URL+"/", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Header.Set(proxyObservabilityUpstreamNameHeader, "spoofed")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status=%d want=%d", res.StatusCode, http.StatusOK)
	}
	if observedUpstreamName != "" {
		t.Fatalf("%s=%q want empty", proxyObservabilityUpstreamNameHeader, observedUpstreamName)
	}
}

func TestProxyHandlerCountryBlockLogOmitsSelectedTargetFields(t *testing.T) {
	gin.SetMode(gin.TestMode)
	initConfigDBStoreForTest(t)
	trustForwardedClientIPForTest(t, "X-Forwarded-For", "127.0.0.0/8", "::1/128")

	prevCountry := GetCountryBlockFile()
	t.Cleanup(func() {
		restoreDir := t.TempDir()
		restorePath := filepath.Join(restoreDir, "country-block.json")
		raw, err := json.Marshal(prevCountry)
		if err != nil {
			t.Fatalf("marshal previous country block: %v", err)
		}
		if err := os.WriteFile(restorePath, raw, 0o600); err != nil {
			t.Fatalf("write restored country block: %v", err)
		}
		importCountryBlockDBForTest(t, string(raw))
		if err := InitCountryBlock(restorePath, ""); err != nil {
			t.Fatalf("restore country block: %v", err)
		}
	})

	tmp := t.TempDir()
	countryPath := filepath.Join(tmp, "country-block.json")
	if err := os.WriteFile(countryPath, []byte(`{
  "default": {
    "blocked_countries": ["JP"]
  }
}`), 0o600); err != nil {
		t.Fatalf("write country-block.json: %v", err)
	}
	importCountryBlockDBForTest(t, `{
  "default": {
    "blocked_countries": ["JP"]
  }
}`)
	if err := InitCountryBlock(countryPath, ""); err != nil {
		t.Fatalf("InitCountryBlock: %v", err)
	}

	proxyCfgPath := filepath.Join(tmp, "proxy.json")
	raw := `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8080", "weight": 1, "enabled": true }
  ],
  "routes": [
    {
      "name": "service-a",
      "priority": 10,
      "match": {
        "hosts": ["api.example.com"],
        "path": { "type": "prefix", "value": "/servicea/" }
      },
      "action": {
        "upstream": "primary",
        "host_rewrite": "service-a.internal",
        "path_rewrite": { "prefix": "/service-a/" }
      }
    }
  ]
}`
	if err := os.WriteFile(proxyCfgPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write proxy config: %v", err)
	}
	importProxyRuntimeDBForTest(t, raw)
	if err := InitProxyRuntime(proxyCfgPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	r := gin.New()
	r.NoRoute(ProxyHandler)
	srv := httptest.NewServer(r)
	defer srv.Close()

	req, err := http.NewRequest(http.MethodGet, srv.URL+"/servicea/users?lang=ja", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Host = "api.example.com"
	req.Header.Set("X-Country-Code", "jp")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("status=%d want=%d", res.StatusCode, http.StatusForbidden)
	}

	events := readProxyLogEvents(t)
	routeEvt := findLastProxyLogEvent(t, events, "proxy_route")
	if got := anyToString(routeEvt["method"]); got != http.MethodGet {
		t.Fatalf("proxy_route method=%q want=%s", got, http.MethodGet)
	}
	if got := anyToString(routeEvt["selected_route"]); got != "service-a" {
		t.Fatalf("proxy_route selected_route=%q want=service-a", got)
	}
	if got := anyToString(routeEvt["selected_upstream"]); got != "" {
		t.Fatalf("proxy_route selected_upstream=%q want empty", got)
	}
	if got := anyToString(routeEvt["selected_upstream_admin_state"]); got != "" {
		t.Fatalf("proxy_route selected_upstream_admin_state=%q want empty", got)
	}
	if got := anyToString(routeEvt["selected_upstream_health_state"]); got != "" {
		t.Fatalf("proxy_route selected_upstream_health_state=%q want empty", got)
	}

	blockEvt := findLastProxyLogEvent(t, events, "country_block")
	if got := anyToString(blockEvt["selected_route"]); got != "service-a" {
		t.Fatalf("country_block selected_route=%q want=service-a", got)
	}
	if got := anyToString(blockEvt["selected_upstream"]); got != "" {
		t.Fatalf("country_block selected_upstream=%q want empty", got)
	}
	if got := anyToString(blockEvt["selected_upstream_url"]); got != "" {
		t.Fatalf("country_block selected_upstream_url=%q want empty", got)
	}
	if got := anyToString(blockEvt["selected_upstream_admin_state"]); got != "" {
		t.Fatalf("country_block selected_upstream_admin_state=%q want empty", got)
	}
	if got := anyToString(blockEvt["selected_upstream_health_state"]); got != "" {
		t.Fatalf("country_block selected_upstream_health_state=%q want empty", got)
	}
}

func TestProxyHandlerEmitsErrorLogWithBodyByteCounts(t *testing.T) {
	gin.SetMode(gin.TestMode)
	initConfigDBStoreForTest(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen failed: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	proxyCfgPath := filepath.Join(t.TempDir(), "proxy.json")
	raw := `{
  "upstreams": [
    { "name": "primary", "url": "http://` + addr + `", "weight": 1, "enabled": true }
  ],
  "default_route": {"name":"fallback","action":{"upstream":"primary"}},
  "buffer_request_body": true
}`
	if err := os.WriteFile(proxyCfgPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write proxy config: %v", err)
	}
	importProxyRuntimeDBForTest(t, raw)
	if err := InitProxyRuntime(proxyCfgPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	r := gin.New()
	r.NoRoute(ProxyHandler)
	srv := httptest.NewServer(r)
	defer srv.Close()

	req, err := http.NewRequest(http.MethodPost, srv.URL+"/upload", strings.NewReader("abc"))
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusBadGateway {
		t.Fatalf("status=%d want=%d", res.StatusCode, http.StatusBadGateway)
	}

	events := readProxyLogEvents(t)
	errEvt := findLastProxyLogEvent(t, events, "proxy_error")
	if got := intValue(errEvt["request_body_bytes"]); got != len("abc") {
		t.Fatalf("proxy_error request_body_bytes=%d want=%d", got, len("abc"))
	}
	if got := intValue(errEvt["response_body_bytes"]); got <= 0 {
		t.Fatalf("proxy_error response_body_bytes=%d want>0", got)
	}

	accessEvt := findLastProxyLogEvent(t, events, "proxy_access")
	if got := intValue(accessEvt["status"]); got != http.StatusBadGateway {
		t.Fatalf("proxy_access status=%d want=%d", got, http.StatusBadGateway)
	}
}

func TestStatusHandlerIncludesProxyUpstreamKeepAlive(t *testing.T) {
	gin.SetMode(gin.TestMode)
	initConfigDBStoreForTest(t)

	proxyCfgPath := filepath.Join(t.TempDir(), "proxy.json")
	raw := `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8080", "weight": 1, "enabled": true }
  ],
  "default_route": {"name":"fallback","action":{"upstream":"primary"}},
  "upstream_keepalive_sec": 45
}`
	if err := os.WriteFile(proxyCfgPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write proxy config: %v", err)
	}
	importProxyRuntimeDBForTest(t, raw)
	if err := InitProxyRuntime(proxyCfgPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodGet, "/tukuyomi-api/status", nil)

	StatusHandler(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d want=%d body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	var payload map[string]any
	if err := json.NewDecoder(bytes.NewReader(rec.Body.Bytes())).Decode(&payload); err != nil {
		t.Fatalf("decode status body: %v", err)
	}
	if got := intValue(payload["proxy_upstream_keepalive_sec"]); got != 45 {
		t.Fatalf("proxy_upstream_keepalive_sec=%d want=45", got)
	}
	if got := anyToString(payload["request_country_effective_mode"]); got != "header" {
		t.Fatalf("request_country_effective_mode=%q want=header", got)
	}
	if got := anyToString(payload["request_country_managed_path"]); got != managedRequestCountryMMDBPath() {
		t.Fatalf("request_country_managed_path=%q want=%q", got, managedRequestCountryMMDBPath())
	}
}

func readProxyLogEvents(t *testing.T) []map[string]any {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := FlushProxyAccessLogAsync(ctx); err != nil {
		t.Fatalf("flush proxy access log: %v", err)
	}

	store := getLogsStatsStore()
	if store == nil {
		t.Fatal("expected sqlite store")
	}
	lines, _, _, _, err := store.ReadWAFLogs("", 1000, nil, "", "", "", time.Time{}, time.Time{})
	if err != nil {
		t.Fatalf("read db logs: %v", err)
	}
	out := make([]map[string]any, 0, len(lines))
	for _, line := range lines {
		evt := map[string]any(line)
		out = append(out, evt)
	}
	return out
}

func countProxyLogEvents(events []map[string]any, want string) int {
	count := 0
	for _, evt := range events {
		if anyToString(evt["event"]) == want {
			count++
		}
	}
	return count
}

func findLastProxyLogEvent(t *testing.T, events []map[string]any, want string) map[string]any {
	t.Helper()

	for i := len(events) - 1; i >= 0; i-- {
		if anyToString(events[i]["event"]) == want {
			return events[i]
		}
	}
	t.Fatalf("missing log event %q in %#v", want, events)
	return nil
}

type bodyInspectionUpstreamRecorder struct {
	mu     sync.Mutex
	bodies []string
}

func (r *bodyInspectionUpstreamRecorder) add(body string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.bodies = append(r.bodies, body)
}

func (r *bodyInspectionUpstreamRecorder) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.bodies...)
}

// startBodyInspectionProxyForTest wires ProxyHandler to an upstream that
// records request bodies, with a base WAF rule that blocks <script> in ARGS.
func startBodyInspectionProxyForTest(t *testing.T, inspectLimit int64, oversizeAction string) (*gin.Engine, *bodyInspectionUpstreamRecorder) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	store := initConfigDBStoreForTest(t)
	restoreRules := saveRulesFileConfigForTest()
	t.Cleanup(restoreRules)
	prevMode, prevLimit, prevOversize := config.WAFRequestBodyMode, config.WAFRequestBodyInspectLimitBytes, config.WAFRequestBodyOversizeAction
	t.Cleanup(func() {
		config.WAFRequestBodyMode, config.WAFRequestBodyInspectLimitBytes, config.WAFRequestBodyOversizeAction = prevMode, prevLimit, prevOversize
	})
	config.WAFRequestBodyMode = config.WAFRequestBodyModeEnforce
	config.WAFRequestBodyInspectLimitBytes = inspectLimit
	config.WAFRequestBodyOversizeAction = oversizeAction
	config.RulesFile = config.DefaultBaseRuleAssetPath
	config.CRSEnable = false

	writeBaseRule := func(raw string) {
		t.Helper()
		if _, _, err := store.writeWAFRuleAssetsVersion("", []wafRuleAssetVersion{{
			Path: config.DefaultBaseRuleAssetPath,
			Kind: wafRuleAssetKindBase,
			Raw:  []byte(raw),
		}}, configVersionSourceImport, "", "test waf asset import", 0); err != nil {
			t.Fatalf("write waf rule assets: %v", err)
		}
		if err := waf.ReloadBaseWAF(); err != nil {
			t.Fatalf("reload waf: %v", err)
		}
	}
	writeBaseRule("SecRuleEngine On\nSecRule ARGS \"@rx (?i)<script>\" \"id:100001,phase:2,deny,status:403,log\"\n")
	t.Cleanup(func() { writeBaseRule("SecRuleEngine On\n") })

	recorder := &bodyInspectionUpstreamRecorder{}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read upstream body: %v", err)
		}
		recorder.add(string(body))
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(upstream.Close)

	proxyCfgPath := filepath.Join(t.TempDir(), "proxy.json")
	raw := `{
  "upstreams": [
    { "name": "primary", "url": ` + strconv.Quote(upstream.URL) + `, "weight": 1, "enabled": true }
  ],
  "default_route": {"name":"fallback","action":{"upstream":"primary"}}
}`
	if err := os.WriteFile(proxyCfgPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write proxy config: %v", err)
	}
	importProxyRuntimeDBForTest(t, raw)
	if err := InitProxyRuntime(proxyCfgPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	r := gin.New()
	r.NoRoute(ProxyHandler)
	return r, recorder
}

func TestProxyHandlerInspectsRequestBodyAndForwardsItOnce(t *testing.T) {
	r, recorder := startBodyInspectionProxyForTest(t, 1024, config.WAFRequestBodyOversizeInspectPrefix)
	srv := httptest.NewServer(r)
	defer srv.Close()

	post := func(body string) int {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, srv.URL+"/form", strings.NewReader(body))
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("do request: %v", err)
		}
		_ = res.Body.Close()
		return res.StatusCode
	}

	if status := post("q=%3Cscript%3E"); status != http.StatusForbidden {
		t.Fatalf("body attack status=%d want=403", status)
	}
	large := "name=alice&pad=" + strings.Repeat("a", 4096)
	if status := post(large); status != http.StatusOK {
		t.Fatalf("large benign body status=%d want=200", status)
	}
	if bodies := recorder.snapshot(); len(bodies) != 1 || bodies[0] != large {
		t.Fatalf("upstream received %d bodies, want only the benign body", len(bodies))
	}
	evt := findLastProxyLogEvent(t, readProxyLogEvents(t), "proxy_access")
	if got := intValue(evt["request_body_bytes"]); got != len(large) {
		t.Fatalf("proxy_access request_body_bytes=%d want=%d", got, len(large))
	}
}

func TestProxyHandlerAppliesBypassRequestBodyOptions(t *testing.T) {
	r, recorder := startBodyInspectionProxyForTest(t, 1024, config.WAFRequestBodyOversizeInspectPrefix)
	prevBypass := bypassconf.GetFile()
	t.Cleanup(func() { bypassconf.SetFile(prevBypass) })
	bypassconf.SetFile(bypassconf.File{Default: bypassconf.Scope{Entries: []bypassconf.Entry{
		{Path: "/upload/", RequestBody: bypassconf.RequestBodySkip},
		{Path: "/api/", RequestBodyInspectLimitBytes: 8192},
	}}})
	srv := httptest.NewServer(r)
	defer srv.Close()

	post := func(path, body string) int {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader(body))
		if err != nil {
			t.Fatalf("new request: %v", err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("do request: %v", err)
		}
		_ = res.Body.Close()
		return res.StatusCode
	}

	attack := "q=%3Cscript%3E"
	if status := post("/upload/file", attack); status != http.StatusOK {
		t.Fatalf("skip path status=%d want=200", status)
	}
	if status := post("/form", attack); status != http.StatusForbidden {
		t.Fatalf("default path status=%d want=403", status)
	}
	late := "pad=" + strings.Repeat("a", 2048) + "&q=%3Cscript%3E"
	if status := post("/api/items", late); status != http.StatusForbidden {
		t.Fatalf("raised-limit path status=%d want=403", status)
	}
	if status := post("/form", late); status != http.StatusOK {
		t.Fatalf("payload beyond the global limit status=%d want=200", status)
	}
	if bodies := recorder.snapshot(); len(bodies) != 2 || bodies[0] != attack || bodies[1] != late {
		t.Fatalf("upstream bodies=%d, want the skipped upload and the beyond-limit form", len(bodies))
	}
}

func TestProxyHandlerHTTP2InspectsRequestBody(t *testing.T) {
	r, recorder := startBodyInspectionProxyForTest(t, 1024, config.WAFRequestBodyOversizeInspectPrefix)
	cert := nativeHTTP1TestCertificate(t)
	srv, addr := nativeHTTP1StartConfiguredTLSHTTP2Server(t, &nativeHTTP1Server{Handler: r}, &tls.Config{Certificates: []tls.Certificate{cert}})
	defer srv.Close()
	tr := &http2.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}

	post := func(body string) int {
		t.Helper()
		req, err := http.NewRequest(http.MethodPost, "https://"+addr+"/form", strings.NewReader(body))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		res, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatalf("RoundTrip: %v", err)
		}
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
		return res.StatusCode
	}

	if status := post("q=%3Cscript%3E&pad=" + strings.Repeat("a", 4096)); status != http.StatusForbidden {
		t.Fatalf("HTTP/2 body attack status=%d want=403", status)
	}
	large := "name=alice&pad=" + strings.Repeat("a", 4096)
	if status := post(large); status != http.StatusOK {
		t.Fatalf("HTTP/2 benign body status=%d want=200", status)
	}
	if bodies := recorder.snapshot(); len(bodies) != 1 || bodies[0] != large {
		t.Fatalf("upstream received %d bodies, want only the benign body", len(bodies))
	}
}

func TestMaybeBufferProxyRequestBodyRejectsOversizedBodies(t *testing.T) {
	initConfigDBStoreForTest(t)
	proxyCfgPath := filepath.Join(t.TempDir(), "proxy.json")
	raw := `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:9", "weight": 1, "enabled": true }
  ],
  "default_route": {"name":"fallback","action":{"upstream":"primary"}},
  "buffer_request_body": true
}`
	if err := os.WriteFile(proxyCfgPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write proxy config: %v", err)
	}
	importProxyRuntimeDBForTest(t, raw)
	if err := InitProxyRuntime(proxyCfgPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	declared := httptest.NewRequest(http.MethodPost, "http://example.test/", strings.NewReader("small"))
	declared.ContentLength = maxBufferedProxyRequestBodyBytes + 1
	if err := maybeBufferProxyRequestBody(declared); !errors.Is(err, errBufferedProxyRequestBodyTooLarge) {
		t.Fatalf("declared oversize err=%v", err)
	}

	streamed := httptest.NewRequest(http.MethodPost, "http://example.test/", io.LimitReader(zeroReader{}, maxBufferedProxyRequestBodyBytes+1))
	streamed.ContentLength = -1
	err := maybeBufferProxyRequestBody(streamed)
	if !errors.Is(err, errBufferedProxyRequestBodyTooLarge) {
		t.Fatalf("streamed oversize err=%v", err)
	}
	if got := bufferedProxyRequestBodyErrorStatus(err); got != http.StatusRequestEntityTooLarge {
		t.Fatalf("status=%d want=413", got)
	}

	ok := httptest.NewRequest(http.MethodPost, "http://example.test/", strings.NewReader("payload"))
	if err := maybeBufferProxyRequestBody(ok); err != nil || ok.GetBody == nil || ok.ContentLength != int64(len("payload")) {
		t.Fatalf("within limit: err=%v getBody=%v length=%d", err, ok.GetBody != nil, ok.ContentLength)
	}
	if got := bufferedProxyRequestBodyErrorStatus(io.ErrUnexpectedEOF); got != http.StatusBadRequest {
		t.Fatalf("status=%d want=400", got)
	}
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func TestProxyHandlerBoundsClientControlledFieldsInStoredEvents(t *testing.T) {
	gin.SetMode(gin.TestMode)
	store := initConfigDBStoreForTest(t)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	proxyCfgPath := filepath.Join(t.TempDir(), "proxy.json")
	raw := `{
  "upstreams": [
    { "name": "primary", "url": ` + strconv.Quote(upstream.URL) + `, "weight": 1, "enabled": true }
  ],
  "default_route": {"name":"fallback","action":{"upstream":"primary"}}
}`
	if err := os.WriteFile(proxyCfgPath, []byte(raw), 0o600); err != nil {
		t.Fatalf("write proxy config: %v", err)
	}
	importProxyRuntimeDBForTest(t, raw)
	if err := InitProxyRuntime(proxyCfgPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	r := gin.New()
	r.NoRoute(ProxyHandler)
	srv := httptest.NewServer(r)
	defer srv.Close()

	big := func(n int) string { return strings.Repeat("a", n) }
	req, err := http.NewRequest(http.MethodGet, srv.URL+"/"+big(700*1024)+"?"+big(50*1024)+"=1", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	req.Host = big(50*1024) + ".example"
	req.Header.Set("X-Request-ID", big(50*1024))
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("do request: %v", err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status=%d want=%d", res.StatusCode, http.StatusOK)
	}
	_ = readProxyLogEvents(t)

	rows, err := store.query(`SELECT event, LENGTH(path), LENGTH(req_id), LENGTH(raw_json) FROM waf_events`)
	if err != nil {
		t.Fatalf("select rows: %v", err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var event string
		var pathLen, reqIDLen, rawLen int
		if err := rows.Scan(&event, &pathLen, &reqIDLen, &rawLen); err != nil {
			t.Fatalf("scan row: %v", err)
		}
		n++
		t.Logf("%s: path=%d req_id=%d raw_json=%d", event, pathLen, reqIDLen, rawLen)
		if pathLen > maxDBEventFieldBytes || reqIDLen > maxDBRequestIDBytes {
			t.Fatalf("%s: path=%d req_id=%d, want <= %d and <= %d", event, pathLen, reqIDLen, maxDBEventFieldBytes, maxDBRequestIDBytes)
		}
		if limit := 9*maxDBEventFieldBytes + maxDBRequestIDBytes + 4096; rawLen > limit {
			t.Fatalf("%s: raw_json=%d want <= %d", event, rawLen, limit)
		}
	}
	if n < 2 {
		t.Fatalf("rows=%d want at least proxy_route and proxy_access", n)
	}
}

func TestProxyHandlerRetriesAndCachesBodylessHTTP3WithoutWAF(t *testing.T) {
	prevBypass := bypassconf.GetFile()
	t.Cleanup(func() { bypassconf.SetFile(prevBypass) })
	bypassconf.SetFile(bypassconf.File{Default: bypassconf.Scope{Entries: []bypassconf.Entry{{Path: "/static/"}}}})
	attempts := 0
	transport := testRoundTripperFunc(func(req *http.Request) (*http.Response, error) {
		attempts++
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		status := http.StatusOK
		if req.URL.Path == "/static/page" {
			if req.Body != http.NoBody || req.ContentLength != 0 {
				t.Errorf("attempt %d: body=%T length=%d, want no body", attempts, req.Body, req.ContentLength)
			}
			if attempts == 1 {
				status = http.StatusServiceUnavailable
			}
		}
		return &http.Response{Request: req, StatusCode: status, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(body))}, nil
	})
	initProxyResponseCacheTransportForTest(t, &dynamicProxyTransport{transports: map[string]http.RoundTripper{"test": transport}})
	proxyRt.effectiveCfg = mustValidateProxyRulesRaw(t, `{
  "retry_attempts": 1,
  "retry_status_codes": [503],
  "upstreams": [
    {"name":"primary","url":"http://primary.local","weight":1,"enabled":true},
    {"name":"fallback","url":"http://fallback.local","weight":1,"enabled":true}
  ],
  "backend_pools": [{"name":"origin","members":["primary","fallback"]}],
  "default_route": {"action":{"backend_pool":"origin"}}
}`)
	for _, tc := range []struct {
		path, body, cache string
		attempts          int
	}{
		{"/static/page", "", "MISS", 2},
		{"/static/page", "", "HIT", 2},
		{"/static/data", "hello", "", 3},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, io.NopCloser(strings.NewReader(tc.body)))
		req.Proto, req.ProtoMajor, req.ProtoMinor = "HTTP/3.0", 3, 0
		req.ContentLength = -1
		rec := httptest.NewRecorder()
		ServeProxyHTTP(rec, req)
		if rec.Code != http.StatusOK || rec.Body.String() != tc.body || rec.Header().Get(proxyResponseCacheHeader) != tc.cache || attempts != tc.attempts {
			t.Fatalf("%s: status=%d body=%q cache=%q attempts=%d, want 200 %q %q %d", tc.path, rec.Code, rec.Body.String(), rec.Header().Get(proxyResponseCacheHeader), attempts, tc.body, tc.cache, tc.attempts)
		}
	}
}

// A response to HEAD has no body, even when the handler writes one, as the
// proxy error response does. HTTP/2 and HTTP/3 drop what is written, and the
// access log must not count it.
func TestProxyObservedResponseWriterCountsNoBodyForHead(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		ctx, _ := withNewProxyRequestContextState(context.Background())
		w := newProxyObservedResponseWriter(httptest.NewRecorder(), ctx, method)
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		if _, err := w.ReadFrom(strings.NewReader("more")); err != nil {
			t.Fatalf("%s ReadFrom: %v", method, err)
		}
		want := int64(len("Bad Gateway\n") + len("more"))
		if method == http.MethodHead {
			want = 0
		}
		if got := proxyContextResponseBytes(ctx); got != want {
			t.Fatalf("%s logged bytes=%d want %d", method, got, want)
		}
		if got := int64(w.Size()); got != want {
			t.Fatalf("%s size=%d want %d", method, got, want)
		}
	}
}
