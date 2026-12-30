package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"tukuyomi/internal/config"
	"tukuyomi/internal/handler"
	"tukuyomi/internal/middleware"
)

func TestBuildPublicEngineSingleListenerKeepsAdminRoutes(t *testing.T) {
	restore := saveListenerConfigForTest()
	defer restore()

	publicEngine, err := buildPublicEngine(nil, nil, false)
	if err != nil {
		t.Fatalf("buildPublicEngine(single) error = %v", err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, config.APIBasePath+"/auth/session", nil)
	publicEngine.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d want=%d body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
}

func TestBuildPublicHandlerSingleListenerKeepsAdminRoutes(t *testing.T) {
	restore := saveListenerConfigForTest()
	defer restore()

	publicHandler, err := buildPublicHandler(nil, nil, false)
	if err != nil {
		t.Fatalf("buildPublicHandler(single) error = %v", err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, config.APIBasePath+"/auth/session", nil)
	publicHandler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d want=%d body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
}

func TestBuildPublicHandlerSingleListenerDeniesUntrustedAdminSurface(t *testing.T) {
	restore := saveListenerConfigForTest()
	defer restore()

	config.AdminExternalMode = "deny_external"
	config.AdminTrustedCIDRs = []string{"127.0.0.1/32", "::1/128", "198.51.100.10/32"}
	config.AdminTrustForwardedFor = false
	if err := handler.InitAdminGuards(); err != nil {
		t.Fatalf("InitAdminGuards: %v", err)
	}

	publicHandler, err := buildPublicHandler(nil, nil, false)
	if err != nil {
		t.Fatalf("buildPublicHandler(single) error = %v", err)
	}

	for _, path := range []string{
		config.UIBasePath + "/login",
		config.APIBasePath + "/auth/session",
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "203.0.113.25:45678"
		publicHandler.ServeHTTP(rec, req)

		if rec.Code != http.StatusForbidden {
			t.Fatalf("path=%q status=%d want=%d body=%s", path, rec.Code, http.StatusForbidden, rec.Body.String())
		}
	}
}

func TestBuildPublicHandlerSingleListenerClearsResponseCacheStore(t *testing.T) {
	restore := saveListenerConfigForTest()
	defer restore()
	config.APIAuthDisable = true

	t.Chdir(t.TempDir())
	cacheStoreCfgPath := filepath.Join(t.TempDir(), "cache-store.json")
	if err := os.WriteFile(cacheStoreCfgPath, []byte(`{"enabled":false,"store_dir":"cache/response","max_bytes":1048576}`), 0o600); err != nil {
		t.Fatalf("write cache store config: %v", err)
	}
	if err := handler.InitResponseCacheRuntime(cacheStoreCfgPath); err != nil {
		t.Fatalf("init response cache runtime: %v", err)
	}

	publicHandler, err := buildPublicHandler(nil, nil, false)
	if err != nil {
		t.Fatalf("buildPublicHandler(single) error = %v", err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, config.APIBasePath+"/cache-store/clear", strings.NewReader(`{}`))
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("Content-Type", "application/json")
	publicHandler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d want=%d body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("response body missing ok=true: %s", rec.Body.String())
	}
}

func TestBuildPublicEngineSplitListenerReturns404ForAdminRoutes(t *testing.T) {
	restore := saveListenerConfigForTest()
	defer restore()

	publicEngine, err := buildPublicEngine(nil, nil, true)
	if err != nil {
		t.Fatalf("buildPublicEngine(split) error = %v", err)
	}

	for _, path := range []string{
		config.APIBasePath + "/auth/session",
		config.UIBasePath,
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "127.0.0.1:12345"
		publicEngine.ServeHTTP(rec, req)

		if rec.Code != http.StatusNotFound {
			t.Fatalf("path=%q status=%d want=%d body=%s", path, rec.Code, http.StatusNotFound, rec.Body.String())
		}
	}
}

func TestBuildPublicHandlerSplitListenerReturns404ForAdminRoutes(t *testing.T) {
	restore := saveListenerConfigForTest()
	defer restore()

	publicHandler, err := buildPublicHandler(nil, nil, true)
	if err != nil {
		t.Fatalf("buildPublicHandler(split) error = %v", err)
	}

	for _, path := range []string{
		config.APIBasePath + "/auth/session",
		config.UIBasePath,
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "127.0.0.1:12345"
		publicHandler.ServeHTTP(rec, req)

		if rec.Code != http.StatusNotFound {
			t.Fatalf("path=%q status=%d want=%d body=%s", path, rec.Code, http.StatusNotFound, rec.Body.String())
		}
	}
}

func TestBuildPublicHandlerKeepsHealthzOnPublicListener(t *testing.T) {
	restore := saveListenerConfigForTest()
	defer restore()

	publicHandler, err := buildPublicHandler(nil, nil, true)
	if err != nil {
		t.Fatalf("buildPublicHandler(split) error = %v", err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	publicHandler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d want=%d body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
}

func TestBuildAdminEngineDoesNotProxyPublicTraffic(t *testing.T) {
	restore := saveListenerConfigForTest()
	defer restore()

	adminEngine, err := buildAdminEngine(nil)
	if err != nil {
		t.Fatalf("buildAdminEngine() error = %v", err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/public-proxy-target", nil)
	adminEngine.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d want=%d body=%s", rec.Code, http.StatusNotFound, rec.Body.String())
	}
}

func TestBuildAdminEngineExposesAdminRoutes(t *testing.T) {
	restore := saveListenerConfigForTest()
	defer restore()

	adminEngine, err := buildAdminEngine(nil)
	if err != nil {
		t.Fatalf("buildAdminEngine() error = %v", err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, config.APIBasePath+"/auth/session", nil)
	adminEngine.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d want=%d body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
}

func TestBuildAdminEngineExposesRuntimeAppsWithoutVhostsAlias(t *testing.T) {
	restore := saveListenerConfigForTest()
	defer restore()

	adminEngine, err := buildAdminEngine(nil)
	if err != nil {
		t.Fatalf("buildAdminEngine() error = %v", err)
	}

	routes := map[string]struct{}{}
	for _, route := range adminEngine.Routes() {
		routes[route.Method+" "+route.Path] = struct{}{}
	}
	for _, want := range []string{
		"GET " + config.APIBasePath + "/runtime-apps",
		"POST " + config.APIBasePath + "/runtime-apps/validate",
		"PUT " + config.APIBasePath + "/runtime-apps",
		"POST " + config.APIBasePath + "/runtime-apps/rollback",
	} {
		if _, ok := routes[want]; !ok {
			t.Fatalf("missing route %s", want)
		}
	}
	for _, legacy := range []string{
		"GET " + config.APIBasePath + "/vhosts",
		"POST " + config.APIBasePath + "/vhosts/validate",
		"PUT " + config.APIBasePath + "/vhosts",
		"POST " + config.APIBasePath + "/vhosts/rollback",
	} {
		if _, ok := routes[legacy]; ok {
			t.Fatalf("unexpected legacy route %s", legacy)
		}
	}
}

func TestPublicHandlerRejectsExcessRequestHeadersBeforeConcurrencyGuards(t *testing.T) {
	restore := saveListenerConfigForTest()
	defer restore()
	prevMaxHeaderCount := config.ServerMaxHeaderCount
	prevMaxCookieBytes := config.ServerMaxCookieBytes
	prevMaxCookiePairs := config.ServerMaxCookiePairs
	config.ServerMaxHeaderCount = 4
	config.ServerMaxCookieBytes = 64
	config.ServerMaxCookiePairs = 3
	defer func() {
		config.ServerMaxHeaderCount = prevMaxHeaderCount
		config.ServerMaxCookieBytes = prevMaxCookieBytes
		config.ServerMaxCookiePairs = prevMaxCookiePairs
	}()

	for _, tc := range []struct {
		name  string
		build func(*middleware.ConcurrencyGuard) (http.Handler, error)
	}{
		{name: "global", build: func(g *middleware.ConcurrencyGuard) (http.Handler, error) { return buildPublicHandler(g, nil, false) }},
		{name: "proxy", build: func(g *middleware.ConcurrencyGuard) (http.Handler, error) { return buildPublicHandler(nil, g, false) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// A full guard: any request that reaches it gets 503.
			guard := middleware.NewConcurrencyGuard(1, tc.name)
			if held := guard.AcquireContext(context.Background()); !held.Allowed {
				t.Fatalf("could not fill the %s concurrency guard", tc.name)
			}
			defer guard.Release()
			publicHandler, err := tc.build(guard)
			if err != nil {
				t.Fatalf("buildPublicHandler error = %v", err)
			}
			assertHeaderLimitBeforeGuard(t, publicHandler)
		})
	}
}

func assertHeaderLimitBeforeGuard(t *testing.T, publicHandler http.Handler) {
	t.Helper()
	newRequest := func(values int) *http.Request {
		req := httptest.NewRequest(http.MethodGet, "/app", nil)
		req.RemoteAddr = "198.51.100.7:40000"
		for i := 0; i < values; i++ {
			req.Header.Add("X-Repeat", "v")
		}
		return req
	}

	rec := httptest.NewRecorder()
	publicHandler.ServeHTTP(rec, newRequest(4))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("at the limit: status=%d want=%d (reaches the guard) body=%s", rec.Code, http.StatusServiceUnavailable, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	publicHandler.ServeHTTP(rec, newRequest(5))
	if rec.Code != http.StatusRequestHeaderFieldsTooLarge {
		t.Fatalf("over the limit: status=%d want=%d body=%s", rec.Code, http.StatusRequestHeaderFieldsTooLarge, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "request header fields too large") {
		t.Fatalf("over the limit: body=%s", rec.Body.String())
	}

	// Both cookie limits come from the config and are checked at the same
	// point; the configured values (64 bytes, 3 pairs) are far below the
	// defaults, so a handler that ignored them would let these through.
	for name, cookie := range map[string]string{
		"bytes": strings.Repeat("a", 64) + "=1",
		"pairs": "a=1; b=2; c=3; d=4",
	} {
		rec = httptest.NewRecorder()
		req := newRequest(1)
		req.Header.Set("Cookie", cookie)
		publicHandler.ServeHTTP(rec, req)
		if rec.Code != http.StatusRequestHeaderFieldsTooLarge {
			t.Fatalf("cookie %s over the limit: status=%d want=%d body=%s", name, rec.Code, http.StatusRequestHeaderFieldsTooLarge, rec.Body.String())
		}
	}
	rec = httptest.NewRecorder()
	req := newRequest(1)
	req.Header.Set("Cookie", "a=1; b=2; c=3")
	publicHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("cookie at the limits: status=%d want=%d (reaches the guard) body=%s", rec.Code, http.StatusServiceUnavailable, rec.Body.String())
	}

	for _, proto := range []int{1, 2, 3} {
		for _, tc := range []struct {
			name   string
			host   string
			values []string
			want   int
		}{
			{"at both limits", strings.Repeat("a", 261), []string{strings.Repeat("b", 4096)}, http.StatusServiceUnavailable},
			{"Content-Type over limit", "app.example", []string{strings.Repeat("b", 4097)}, http.StatusRequestHeaderFieldsTooLarge},
			{"two Content-Type lines", "app.example", []string{strings.Repeat("b", 2048), strings.Repeat("c", 2049)}, http.StatusRequestHeaderFieldsTooLarge},
		} {
			rec := httptest.NewRecorder()
			req := newRequest(1)
			req.ProtoMajor = proto
			req.Host = tc.host
			req.Header["Content-Type"] = tc.values
			publicHandler.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("HTTP/%d %s: status=%d want=%d body=%s", proto, tc.name, rec.Code, tc.want, rec.Body.String())
			}
		}
		if proto == 1 {
			continue
		}
		for _, host := range []string{strings.Repeat("a", 262), "a b", "a\tb", "a/b", "a?b", "a#b", "a@b", "a\"b", "app.example.%E3%80%80", "日本.example"} {
			rec := httptest.NewRecorder()
			req := newRequest(1)
			req.ProtoMajor = proto
			req.Host = host
			publicHandler.ServeHTTP(rec, req)
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid Host header") {
				t.Fatalf("HTTP/%d Host=%q: status=%d want 400 body=%s", proto, host, rec.Code, rec.Body.String())
			}
		}
	}
}

func TestPublicHandlerHeaderLimitsSkipHealthAndAdmin(t *testing.T) {
	restore := saveListenerConfigForTest()
	defer restore()
	publicHandler, err := buildPublicHandler(nil, nil, false)
	if err != nil {
		t.Fatalf("buildPublicHandler(single) error = %v", err)
	}
	for _, path := range []string{"/healthz", config.APIBasePath + "/auth/session"} {
		for _, proto := range []int{1, 2, 3} {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.ProtoMajor = proto
			req.RemoteAddr = "127.0.0.1:12345"
			if proto >= 2 {
				req.Host = strings.Repeat("a", 262)
			}
			req.Header.Set("Content-Type", strings.Repeat("b", 4097))
			publicHandler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("HTTP/%d %s: status=%d want 200 body=%s", proto, path, rec.Code, rec.Body.String())
			}
		}
	}
}

func saveListenerConfigForTest() func() {
	prevAPIBasePath := config.APIBasePath
	prevUIBasePath := config.UIBasePath
	prevAPIAuthDisable := config.APIAuthDisable
	prevAPICORSOrigins := append([]string(nil), config.APICORSOrigins...)
	prevAdminExternalMode := config.AdminExternalMode
	prevAdminTrustedCIDRs := append([]string(nil), config.AdminTrustedCIDRs...)
	prevAdminTrustForwardedFor := config.AdminTrustForwardedFor

	config.APIBasePath = "/tukuyomi-api"
	config.UIBasePath = "/tukuyomi-ui"
	config.APIAuthDisable = false
	config.APICORSOrigins = nil
	config.AdminExternalMode = "full_external"
	config.AdminTrustedCIDRs = nil
	config.AdminTrustForwardedFor = false
	_ = handler.InitAdminGuards()

	return func() {
		config.APIBasePath = prevAPIBasePath
		config.UIBasePath = prevUIBasePath
		config.APIAuthDisable = prevAPIAuthDisable
		config.APICORSOrigins = prevAPICORSOrigins
		config.AdminExternalMode = prevAdminExternalMode
		config.AdminTrustedCIDRs = prevAdminTrustedCIDRs
		config.AdminTrustForwardedFor = prevAdminTrustForwardedFor
		_ = handler.InitAdminGuards()
	}
}

func TestBuildAdminEngineExposesSitesAudit(t *testing.T) {
	restore := saveListenerConfigForTest()
	defer restore()
	adminEngine, err := buildAdminEngine(nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range adminEngine.Routes() {
		if route.Method == http.MethodGet && route.Path == config.APIBasePath+"/sites/audit" {
			return
		}
	}
	t.Fatal("missing GET /sites/audit")
}
