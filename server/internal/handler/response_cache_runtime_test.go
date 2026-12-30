package handler

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	"github.com/gin-gonic/gin"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"

	"tukuyomi/internal/adminauth"
	"tukuyomi/internal/cacheconf"
	"tukuyomi/internal/config"
)

func TestServeProxyWithCacheHitAndClear(t *testing.T) {
	gin.SetMode(gin.TestMode)

	var upstreamRequests atomic.Int32
	upstreamCookie := make(chan string, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamRequests.Add(1)
		select {
		case upstreamCookie <- r.Header.Get("Cookie"):
		default:
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Server", "upstream")
		w.Header().Set("X-Powered-By", "php")
		w.Header().Set("X-Internal-Leak", "origin")
		_, _ = w.Write([]byte("hello proxy cache"))
	}))
	defer upstream.Close()

	proxyCfgPath := filepath.Join(t.TempDir(), "proxy.json")
	if err := os.WriteFile(proxyCfgPath, []byte(`{
  "upstreams": [
    { "name": "primary", "url": `+strconv.Quote(upstream.URL)+`, "weight": 1, "enabled": true }
  ],
  "default_route": {
    "name": "fallback",
    "action": { "upstream": "primary" }
  },
  "response_header_sanitize": {
    "mode": "auto",
    "custom_remove": ["X-Internal-Leak"]
  }
}`), 0o600); err != nil {
		t.Fatalf("write proxy config: %v", err)
	}
	if err := InitProxyRuntime(proxyCfgPath, 8); err != nil {
		t.Fatalf("init proxy runtime: %v", err)
	}

	cacheStoreDir := t.TempDir()
	cacheStoreCfgPath := filepath.Join(t.TempDir(), "cache-store.json")
	if err := os.WriteFile(cacheStoreCfgPath, []byte(`{"enabled":true,"store_dir":`+strconv.Quote(cacheStoreDir)+`,"max_bytes":1048576}`), 0o600); err != nil {
		t.Fatalf("write cache store config: %v", err)
	}
	if err := InitResponseCacheRuntime(cacheStoreCfgPath); err != nil {
		t.Fatalf("init response cache runtime: %v", err)
	}

	rs, err := cacheconf.LoadFromString(`ALLOW prefix=/static methods=GET,HEAD ttl=60 vary=Accept-Encoding`)
	if err != nil {
		t.Fatalf("load cache rules: %v", err)
	}
	cacheconf.Set(rs)

	r := gin.New()
	r.NoRoute(ProxyHandler)
	srv := httptest.NewServer(r)
	defer srv.Close()

	req1, _ := http.NewRequest(http.MethodGet, srv.URL+"/static/app.js", nil)
	req1.Header.Set("Accept-Encoding", "gzip")
	req1.AddCookie(&http.Cookie{Name: adminauth.SessionCookieName, Value: "admin-session"})
	req1.AddCookie(&http.Cookie{Name: adminauth.CSRFCookieName, Value: "admin-csrf"})
	res1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatalf("first request failed: %v", err)
	}
	defer res1.Body.Close()
	if got := res1.Header.Get(proxyResponseCacheHeader); got != "MISS" {
		t.Fatalf("unexpected first cache header: %q", got)
	}
	if got := res1.Header.Get("Server"); got != "" {
		t.Fatalf("unexpected first server header: %q", got)
	}
	if got := res1.Header.Get("X-Powered-By"); got != "" {
		t.Fatalf("unexpected first x-powered-by header: %q", got)
	}
	if got := res1.Header.Get("X-Internal-Leak"); got != "" {
		t.Fatalf("unexpected first custom removed header: %q", got)
	}
	select {
	case got := <-upstreamCookie:
		if got != "" {
			t.Fatalf("unexpected admin cookie forwarded upstream: %q", got)
		}
	default:
		t.Fatal("expected upstream cookie observation")
	}

	req2, _ := http.NewRequest(http.MethodGet, srv.URL+"/static/app.js", nil)
	req2.Header.Set("Accept-Encoding", "gzip")
	req2.AddCookie(&http.Cookie{Name: adminauth.SessionCookieName, Value: "admin-session"})
	req2.AddCookie(&http.Cookie{Name: adminauth.CSRFCookieName, Value: "admin-csrf"})
	res2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("second request failed: %v", err)
	}
	defer res2.Body.Close()
	if got := res2.Header.Get(proxyResponseCacheHeader); got != "HIT" {
		t.Fatalf("unexpected second cache header: %q", got)
	}
	if got := res2.Header.Get("Server"); got != "" {
		t.Fatalf("unexpected second server header: %q", got)
	}
	if got := res2.Header.Get("X-Powered-By"); got != "" {
		t.Fatalf("unexpected second x-powered-by header: %q", got)
	}
	if got := res2.Header.Get("X-Internal-Leak"); got != "" {
		t.Fatalf("unexpected second custom removed header: %q", got)
	}
	if got := upstreamRequests.Load(); got != 1 {
		t.Fatalf("unexpected upstream count before clear: %d", got)
	}

	clearResult, err := ClearResponseCache()
	if err != nil {
		t.Fatalf("clear cache: %v", err)
	}
	if clearResult.ClearedEntries != 1 {
		t.Fatalf("unexpected cleared entries: %d", clearResult.ClearedEntries)
	}

	req3, _ := http.NewRequest(http.MethodGet, srv.URL+"/static/app.js", nil)
	req3.Header.Set("Accept-Encoding", "gzip")
	res3, err := http.DefaultClient.Do(req3)
	if err != nil {
		t.Fatalf("third request failed: %v", err)
	}
	defer res3.Body.Close()
	if got := res3.Header.Get(proxyResponseCacheHeader); got != "MISS" {
		t.Fatalf("unexpected third cache header: %q", got)
	}
	if got := upstreamRequests.Load(); got != 2 {
		t.Fatalf("unexpected upstream count after clear: %d", got)
	}
}

func TestImportResponseCacheConfigStorageSeedsDefaultWithoutFile(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "store.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer func() {
		_ = InitLogsStatsStore(false, "", 0)
	}()

	prevCacheStoreFile := config.CacheStoreFile
	missingPath := filepath.Join(tmp, "missing", "cache-store.json")
	config.CacheStoreFile = missingPath
	defer func() {
		config.CacheStoreFile = prevCacheStoreFile
	}()

	if err := importResponseCacheConfigStorage(); err != nil {
		t.Fatalf("importResponseCacheConfigStorage: %v", err)
	}

	store := getLogsStatsStore()
	cfg, _, found, err := store.loadActiveResponseCacheConfig()
	if err != nil {
		t.Fatalf("loadActiveResponseCacheConfig: %v", err)
	}
	if !found {
		t.Fatal("expected response cache config row")
	}
	if got, want := cfg, normalizeResponseCacheConfig(responseCacheConfig{}); !reflect.DeepEqual(got, want) {
		t.Fatalf("response cache config=%+v want=%+v", got, want)
	}
	if _, err := os.Stat(missingPath); !os.IsNotExist(err) {
		t.Fatalf("cache-store seed file should not be created, stat err=%v", err)
	}
}

func TestClearResponseCacheRemovesDiskFilesWhenDisabled(t *testing.T) {
	tmp := t.TempDir()
	t.Chdir(tmp)

	cacheDir := filepath.Join("cache", "response")
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		t.Fatalf("mkdir cache dir: %v", err)
	}
	cacheKey := strings.Repeat("a", sha256.Size*2)
	bodyPath := filepath.Join(cacheDir, cacheKey+".body")
	metaPath := filepath.Join(cacheDir, cacheKey+".json")
	keepPath := filepath.Join(cacheDir, ".gitignore")
	foreignJSONPath := filepath.Join(cacheDir, "operator-note.json")
	if err := os.WriteFile(bodyPath, []byte("cached body"), 0o600); err != nil {
		t.Fatalf("write body: %v", err)
	}
	if err := os.WriteFile(metaPath, []byte(`{"not":"loaded"}`), 0o600); err != nil {
		t.Fatalf("write meta: %v", err)
	}
	if err := os.WriteFile(keepPath, []byte("*\n"), 0o600); err != nil {
		t.Fatalf("write keep file: %v", err)
	}
	if err := os.WriteFile(foreignJSONPath, []byte("{}\n"), 0o600); err != nil {
		t.Fatalf("write foreign json: %v", err)
	}

	cacheStoreCfgPath := filepath.Join(t.TempDir(), "cache-store.json")
	if err := os.WriteFile(cacheStoreCfgPath, []byte(`{"enabled":false,"store_dir":"cache/response","max_bytes":1048576}`), 0o600); err != nil {
		t.Fatalf("write cache store config: %v", err)
	}
	if err := InitResponseCacheRuntime(cacheStoreCfgPath); err != nil {
		t.Fatalf("init response cache runtime: %v", err)
	}

	clearResult, err := ClearResponseCache()
	if err != nil {
		t.Fatalf("clear cache: %v", err)
	}
	if clearResult.ClearedEntries != 1 {
		t.Fatalf("cleared entries=%d want 1", clearResult.ClearedEntries)
	}
	for _, path := range []string{bodyPath, metaPath} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("cache file %s still exists or stat failed: %v", path, err)
		}
	}
	for _, path := range []string{keepPath, foreignJSONPath} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("non-cache file should remain: %s: %v", path, err)
		}
	}
}

func TestServeProxyWithCacheStoresHeadWithoutPoisoningGet(t *testing.T) {
	gin.SetMode(gin.TestMode)

	var headRequests atomic.Int32
	var getRequests atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=0, must-revalidate")
		w.Header().Set("X-Accel-Expires", "600")
		switch r.Method {
		case http.MethodHead:
			headRequests.Add(1)
			return
		default:
			getRequests.Add(1)
			_, _ = w.Write([]byte("get body"))
		}
	}))
	defer upstream.Close()

	proxyCfgPath := filepath.Join(t.TempDir(), "proxy.json")
	if err := os.WriteFile(proxyCfgPath, []byte(`{"upstreams":[{"name":"primary","url":`+strconv.Quote(upstream.URL)+`,"weight":1,"enabled":true}],"default_route":{"name":"fallback","action":{"upstream":"primary"}}}`), 0o600); err != nil {
		t.Fatalf("write proxy config: %v", err)
	}
	if err := InitProxyRuntime(proxyCfgPath, 8); err != nil {
		t.Fatalf("init proxy runtime: %v", err)
	}

	cacheStoreDir := t.TempDir()
	cacheStoreCfgPath := filepath.Join(t.TempDir(), "cache-store.json")
	if err := os.WriteFile(cacheStoreCfgPath, []byte(`{"enabled":true,"store_dir":`+strconv.Quote(cacheStoreDir)+`,"max_bytes":1048576}`), 0o600); err != nil {
		t.Fatalf("write cache store config: %v", err)
	}
	if err := InitResponseCacheRuntime(cacheStoreCfgPath); err != nil {
		t.Fatalf("init response cache runtime: %v", err)
	}

	rs, err := cacheconf.LoadFromString(`ALLOW exact=/test.html methods=GET,HEAD ttl=60 vary=Accept-Encoding`)
	if err != nil {
		t.Fatalf("load cache rules: %v", err)
	}
	cacheconf.Set(rs)

	r := gin.New()
	r.NoRoute(ProxyHandler)
	srv := httptest.NewServer(r)
	defer srv.Close()

	head1, _ := http.NewRequest(http.MethodHead, srv.URL+"/test.html", nil)
	res1, err := http.DefaultClient.Do(head1)
	if err != nil {
		t.Fatalf("first HEAD failed: %v", err)
	}
	_ = res1.Body.Close()
	if got := res1.Header.Get(proxyResponseCacheHeader); got != "MISS" {
		t.Fatalf("first HEAD cache header=%q want MISS", got)
	}

	head2, _ := http.NewRequest(http.MethodHead, srv.URL+"/test.html", nil)
	res2, err := http.DefaultClient.Do(head2)
	if err != nil {
		t.Fatalf("second HEAD failed: %v", err)
	}
	_ = res2.Body.Close()
	if got := res2.Header.Get(proxyResponseCacheHeader); got != "HIT" {
		t.Fatalf("second HEAD cache header=%q want HIT", got)
	}
	if got := headRequests.Load(); got != 1 {
		t.Fatalf("HEAD upstream requests=%d want 1", got)
	}

	res3, err := http.Get(srv.URL + "/test.html")
	if err != nil {
		t.Fatalf("GET failed: %v", err)
	}
	body3, _ := io.ReadAll(res3.Body)
	_ = res3.Body.Close()
	if got := res3.Header.Get(proxyResponseCacheHeader); got != "MISS" {
		t.Fatalf("GET cache header after HEAD-only cache=%q want MISS", got)
	}
	if string(body3) != "get body" {
		t.Fatalf("GET body=%q want get body", string(body3))
	}
	if got := getRequests.Load(); got != 1 {
		t.Fatalf("GET upstream requests=%d want 1", got)
	}

	head3, _ := http.NewRequest(http.MethodHead, srv.URL+"/test.html", nil)
	res4, err := http.DefaultClient.Do(head3)
	if err != nil {
		t.Fatalf("third HEAD failed: %v", err)
	}
	_ = res4.Body.Close()
	if got := res4.Header.Get(proxyResponseCacheHeader); got != "HIT" {
		t.Fatalf("third HEAD cache header=%q want HIT", got)
	}
	if got := headRequests.Load(); got != 1 {
		t.Fatalf("HEAD upstream requests after GET cache=%d want 1", got)
	}
}

func TestServeProxyWithCacheBypassesConditionalRequestWithoutMiss(t *testing.T) {
	gin.SetMode(gin.TestMode)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `W/"cache-validator"`)
		if strings.TrimSpace(r.Header.Get("If-None-Match")) != "" {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		_, _ = w.Write([]byte("conditional body"))
	}))
	defer upstream.Close()

	proxyCfgPath := filepath.Join(t.TempDir(), "proxy.json")
	if err := os.WriteFile(proxyCfgPath, []byte(`{"upstreams":[{"name":"primary","url":`+strconv.Quote(upstream.URL)+`,"weight":1,"enabled":true}],"default_route":{"name":"fallback","action":{"upstream":"primary"}}}`), 0o600); err != nil {
		t.Fatalf("write proxy config: %v", err)
	}
	if err := InitProxyRuntime(proxyCfgPath, 8); err != nil {
		t.Fatalf("init proxy runtime: %v", err)
	}

	cacheStoreDir := t.TempDir()
	cacheStoreCfgPath := filepath.Join(t.TempDir(), "cache-store.json")
	if err := os.WriteFile(cacheStoreCfgPath, []byte(`{"enabled":true,"store_dir":`+strconv.Quote(cacheStoreDir)+`,"max_bytes":1048576}`), 0o600); err != nil {
		t.Fatalf("write cache store config: %v", err)
	}
	if err := InitResponseCacheRuntime(cacheStoreCfgPath); err != nil {
		t.Fatalf("init response cache runtime: %v", err)
	}

	rs, err := cacheconf.LoadFromString(`ALLOW prefix=/static methods=GET,HEAD ttl=60 vary=Accept-Encoding`)
	if err != nil {
		t.Fatalf("load cache rules: %v", err)
	}
	cacheconf.Set(rs)

	r := gin.New()
	r.NoRoute(ProxyHandler)
	srv := httptest.NewServer(r)
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/static/app.js", nil)
	req.Header.Set("If-None-Match", `W/"cache-validator"`)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("conditional request failed: %v", err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusNotModified {
		t.Fatalf("status=%d want 304", res.StatusCode)
	}
	if got := res.Header.Get(proxyResponseCacheHeader); got != "" {
		t.Fatalf("cache header=%q want empty", got)
	}
	_, _, _, stats := ResponseCacheSnapshot()
	if stats.Misses != 0 || stats.Stores != 0 || stats.Hits != 0 || stats.EntryCount != 0 {
		t.Fatalf("conditional request should bypass stats, got misses=%d stores=%d hits=%d entries=%d", stats.Misses, stats.Stores, stats.Hits, stats.EntryCount)
	}
}

func TestProxyCacheCookieBypassIgnoresOnlyAdminCookies(t *testing.T) {
	adminOnly := httptest.NewRequest(http.MethodGet, "http://example.test/static/app.js", nil)
	adminOnly.AddCookie(&http.Cookie{Name: adminauth.SessionCookieName, Value: "admin-session"})
	adminOnly.AddCookie(&http.Cookie{Name: adminauth.CSRFCookieName, Value: "admin-csrf"})
	adminOnly.AddCookie(&http.Cookie{Name: adminauth.CenterSessionCookieName, Value: "center-session"})
	adminOnly.AddCookie(&http.Cookie{Name: adminauth.CenterCSRFCookieName, Value: "center-csrf"})
	stripAdminAuthCookiesFromProxyRequest(adminOnly)
	if got := adminOnly.Header.Get("Cookie"); got != "" {
		t.Fatalf("admin cookie header after strip=%q want empty", got)
	}
	if shouldBypassProxyResponseCache(adminOnly) {
		t.Fatal("admin-only cookies should not force response cache bypass")
	}

	appCookie := httptest.NewRequest(http.MethodGet, "http://example.test/static/app.js", nil)
	appCookie.AddCookie(&http.Cookie{Name: adminauth.SessionCookieName, Value: "admin-session"})
	appCookie.AddCookie(&http.Cookie{Name: "app_session", Value: "user-session"})
	stripAdminAuthCookiesFromProxyRequest(appCookie)
	if got := appCookie.Header.Get("Cookie"); got != "app_session=user-session" {
		t.Fatalf("application cookie header after strip=%q want app_session=user-session", got)
	}
	if !shouldBypassProxyResponseCache(appCookie) {
		t.Fatal("application cookies must still force response cache bypass")
	}
}

func TestStripAdminAuthCookiesAllowsCenterCookiesForProtectedCenterRoute(t *testing.T) {
	oldEdgeEnabled := config.EdgeEnabled
	oldEdgeDeviceAuthEnabled := config.EdgeDeviceAuthEnabled
	oldEdgeRequireDeviceApproval := config.EdgeRequireDeviceApproval
	defer func() {
		config.EdgeEnabled = oldEdgeEnabled
		config.EdgeDeviceAuthEnabled = oldEdgeDeviceAuthEnabled
		config.EdgeRequireDeviceApproval = oldEdgeRequireDeviceApproval
		_ = InitLogsStatsStore(false, "", 0)
	}()

	dbPath := filepath.Join(t.TempDir(), "store.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	config.EdgeEnabled = true
	config.EdgeDeviceAuthEnabled = true
	config.EdgeRequireDeviceApproval = true

	store := getLogsStatsStore()
	if err := upsertEdgeDeviceIdentity(store, edgeDeviceIdentityRecord{
		DeviceID:                   "tky-protected-center-test",
		KeyID:                      "default",
		PublicKeyFingerprintSHA256: "fingerprint",
		EnrollmentStatus:           edgeEnrollmentStatusApproved,
		CenterURL:                  "http://center.internal:9090",
		CreatedAtUnix:              1,
		UpdatedAtUnix:              1,
	}); err != nil {
		t.Fatalf("upsertEdgeDeviceIdentity: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://gateway.test/center-manage-api/status", nil)
	req.AddCookie(&http.Cookie{Name: adminauth.SessionCookieName, Value: "admin-session"})
	req.AddCookie(&http.Cookie{Name: adminauth.CSRFCookieName, Value: "admin-csrf"})
	req.AddCookie(&http.Cookie{Name: adminauth.CenterSessionCookieName, Value: "center-session"})
	req.AddCookie(&http.Cookie{Name: adminauth.CenterCSRFCookieName, Value: "center-csrf"})
	ctx := withProxyRouteClassification(req.Context(), proxyRouteClassification{
		Source:    proxyRouteResolutionRoute,
		RouteName: "center-manage-api",
	})
	ctx = withProxyRouteTransportSelection(ctx, proxyRouteTransportSelection{
		SelectedUpstream:    "center",
		SelectedUpstreamURL: "http://center.internal:9090/",
	})
	req = req.WithContext(ctx)

	stripAdminAuthCookiesFromProxyRequest(req)
	if got, want := req.Header.Get("Cookie"), "tukuyomi_center_session=center-session; tukuyomi_center_csrf=center-csrf"; got != want {
		t.Fatalf("center route cookie header after strip=%q want %q", got, want)
	}
	if !shouldBypassProxyResponseCache(req) {
		t.Fatal("forwarded center cookies must still bypass response cache")
	}

	mismatch := httptest.NewRequest(http.MethodGet, "http://gateway.test/center-manage-api/status", nil)
	mismatch.AddCookie(&http.Cookie{Name: adminauth.CenterSessionCookieName, Value: "center-session"})
	mismatch.AddCookie(&http.Cookie{Name: adminauth.CenterCSRFCookieName, Value: "center-csrf"})
	mismatchCtx := withProxyRouteClassification(mismatch.Context(), proxyRouteClassification{
		Source:    proxyRouteResolutionRoute,
		RouteName: "center-manage-api",
	})
	mismatchCtx = withProxyRouteTransportSelection(mismatchCtx, proxyRouteTransportSelection{
		SelectedUpstream:    "center",
		SelectedUpstreamURL: "http://other.internal:9090",
	})
	mismatch = mismatch.WithContext(mismatchCtx)
	stripAdminAuthCookiesFromProxyRequest(mismatch)
	if got := mismatch.Header.Get("Cookie"); got != "" {
		t.Fatalf("mismatched center target cookie header after strip=%q want empty", got)
	}

	customPath := httptest.NewRequest(http.MethodGet, "http://gateway.test/manage-api/status", nil)
	customPath.AddCookie(&http.Cookie{Name: adminauth.CenterSessionCookieName, Value: "center-session"})
	customPathCtx := withProxyRouteClassification(customPath.Context(), proxyRouteClassification{
		Source:    proxyRouteResolutionRoute,
		RouteName: "center-manage-api",
	})
	customPathCtx = withProxyRouteTransportSelection(customPathCtx, proxyRouteTransportSelection{
		SelectedUpstream:    "center",
		SelectedUpstreamURL: "http://center.internal:9090/",
		Target:              &url.URL{Scheme: "http", Host: "127.0.0.1:9092"},
	})
	customPath = customPath.WithContext(customPathCtx)
	stripAdminAuthCookiesFromProxyRequest(customPath)
	if got := customPath.Header.Get("Cookie"); !strings.Contains(got, adminauth.CenterSessionCookieName+"=center-session") {
		t.Fatalf("custom manage path cookie header after strip=%q want center session", got)
	}

	deviceAPI := httptest.NewRequest(http.MethodGet, "http://gateway.test/center-api/v1/device-status", nil)
	deviceAPI.AddCookie(&http.Cookie{Name: adminauth.CenterSessionCookieName, Value: "center-session"})
	deviceAPI.AddCookie(&http.Cookie{Name: adminauth.CenterCSRFCookieName, Value: "center-csrf"})
	deviceAPICtx := withProxyRouteClassification(deviceAPI.Context(), proxyRouteClassification{
		Source:    proxyRouteResolutionRoute,
		RouteName: "center-api",
	})
	deviceAPICtx = withProxyRouteTransportSelection(deviceAPICtx, proxyRouteTransportSelection{
		SelectedUpstream:    "center",
		SelectedUpstreamURL: "http://center.internal:9090/",
	})
	deviceAPI = deviceAPI.WithContext(deviceAPICtx)
	stripAdminAuthCookiesFromProxyRequest(deviceAPI)
	if got := deviceAPI.Header.Get("Cookie"); got != "" {
		t.Fatalf("device API cookie header after strip=%q want empty", got)
	}
}

func TestServeProxyWithCache_HostScopeReplacesDefault(t *testing.T) {
	gin.SetMode(gin.TestMode)

	var upstreamRequests atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamRequests.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("hello host scoped cache"))
	}))
	defer upstream.Close()

	proxyCfgPath := filepath.Join(t.TempDir(), "proxy.json")
	if err := os.WriteFile(proxyCfgPath, []byte(`{"upstreams":[{"name":"primary","url":`+strconv.Quote(upstream.URL)+`,"weight":1,"enabled":true}],"default_route":{"name":"fallback","action":{"upstream":"primary"}}}`), 0o600); err != nil {
		t.Fatalf("write proxy config: %v", err)
	}
	if err := InitProxyRuntime(proxyCfgPath, 8); err != nil {
		t.Fatalf("init proxy runtime: %v", err)
	}

	cacheStoreDir := t.TempDir()
	cacheStoreCfgPath := filepath.Join(t.TempDir(), "cache-store.json")
	if err := os.WriteFile(cacheStoreCfgPath, []byte(`{"enabled":true,"store_dir":`+strconv.Quote(cacheStoreDir)+`,"max_bytes":1048576}`), 0o600); err != nil {
		t.Fatalf("write cache store config: %v", err)
	}
	if err := InitResponseCacheRuntime(cacheStoreCfgPath); err != nil {
		t.Fatalf("init response cache runtime: %v", err)
	}

	rs, err := cacheconf.LoadFromString(`{
  "default": {
    "rules": [
      {
        "kind": "ALLOW",
        "match": { "type": "prefix", "value": "/static" },
        "methods": ["GET", "HEAD"],
        "ttl": 60
      }
    ]
  },
  "hosts": {
    "admin.example.com": {
      "rules": [
        {
          "kind": "DENY",
          "match": { "type": "prefix", "value": "/static" },
          "methods": ["GET", "HEAD"],
          "ttl": 60
        }
      ]
    }
  }
}`)
	if err != nil {
		t.Fatalf("load cache rules: %v", err)
	}
	cacheconf.Set(rs)

	r := gin.New()
	r.NoRoute(ProxyHandler)
	srv := httptest.NewServer(r)
	defer srv.Close()

	req1, _ := http.NewRequest(http.MethodGet, srv.URL+"/static/app.js", nil)
	req1.Host = "www.example.com"
	res1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatalf("first request failed: %v", err)
	}
	defer res1.Body.Close()
	if got := res1.Header.Get(proxyResponseCacheHeader); got != "MISS" {
		t.Fatalf("www first cache header=%q want MISS", got)
	}

	req2, _ := http.NewRequest(http.MethodGet, srv.URL+"/static/app.js", nil)
	req2.Host = "www.example.com"
	res2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatalf("second request failed: %v", err)
	}
	defer res2.Body.Close()
	if got := res2.Header.Get(proxyResponseCacheHeader); got != "HIT" {
		t.Fatalf("www second cache header=%q want HIT", got)
	}

	req3, _ := http.NewRequest(http.MethodGet, srv.URL+"/static/app.js", nil)
	req3.Host = "admin.example.com"
	res3, err := http.DefaultClient.Do(req3)
	if err != nil {
		t.Fatalf("admin request failed: %v", err)
	}
	defer res3.Body.Close()
	if got := res3.Header.Get(proxyResponseCacheHeader); got != "" {
		t.Fatalf("admin cache header=%q want empty", got)
	}
	if got := upstreamRequests.Load(); got != 2 {
		t.Fatalf("upstream requests=%d want 2", got)
	}
}

func TestServeProxyWithMemoryFrontCache(t *testing.T) {
	gin.SetMode(gin.TestMode)

	var upstreamRequests atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamRequests.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("memory-front:" + r.URL.Path))
	}))
	defer upstream.Close()

	proxyCfgPath := filepath.Join(t.TempDir(), "proxy.json")
	if err := os.WriteFile(proxyCfgPath, []byte(`{"upstreams":[{"name":"primary","url":`+strconv.Quote(upstream.URL)+`,"weight":1,"enabled":true}],"default_route":{"name":"fallback","action":{"upstream":"primary"}}}`), 0o600); err != nil {
		t.Fatalf("write proxy config: %v", err)
	}
	if err := InitProxyRuntime(proxyCfgPath, 8); err != nil {
		t.Fatalf("init proxy runtime: %v", err)
	}

	cacheStoreDir := t.TempDir()
	cacheStoreCfgPath := filepath.Join(t.TempDir(), "cache-store.json")
	if err := os.WriteFile(cacheStoreCfgPath, []byte(`{
  "enabled": true,
  "store_dir": `+strconv.Quote(cacheStoreDir)+`,
  "max_bytes": 1048576,
  "memory_enabled": true,
  "memory_max_bytes": 4096,
  "memory_max_entries": 8
}`), 0o600); err != nil {
		t.Fatalf("write cache store config: %v", err)
	}
	if err := InitResponseCacheRuntime(cacheStoreCfgPath); err != nil {
		t.Fatalf("init response cache runtime: %v", err)
	}

	rs, err := cacheconf.LoadFromString(`ALLOW prefix=/static methods=GET,HEAD ttl=60`)
	if err != nil {
		t.Fatalf("load cache rules: %v", err)
	}
	cacheconf.Set(rs)

	r := gin.New()
	r.NoRoute(ProxyHandler)
	srv := httptest.NewServer(r)
	defer srv.Close()

	res1, err := http.Get(srv.URL + "/static/a.js")
	if err != nil {
		t.Fatalf("first request failed: %v", err)
	}
	defer res1.Body.Close()
	if got := res1.Header.Get(proxyResponseCacheHeader); got != "MISS" {
		t.Fatalf("first cache header=%q want MISS", got)
	}

	res2, err := http.Get(srv.URL + "/static/a.js")
	if err != nil {
		t.Fatalf("second request failed: %v", err)
	}
	defer res2.Body.Close()
	if got := res2.Header.Get(proxyResponseCacheHeader); got != "HIT" {
		t.Fatalf("second cache header=%q want HIT", got)
	}
	if got := upstreamRequests.Load(); got != 1 {
		t.Fatalf("upstream requests=%d want 1", got)
	}

	_, _, _, stats := ResponseCacheSnapshot()
	if !stats.MemoryEnabled {
		t.Fatal("expected memory cache enabled")
	}
	if stats.MemoryEntryCount != 1 {
		t.Fatalf("memory entry count=%d want 1", stats.MemoryEntryCount)
	}
	if stats.MemoryHits != 1 {
		t.Fatalf("memory hits=%d want 1", stats.MemoryHits)
	}
	if stats.MemoryStores != 1 {
		t.Fatalf("memory stores=%d want 1", stats.MemoryStores)
	}
}

func TestServeProxyWithMemoryFrontFallsBackToDisk(t *testing.T) {
	gin.SetMode(gin.TestMode)

	var upstreamRequests atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamRequests.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(strings.Repeat(r.URL.Path+" ", 16)))
	}))
	defer upstream.Close()

	proxyCfgPath := filepath.Join(t.TempDir(), "proxy.json")
	if err := os.WriteFile(proxyCfgPath, []byte(`{"upstreams":[{"name":"primary","url":`+strconv.Quote(upstream.URL)+`,"weight":1,"enabled":true}],"default_route":{"name":"fallback","action":{"upstream":"primary"}}}`), 0o600); err != nil {
		t.Fatalf("write proxy config: %v", err)
	}
	if err := InitProxyRuntime(proxyCfgPath, 8); err != nil {
		t.Fatalf("init proxy runtime: %v", err)
	}

	cacheStoreDir := t.TempDir()
	cacheStoreCfgPath := filepath.Join(t.TempDir(), "cache-store.json")
	if err := os.WriteFile(cacheStoreCfgPath, []byte(`{
  "enabled": true,
  "store_dir": `+strconv.Quote(cacheStoreDir)+`,
  "max_bytes": 1048576,
  "memory_enabled": true,
  "memory_max_bytes": 4096,
  "memory_max_entries": 1
}`), 0o600); err != nil {
		t.Fatalf("write cache store config: %v", err)
	}
	if err := InitResponseCacheRuntime(cacheStoreCfgPath); err != nil {
		t.Fatalf("init response cache runtime: %v", err)
	}

	rs, err := cacheconf.LoadFromString(`ALLOW prefix=/static methods=GET,HEAD ttl=60`)
	if err != nil {
		t.Fatalf("load cache rules: %v", err)
	}
	cacheconf.Set(rs)

	r := gin.New()
	r.NoRoute(ProxyHandler)
	srv := httptest.NewServer(r)
	defer srv.Close()

	for _, path := range []string{"/static/a.js", "/static/b.js"} {
		res, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatalf("prime request failed for %s: %v", path, err)
		}
		if got := res.Header.Get(proxyResponseCacheHeader); got != "MISS" {
			t.Fatalf("prime cache header for %s = %q want MISS", path, got)
		}
		_ = res.Body.Close()
	}

	res3, err := http.Get(srv.URL + "/static/a.js")
	if err != nil {
		t.Fatalf("fallback request failed: %v", err)
	}
	defer res3.Body.Close()
	if got := res3.Header.Get(proxyResponseCacheHeader); got != "HIT" {
		t.Fatalf("fallback cache header=%q want HIT", got)
	}
	if got := upstreamRequests.Load(); got != 2 {
		t.Fatalf("upstream requests=%d want 2", got)
	}

	_, _, _, stats := ResponseCacheSnapshot()
	if stats.MemoryEntryCount != 1 {
		t.Fatalf("memory entry count=%d want 1", stats.MemoryEntryCount)
	}
	if stats.MemoryEvictions == 0 {
		t.Fatal("expected memory eviction after second key")
	}
	if stats.MemoryMisses == 0 {
		t.Fatal("expected memory miss when rehydrating from disk")
	}
}

func initShortBodyResponseCacheForTest(t *testing.T) string {
	t.Helper()
	cacheStoreDir := t.TempDir()
	cacheStoreCfgPath := filepath.Join(t.TempDir(), "cache-store.json")
	if err := os.WriteFile(cacheStoreCfgPath, []byte(`{"enabled":true,"store_dir":`+strconv.Quote(cacheStoreDir)+`,"max_bytes":16777216}`), 0o600); err != nil {
		t.Fatalf("write cache store config: %v", err)
	}
	if err := InitResponseCacheRuntime(cacheStoreCfgPath); err != nil {
		t.Fatalf("init response cache runtime: %v", err)
	}
	rs, err := cacheconf.LoadFromString(`ALLOW prefix=/static methods=GET,HEAD ttl=60`)
	if err != nil {
		t.Fatalf("load cache rules: %v", err)
	}
	cacheconf.Set(rs)
	return cacheStoreDir
}

func requireNoCacheTempBodies(t *testing.T, dir string) {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dir, ".tukuyomi-cache-body-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) != 0 {
		t.Fatalf("temporary cache bodies left behind: %v", matches)
	}
}

// A streamed response whose upstream body ends early is aborted, and the
// partial body must not be stored and served to the next clients.
func TestServeProxyWithCacheDoesNotStoreShortStreamedResponse(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tc := range shortBodyStreamCases {
		t.Run(tc.name, func(t *testing.T) {
			initProxyRuntimeForShortBodyTest(t, shortBodyProxyConfig(startShortBodyUpstreamForTest(t, tc.wire), `"max_response_buffer_bytes": 0`))
			cacheStoreDir := initShortBodyResponseCacheForTest(t)
			r := gin.New()
			r.NoRoute(ProxyHandler)
			srv := httptest.NewServer(r)
			defer srv.Close()

			for i, want := range []string{"MISS", "MISS"} {
				res, err := http.Get(srv.URL + "/static/a.txt")
				if err != nil {
					t.Fatalf("request %d: %v", i+1, err)
				}
				_, _ = io.Copy(io.Discard, res.Body)
				_ = res.Body.Close()
				if got := res.Header.Get(proxyResponseCacheHeader); got != want {
					t.Fatalf("request %d: cache=%q want %q", i+1, got, want)
				}
			}
			requireNoCacheTempBodies(t, cacheStoreDir)
		})
	}
}

// A client that disconnects in the middle of a streamed body leaves a
// partial copy, which must not be stored either.
func TestServeProxyWithCacheDoesNotStoreResponseAfterClientDisconnect(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const total = 8 << 20
	var upstreamRequests atomic.Int32
	upstreamDone := make(chan struct{}, 2)
	clientGone := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() { upstreamDone <- struct{}{} }()
		n := upstreamRequests.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Content-Length", strconv.Itoa(total))
		chunk := []byte(strings.Repeat("A", 64<<10))
		if _, err := w.Write(chunk); err != nil {
			return
		}
		w.(http.Flusher).Flush()
		if n == 1 {
			<-clientGone
		}
		for sent := len(chunk); sent < total; sent += len(chunk) {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	defer upstream.Close()
	initProxyRuntimeForShortBodyTest(t, shortBodyProxyConfig(upstream.URL, `"max_response_buffer_bytes": 0`))
	cacheStoreDir := initShortBodyResponseCacheForTest(t)
	r := gin.New()
	r.NoRoute(ProxyHandler)
	srv := httptest.NewServer(r)
	defer srv.Close()

	conn, err := net.Dial("tcp", strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(conn, "GET /static/big.txt HTTP/1.1\r\nHost: example.com\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := http.ReadResponse(bufio.NewReader(conn), nil); err != nil {
		t.Fatalf("ReadResponse: %v", err)
	}
	_ = conn.Close()
	close(clientGone)
	<-upstreamDone

	// The proxy may still be finishing the first request. The temporary
	// body is stored or removed when it returns, so wait for that.
	deadline := time.Now().Add(5 * time.Second)
	for {
		matches, _ := filepath.Glob(filepath.Join(cacheStoreDir, ".tukuyomi-cache-body-*"))
		if len(matches) == 0 || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/static/big.txt", nil)
	req.Host = "example.com" // the same cache key as the first request
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("second request: %v", err)
	}
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if got := res.Header.Get(proxyResponseCacheHeader); got != "MISS" {
		t.Fatalf("second request: cache=%q body=%d bytes, want MISS", got, len(body))
	}
	requireNoCacheTempBodies(t, cacheStoreDir)
}

// getThroughCacheForTest sends GET as example.com, so that several servers
// share the cache key of a path, and returns the status, body and cache header.
func getThroughCacheForTest(t *testing.T, srv *httptest.Server, path string, header http.Header) (int, string, string, http.Header) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "example.com"
	for name, values := range header {
		req.Header[name] = values
	}
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return res.StatusCode, string(body), res.Header.Get(proxyResponseCacheHeader), res.Header
}

func TestServeProxyWithCacheSendsRangeRequestsUpstream(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const full = "0123456789"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "digits.txt", time.Time{}, strings.NewReader(full))
	}))
	defer upstream.Close()
	initProxyRuntimeForShortBodyTest(t, shortBodyProxyConfig(upstream.URL, `"max_response_buffer_bytes": 0`))
	initShortBodyResponseCacheForTest(t)
	r := gin.New()
	r.NoRoute(ProxyHandler)
	srv := httptest.NewServer(r)
	defer srv.Close()

	part := http.Header{"Range": {"bytes=0-4"}}
	for i, want := range []struct {
		header http.Header
		status int
		body   string
		cache  string
	}{
		{part, http.StatusPartialContent, "01234", ""},
		{nil, http.StatusOK, full, "MISS"},
		{part, http.StatusPartialContent, "01234", ""},
		{nil, http.StatusOK, full, "HIT"},
	} {
		status, body, cache, _ := getThroughCacheForTest(t, srv, "/static/digits.txt", want.header)
		if status != want.status || body != want.body || cache != want.cache {
			t.Fatalf("request %d: %d %q cache=%q, want %d %q cache=%q", i+1, status, body, cache, want.status, want.body, want.cache)
		}
	}
}

func TestServeProxyWithCacheFollowsUpstreamVary(t *testing.T) {
	gin.SetMode(gin.TestMode)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/static/any" {
			w.Header().Set("Vary", "*")
		} else {
			w.Header().Set("Vary", "Accept-Language")
		}
		_, _ = io.WriteString(w, "lang="+r.Header.Get("Accept-Language"))
	}))
	defer upstream.Close()
	initProxyRuntimeForShortBodyTest(t, shortBodyProxyConfig(upstream.URL, `"max_response_buffer_bytes": 0`))
	storeDir := initShortBodyResponseCacheForTest(t)
	rs, err := cacheconf.LoadFromString(`ALLOW prefix=/static methods=GET,HEAD ttl=60 vary=X-Plan`)
	if err != nil {
		t.Fatalf("load cache rules: %v", err)
	}
	cacheconf.Set(rs)
	r := gin.New()
	r.NoRoute(ProxyHandler)
	srv := httptest.NewServer(r)
	defer srv.Close()

	check := func(path, lang, cache string) {
		t.Helper()
		_, body, got, header := getThroughCacheForTest(t, srv, path, http.Header{"Accept-Language": {lang}})
		if body != "lang="+lang || got != cache {
			t.Fatalf("%s: body=%q cache=%q, want lang=%s cache=%q", lang, body, got, lang, cache)
		}
		if vary := header.Get("Vary"); path == "/static/a" && vary != "Accept-Language, X-Plan" {
			t.Fatalf("Vary=%q", vary)
		}
	}
	check("/static/a", "ja", "MISS")
	check("/static/a", "ja", "HIT")
	check("/static/a", "en", "MISS")
	check("/static/a", "en", "HIT")

	// The condition is kept when the store is read back from disk.
	cfgPath := filepath.Join(t.TempDir(), "cache-store.json")
	if err := os.WriteFile(cfgPath, []byte(`{"enabled":true,"store_dir":`+strconv.Quote(storeDir)+`,"max_bytes":16777216}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := InitResponseCacheRuntime(cfgPath); err != nil {
		t.Fatalf("init response cache runtime: %v", err)
	}
	check("/static/a", "en", "HIT")
	check("/static/a", "ja", "MISS")

	check("/static/any", "ja", "MISS")
	check("/static/any", "ja", "MISS")
}

func TestServeProxyWithCacheKeepsHTTPAndHTTPSApart(t *testing.T) {
	gin.SetMode(gin.TestMode)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Header.Get("X-Forwarded-Proto"))
	}))
	defer upstream.Close()
	initProxyRuntimeForShortBodyTest(t, shortBodyProxyConfig(upstream.URL, `"max_response_buffer_bytes": 0`))
	initShortBodyResponseCacheForTest(t)
	r := gin.New()
	r.NoRoute(ProxyHandler)
	plain := httptest.NewServer(r)
	defer plain.Close()
	secure := httptest.NewTLSServer(r)
	defer secure.Close()

	for _, cache := range []string{"MISS", "HIT"} {
		for want, srv := range map[string]*httptest.Server{"http": plain, "https": secure} {
			if _, body, got, _ := getThroughCacheForTest(t, srv, "/static/a", nil); body != want || got != cache {
				t.Fatalf("%s: body=%q cache=%q, want cache=%q", want, body, got, cache)
			}
		}
	}
}

func storeProxyResponseForTest(t *testing.T, store *proxyResponseCacheStore, req *http.Request, body string) {
	t.Helper()
	f, path, err := store.NewTempBodyFile()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(body); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	header := http.Header{"Vary": {"Accept-Language"}, "Content-Language": {req.Header.Get("Accept-Language")}}
	if err := store.Store(proxyResponseCacheKey(req, nil), proxyResponseCacheVaryKey(req, header), 60, http.StatusOK, header, path, int64(len(body))); err != nil {
		t.Fatalf("store response: %v", err)
	}
}

func TestWriteProxyCachedResponseKeepsEmptyBody(t *testing.T) {
	for _, memory := range []bool{false, true} {
		store, err := newProxyResponseCacheStore(responseCacheConfig{Enabled: true, StoreDir: t.TempDir(), MemoryEnabled: memory})
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodGet, "/static/page", nil)
		req.Header.Set("Accept-Language", "ja")
		storeProxyResponseForTest(t, store, req, "")
		cached, ok := store.Load(proxyResponseCacheKey(req, nil), req)
		if ok {
			defer cached.Body.Close()
		}
		if !ok || cached.MemoryHit != memory {
			t.Fatalf("hit=%t memory hit=%t, want true and %t", ok, cached.MemoryHit, memory)
		}
		other := req.Clone(req.Context())
		other.Header.Set("Accept-Language", "en")
		storeProxyResponseForTest(t, store, other, "English")
		rec := httptest.NewRecorder()
		if err := writeProxyCachedResponse(rec, req, cached.Entry, cached.Body); err != nil {
			t.Fatal(err)
		}
		if rec.Header().Get("Content-Language") != "ja" || rec.Body.Len() != 0 {
			t.Fatalf("headers=%v body=%q, want ja and an empty body", rec.Header(), rec.Body.String())
		}
	}
}

func initProxyResponseCacheTransportForTest(t *testing.T, transport http.RoundTripper) string {
	t.Helper()
	prevProxy, prevCache, prevRules := proxyRt, responseCacheRt, cacheconf.Get()
	t.Cleanup(func() {
		proxyRt, responseCacheRt = prevProxy, prevCache
		cacheconf.Set(prevRules)
	})
	proxyRt = &proxyRuntime{
		effectiveCfg: normalizeProxyRulesConfig(ProxyRulesConfig{}),
		target:       mustURL("http://backend.local"),
		proxyEngine:  &tukuyomiProxyEngine{transport: transport},
	}
	return initShortBodyResponseCacheForTest(t)
}

func TestServeProxyWithCacheChecksUpstreamRequestHeaders(t *testing.T) {
	for _, tc := range []struct {
		name, vary, second string
		response           ProxyRouteHeaderOperations
		sentVary           string
	}{
		{name: "same value", vary: "Accept-Language", second: "HIT", sentVary: "Accept-Language"},
		{name: "added by the Gateway", vary: "X-Forwarded-For", second: "MISS", sentVary: "X-Forwarded-For"},
		{name: "scheme in the cache key", vary: "X-Forwarded-Proto", second: "HIT", sentVary: "X-Forwarded-Proto"},
		{name: "host in the cache key", vary: "X-Forwarded-Host", second: "HIT", sentVary: "X-Forwarded-Host"},
		{name: "set by the route", vary: "X-Route", second: "MISS", sentVary: "X-Route"},
		{name: "rewritten host", vary: "Host", second: "MISS", sentVary: "Host"},
		{
			name: "route extends Vary", vary: "Accept-Language", second: "HIT", sentVary: "Origin",
			response: ProxyRouteHeaderOperations{Add: map[string]string{"Vary": "Origin"}},
		},
		{
			name: "route extends Vary with a changed header", vary: "Accept-Language", second: "MISS", sentVary: "X-Route",
			response: ProxyRouteHeaderOperations{Add: map[string]string{"Vary": "X-Route"}},
		},
		{
			name: "route removes Vary", vary: "Accept-Language", second: "MISS",
			response: ProxyRouteHeaderOperations{Remove: []string{"Vary"}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			initProxyResponseCacheTransportForTest(t, testRoundTripperFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{
					Request: r, StatusCode: http.StatusOK, Body: http.NoBody,
					Header: http.Header{"Vary": {tc.vary}},
				}, nil
			}))
			for _, want := range []string{"MISS", tc.second} {
				req := httptest.NewRequest(http.MethodGet, "/static/page", nil)
				req.Header.Set("Accept-Language", "ja")
				ctx := withProxyRouteClassification(req.Context(), proxyRouteClassification{
					RewrittenPath:     "/page",
					RequestHeaderOps:  ProxyRouteHeaderOperations{Set: map[string]string{"X-Route": "docs"}},
					ResponseHeaderOps: tc.response,
				})
				ctx = withProxyRouteTransportSelection(ctx, proxyRouteTransportSelection{RewrittenHost: "backend.local"})
				rec := httptest.NewRecorder()
				ServeProxyWithCacheHTTP(rec, req.WithContext(ctx))
				sent := strings.Join(rec.Header().Values("Vary"), ", ")
				if got := rec.Header().Get(proxyResponseCacheHeader); got != want || !strings.HasSuffix(sent, tc.sentVary) || (tc.sentVary == "") != (sent == "") {
					t.Fatalf("headers=%v, want cache=%q Vary=%q", rec.Header(), want, tc.sentVary)
				}
			}
		})
	}
}

// An application that drops path parameters answers "/account;x.css" with the
// page of the account. Neither this cache nor one in front may keep it.
func TestServeProxyWithCacheDoesNotStoreAPathWithTwoMeanings(t *testing.T) {
	initProxyResponseCacheTransportForTest(t, testRoundTripperFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{Request: r, StatusCode: http.StatusOK, Body: http.NoBody, Header: http.Header{}}, nil
	}))
	rs, err := cacheconf.LoadFromString(`ALLOW regex=\.css$ methods=GET,HEAD ttl=60`)
	if err != nil {
		t.Fatal(err)
	}
	cacheconf.Set(rs)
	for _, tc := range []struct {
		target string
		cache  []string
		accel  string
	}{
		{"/theme/a.css", []string{"MISS", "HIT"}, "60"},
		{"/account;x.css", []string{"", ""}, ""},
		{"/account%3bx.css", []string{"", ""}, ""},
	} {
		for _, want := range tc.cache {
			rec := httptest.NewRecorder()
			ServeProxyWithCacheHTTP(rec, httptest.NewRequest(http.MethodGet, tc.target, nil))
			if got, accel := rec.Header().Get(proxyResponseCacheHeader), rec.Header().Get("X-Accel-Expires"); got != want || accel != tc.accel {
				t.Errorf("%s: cache=%q X-Accel-Expires=%q, want %q %q", tc.target, got, accel, want, tc.accel)
			}
		}
	}
}

// Compression adds Accept-Encoding to Vary after the route has rewritten the
// path, where the cache rule no longer matches.
func TestServeProxyWithCacheStoresCompressedRewrittenPath(t *testing.T) {
	gin.SetMode(gin.TestMode)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Vary", "Accept-Language")
		_, _ = io.WriteString(w, r.URL.Path+strings.Repeat(" text", 100))
	}))
	defer upstream.Close()
	initProxyRuntimeForShortBodyTest(t, `{
  "upstreams": [{"name": "primary", "url": `+strconv.Quote(upstream.URL)+`, "weight": 1, "enabled": true}],
  "routes": [{"name": "static", "priority": 10, "match": {"path": {"type": "prefix", "value": "/static/"}},
    "action": {"upstream": "primary", "path_rewrite": {"prefix": "/"}}}],
  "default_route": {"name": "fallback", "action": {"upstream": "primary"}},
  "max_response_buffer_bytes": 1048576,
  "response_compression": {"enabled": true, "algorithms": ["gzip"], "min_bytes": 1, "mime_types": ["text/*"]}
}`)
	initShortBodyResponseCacheForTest(t)
	r := gin.New()
	r.NoRoute(ProxyHandler)
	srv := httptest.NewServer(r)
	defer srv.Close()

	for _, encoding := range []string{"gzip", "identity"} {
		for _, want := range []string{"MISS", "HIT"} {
			_, body, cache, header := getThroughCacheForTest(t, srv, "/static/a.txt", http.Header{"Accept-Encoding": {encoding}})
			if cache != want || (header.Get("Content-Encoding") == "gzip") != (encoding == "gzip") {
				t.Fatalf("%s: cache=%q want %q headers=%v", encoding, cache, want, header)
			}
			if encoding == "identity" && !strings.HasPrefix(body, "/a.txt text") {
				t.Fatalf("body=%.20q", body)
			}
		}
	}
}

func TestProxyResponseCacheVaryValues(t *testing.T) {
	header := http.Header{"Vary": {"X-Plan"}}
	keys, variants := map[string]bool{}, map[string]bool{}
	for _, values := range [][]string{nil, {""}, {"one", "two"}, {"one,two"}, {"two", "one"}} {
		req := httptest.NewRequest(http.MethodGet, "/static/page", nil)
		for _, v := range values {
			req.Header.Add("X-Plan", v)
		}
		key := proxyResponseCacheKey(req, []string{"X-Plan"})
		variant := proxyResponseCacheVaryKey(req, header)
		if keys[key] || variants[variant] {
			t.Fatalf("duplicate key for %q", values)
		}
		keys[key], variants[variant] = true, true
	}
}

func TestServeProxyWithCacheStoresVaryDigests(t *testing.T) {
	dir := initProxyResponseCacheTransportForTest(t, testRoundTripperFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{Request: r, StatusCode: http.StatusOK, Header: http.Header{"Vary": {"X-Region"}}, Body: http.NoBody}, nil
	}))
	rs, err := cacheconf.LoadFromString("ALLOW prefix=/static methods=GET ttl=60 vary=X-Plan")
	if err != nil {
		t.Fatal(err)
	}
	cacheconf.Set(rs)
	req := httptest.NewRequest(http.MethodGet, "/static/page", nil)
	req.Header.Set("X-Plan", "day-pass")
	req.Header.Set("X-Region", "test-region")
	ServeProxyWithCacheHTTP(httptest.NewRecorder(), req)
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil || len(files) != 1 {
		t.Fatalf("metadata files=%d err=%v, want one", len(files), err)
	}
	meta, err := readProxyResponseCacheMeta(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if !isProxyResponseCacheHashName(meta.VaryKey) || strings.Contains(meta.Key, "day-pass") || strings.Contains(meta.VaryKey, "test-region") {
		t.Fatal("expected digests of both rule and response Vary values")
	}
}

func TestProxyResponseCacheChecksAllCookieAndAuthorizationFields(t *testing.T) {
	for _, name := range []string{"Cookie", "Authorization"} {
		req := httptest.NewRequest(http.MethodGet, "/static/page", nil)
		req.Header.Add(name, "")
		req.Header.Add(name, "a=b")
		if !shouldBypassProxyResponseCache(req) {
			t.Errorf("%s: expected cache bypass", name)
		}
	}
}

func TestProxyResponseCacheRequiresBodylessRequest(t *testing.T) {
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		for _, tc := range []struct {
			major           int
			length          int64
			chunked, bypass bool
		}{
			{1, -1, false, false},
			{1, -1, true, true},
			{1, 1, false, true},
			{2, -1, false, true},
			{3, -1, false, true},
			{3, 0, false, false},
		} {
			req := httptest.NewRequest(method, "/static/page", io.NopCloser(strings.NewReader("")))
			req.ProtoMajor, req.ContentLength = tc.major, tc.length
			if tc.chunked {
				req.TransferEncoding = []string{"chunked"}
			}
			if got := shouldBypassProxyResponseCache(req); got != tc.bypass {
				t.Errorf("%s HTTP/%d length=%d chunked=%t: bypass=%t want %t", method, tc.major, tc.length, tc.chunked, got, tc.bypass)
			}
		}
	}
}

func TestProxyResponseCacheConcurrentReplacement(t *testing.T) {
	for _, memory := range []bool{false, true} {
		t.Run("memory="+strconv.FormatBool(memory), func(t *testing.T) {
			testProxyResponseCacheConcurrentReplacement(t, memory)
		})
	}
}

func testProxyResponseCacheConcurrentReplacement(t *testing.T, memory bool) {
	store, err := newProxyResponseCacheStore(responseCacheConfig{Enabled: true, StoreDir: t.TempDir(), MemoryEnabled: memory, MemoryMaxBytes: 2})
	if err != nil {
		t.Fatal(err)
	}
	requests := make([]*http.Request, 2)
	for i, lang := range []string{"ja", "en"} {
		requests[i] = httptest.NewRequest(http.MethodGet, "/static/page", nil)
		requests[i].Header.Set("Accept-Language", lang)
	}
	key := proxyResponseCacheKey(requests[0], nil)
	storeProxyResponseForTest(t, store, requests[0], "ja")
	stop := make(chan struct{})
	done := make(chan struct{}, len(requests))
	defer func() {
		close(stop)
		for range requests {
			<-done
		}
	}()
	for _, req := range requests {
		go func() {
			defer func() { done <- struct{}{} }()
			for {
				select {
				case <-stop:
					return
				default:
				}
				if cached, ok := store.Load(key, req); ok {
					body, err := io.ReadAll(cached.Body)
					_ = cached.Body.Close()
					if err != nil || string(body) != req.Header.Get("Accept-Language") {
						t.Errorf("unexpected body %q err=%v", body, err)
						return
					}
				}
			}
		}()
	}
	for i := range 500 {
		req := requests[i%2]
		storeProxyResponseForTest(t, store, req, req.Header.Get("Accept-Language"))
		if got := store.Snapshot().EntryCount; got != 1 {
			t.Fatalf("after replacement %d: entries=%d want 1", i+1, got)
		}
	}
}

func TestProxyResponseCacheCaptureLimit(t *testing.T) {
	for _, method := range []string{"Write", "WriteString", "ReadFrom"} {
		t.Run(method, func(t *testing.T) {
			dir := t.TempDir()
			f, err := os.CreateTemp(dir, ".tukuyomi-cache-body-*")
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			rec := httptest.NewRecorder()
			w := &proxyHTTPCacheCaptureWriter{
				ResponseWriter: &proxyResponseSanitizeWriter{ResponseWriter: rec, req: httptest.NewRequest(http.MethodGet, "/", nil)},
				tmpFile:        f, tmpPath: f.Name(), maxBytes: 3,
			}
			for _, part := range []string{"abc", "d", "ef"} {
				switch method {
				case "Write":
					_, err = w.Write([]byte(part))
				case "WriteString":
					_, err = w.WriteString(part)
				case "ReadFrom":
					_, err = w.ReadFrom(strings.NewReader(part))
				}
				if err != nil {
					t.Fatal(err)
				}
				if part == "abc" {
					if info, err := f.Stat(); err != nil || info.Size() != 3 {
						t.Fatalf("at limit: stat=%v err=%v", info, err)
					}
				} else {
					requireNoCacheTempBodies(t, dir)
				}
			}
			if rec.Body.String() != "abcdef" || w.bodySize != 6 {
				t.Fatalf("body=%q size=%d, want abcdef and 6", rec.Body.String(), w.bodySize)
			}
		})
	}
}

func TestServeProxyWithCacheStopsOversizedCopy(t *testing.T) {
	var dir string
	dir = initProxyResponseCacheTransportForTest(t, testRoundTripperFunc(func(r *http.Request) (*http.Response, error) {
		body := io.MultiReader(strings.NewReader("abcd"), readerFunc(func([]byte) (int, error) {
			requireNoCacheTempBodies(t, dir)
			return 0, io.EOF
		}), strings.NewReader("ef"))
		return &http.Response{Request: r, StatusCode: http.StatusOK, Header: make(http.Header), ContentLength: -1, Body: io.NopCloser(body)}, nil
	}))
	rt := currentResponseCacheRuntime()
	rt.cfg.MaxBytes = 3
	if err := rt.store.Reconfigure(rt.cfg); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	ServeProxyWithCacheHTTP(rec, httptest.NewRequest(http.MethodGet, "/static/page", nil))
	if rec.Body.String() != "abcdef" || rec.Header().Get(proxyResponseCacheHeader) != "MISS" || rt.store.Snapshot().EntryCount != 0 {
		t.Fatalf("body=%q headers=%v entries=%d, want abcdef, MISS and no entry", rec.Body.String(), rec.Header(), rt.store.Snapshot().EntryCount)
	}
}

func TestServeProxyWithCacheUsesRuleTTL(t *testing.T) {
	for _, tc := range []struct{ control, second string }{
		{"no-store", "MISS"}, {"private", "MISS"}, {"no-cache", "HIT"}, {"max-age=0", "HIT"}, {"s-maxage=0", "HIT"},
	} {
		t.Run(tc.control, func(t *testing.T) {
			initProxyResponseCacheTransportForTest(t, testRoundTripperFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{Request: r, StatusCode: http.StatusOK, Header: http.Header{"Cache-Control": {tc.control}}, Body: http.NoBody}, nil
			}))
			for _, want := range []string{"MISS", tc.second} {
				rec := httptest.NewRecorder()
				ServeProxyWithCacheHTTP(rec, httptest.NewRequest(http.MethodGet, "/static/page", nil))
				if got := rec.Header().Get(proxyResponseCacheHeader); got != want {
					t.Fatalf("cache=%q want %q", got, want)
				}
			}
		})
	}
}

func TestResponseCacheDirectoryIsCreatedOnlyWhenAConfigurationIsApplied(t *testing.T) {
	gin.SetMode(gin.TestMode)
	store := initConfigDBStoreForTest(t)
	base := t.TempDir()
	if _, _, err := store.writeResponseCacheConfigVersion("", responseCacheConfig{StoreDir: filepath.Join(base, "seed")}, configVersionSourceImport, "", "test seed", 0); err != nil {
		t.Fatal(err)
	}
	if err := InitResponseCacheRuntime(filepath.Join(base, "cache-store.json")); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "validate", "response")
	raw := `{"enabled":true,"store_dir":` + strconv.Quote(dir) + `,"max_bytes":1048576}`

	if _, err := ValidateResponseCacheRaw(raw); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/cache-store/validate", strings.NewReader(mustJSON(map[string]string{"raw": raw})))
	c.Request.Header.Set("Content-Type", "application/json")
	ValidateResponseCacheStore(c)
	if rec.Code != http.StatusOK {
		t.Fatalf("validate: %d %s", rec.Code, rec.Body)
	}
	if _, err := os.Lstat(filepath.Join(base, "validate")); !os.IsNotExist(err) {
		t.Fatalf("validation created the cache directory: %v", err)
	}

	_, etag, _, _ := ResponseCacheSnapshot()
	if _, _, err := applyResponseCacheRaw(etag, raw, ""); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		t.Fatalf("applying did not create the cache directory: %v", err)
	}

	// A directory that cannot be created is reported when the configuration is
	// applied, and nothing is saved.
	blocker := filepath.Join(base, "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	bad := `{"enabled":true,"store_dir":` + strconv.Quote(filepath.Join(blocker, "response")) + `,"max_bytes":1048576}`
	if _, err := ValidateResponseCacheRaw(bad); err != nil {
		t.Fatalf("validation reports the path: %v", err)
	}
	_, etag, _, _ = ResponseCacheSnapshot()
	if _, _, err := applyResponseCacheRaw(etag, bad, ""); err == nil || !strings.Contains(err.Error(), "prepare cache.store_dir") {
		t.Fatalf("apply: %v", err)
	}
	if _, after, cfg, _ := ResponseCacheSnapshot(); after != etag || cfg.StoreDir != dir {
		t.Fatalf("a rejected configuration was saved: etag=%q dir=%q", after, cfg.StoreDir)
	}
}

// Early Hints and other informational answers come before the final status.
// The final status, not the first one, is what the client and the cache see.
func TestServeProxyWithCacheKeepsFinalStatusAfterInformationalResponse(t *testing.T) {
	initProxyResponseCacheTransportForTest(t, testRoundTripperFunc(func(r *http.Request) (*http.Response, error) {
		if trace := httptrace.ContextClientTrace(r.Context()); trace != nil && trace.Got1xxResponse != nil {
			if err := trace.Got1xxResponse(http.StatusEarlyHints, textproto.MIMEHeader{"Link": {"</app.css>; rel=preload"}}); err != nil {
				return nil, err
			}
		}
		return &http.Response{
			Request: r, StatusCode: http.StatusNotFound, ContentLength: 2,
			Header: http.Header{"Content-Type": {"text/plain"}}, Body: io.NopCloser(strings.NewReader("nf")),
		}, nil
	}))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ServeProxyWithCacheHTTP(w, r)
	}))
	defer srv.Close()

	for i, wantCache := range []string{"MISS", "HIT"} {
		var hints []string
		req, err := http.NewRequest(http.MethodGet, srv.URL+"/static/page", nil)
		if err != nil {
			t.Fatal(err)
		}
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
			Got1xxResponse: func(code int, header textproto.MIMEHeader) error {
				hints = append(hints, strconv.Itoa(code)+" "+header.Get("Link"))
				return nil
			},
		}))
		res, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if res.StatusCode != http.StatusNotFound || string(body) != "nf" || res.Header.Get(proxyResponseCacheHeader) != wantCache {
			t.Fatalf("request %d: %d %q cache=%q, want 404 \"nf\" cache=%q", i+1, res.StatusCode, body, res.Header.Get(proxyResponseCacheHeader), wantCache)
		}
		// A cached answer is replayed without the informational one.
		if wantCache == "MISS" && !reflect.DeepEqual(hints, []string{"103 </app.css>; rel=preload"}) {
			t.Fatalf("request %d: informational answers %q, want the 103", i+1, hints)
		}
	}
}

// The informational answer of an HTTP/2 upstream arrives from the transport's
// own goroutine, while the handler waits for the final answer.
func TestServeProxyWithCacheKeepsFinalStatusAfterHTTP2EarlyHints(t *testing.T) {
	gin.SetMode(gin.TestMode)
	upstream := httptest.NewServer(h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", "</app.css>; rel=preload")
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Del("Link")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, "nf")
	}), &http2.Server{}))
	defer upstream.Close()
	initProxyRuntimeForShortBodyTest(t, `{
  "upstreams": [{ "name": "primary", "url": `+strconv.Quote(upstream.URL)+`, "weight": 1, "enabled": true, "http2_mode": "h2c" }],
  "default_route": {"name":"fallback","action":{"upstream":"primary"}}
}`)
	initShortBodyResponseCacheForTest(t)
	r := gin.New()
	r.NoRoute(ProxyHandler)
	srv := httptest.NewServer(r)
	defer srv.Close()

	for i, want := range []string{"MISS", "HIT"} {
		status, body, cache, _ := getThroughCacheForTest(t, srv, "/static/page", nil)
		if status != http.StatusNotFound || body != "nf" || cache != want {
			t.Fatalf("request %d: %d %q cache=%q, want 404 \"nf\" cache=%q", i+1, status, body, cache, want)
		}
	}
}

type failingResponseWriter struct {
	header   http.Header
	statuses []int
}

func (w *failingResponseWriter) Header() http.Header {
	if w.header == nil {
		w.header = make(http.Header)
	}
	return w.header
}

func (w *failingResponseWriter) WriteHeader(status int) { w.statuses = append(w.statuses, status) }

func (w *failingResponseWriter) Write([]byte) (int, error) {
	return 0, errors.New("write: broken pipe")
}

// A client that cannot take a stored response has had its status already. It
// must not get a second response from the upstream, and the stored response
// stays for the next client.
func TestServeProxyWithCacheAbortsWhenWritingStoredResponseFails(t *testing.T) {
	var upstreamRequests atomic.Int32
	initProxyResponseCacheTransportForTest(t, testRoundTripperFunc(func(r *http.Request) (*http.Response, error) {
		upstreamRequests.Add(1)
		return &http.Response{Request: r, StatusCode: http.StatusOK, Header: make(http.Header), ContentLength: 6, Body: io.NopCloser(strings.NewReader("cached"))}, nil
	}))
	rec := httptest.NewRecorder()
	ServeProxyWithCacheHTTP(rec, httptest.NewRequest(http.MethodGet, "/static/page", nil))
	if rec.Header().Get(proxyResponseCacheHeader) != "MISS" || rec.Body.String() != "cached" {
		t.Fatalf("first request: headers=%v body=%q, want MISS", rec.Header(), rec.Body.String())
	}

	req := httptest.NewRequest(http.MethodGet, "/static/page", nil)
	ctx, state := withNewProxyRequestContextState(req.Context())
	failing := &failingResponseWriter{}
	ServeProxyWithCacheHTTP(failing, req.WithContext(ctx))
	if !reflect.DeepEqual(failing.statuses, []int{http.StatusOK}) || upstreamRequests.Load() != 1 || !state.ResponseAborted {
		t.Fatalf("statuses=%v upstream requests=%d aborted=%t, want one status, one upstream request and an abort", failing.statuses, upstreamRequests.Load(), state.ResponseAborted)
	}

	rec = httptest.NewRecorder()
	ServeProxyWithCacheHTTP(rec, httptest.NewRequest(http.MethodGet, "/static/page", nil))
	if rec.Header().Get(proxyResponseCacheHeader) != "HIT" || upstreamRequests.Load() != 1 {
		t.Fatalf("third request: cache=%q upstream requests=%d, want HIT without an upstream request", rec.Header().Get(proxyResponseCacheHeader), upstreamRequests.Load())
	}
}

func openFilesIn(t *testing.T, dir string) []string {
	t.Helper()
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skip("no /proc/self/fd")
	}
	var open []string
	for _, fd := range fds {
		if target, err := os.Readlink(filepath.Join("/proc/self/fd", fd.Name())); err == nil && strings.HasPrefix(target, dir) {
			open = append(open, target)
		}
	}
	return open
}

// A handler that panics, http.ErrAbortHandler included, must not leave the
// temporary body or its descriptor behind.
func TestServeProxyWithCacheRemovesTemporaryBodyOnPanic(t *testing.T) {
	for _, tc := range []struct {
		name  string
		abort any
		body  bool
	}{
		{name: "abort before the response", abort: http.ErrAbortHandler},
		{name: "abort in the body", abort: http.ErrAbortHandler, body: true},
		{name: "panic before the response", abort: "boom"},
		{name: "panic in the body", abort: "boom", body: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := initProxyResponseCacheTransportForTest(t, testRoundTripperFunc(func(r *http.Request) (*http.Response, error) {
				if !tc.body {
					panic(tc.abort)
				}
				body := io.MultiReader(strings.NewReader("abcd"), readerFunc(func([]byte) (int, error) { panic(tc.abort) }))
				return &http.Response{Request: r, StatusCode: http.StatusOK, Header: make(http.Header), ContentLength: -1, Body: io.NopCloser(body)}, nil
			}))
			func() {
				defer func() {
					if got := recover(); got != tc.abort {
						t.Fatalf("recovered %v, want %v", got, tc.abort)
					}
				}()
				ServeProxyWithCacheHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/static/page", nil))
			}()
			requireNoCacheTempBodies(t, dir)
			if open := openFilesIn(t, dir); len(open) != 0 {
				t.Fatalf("files left open: %v", open)
			}
		})
	}
}

// store_dir may be a directory that holds other files. Loading it, which
// every apply does, removes only what the cache wrote and cannot use.
func TestProxyResponseCacheLoadKeepsForeignFiles(t *testing.T) {
	dir := t.TempDir()
	store, err := newProxyResponseCacheStore(responseCacheConfig{Enabled: true, StoreDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/static/page", nil)
	storeProxyResponseForTest(t, store, req, "page")
	// Two files of the cache's own form that nothing can use.
	brokenName := proxyResponseCacheHash("broken")
	expiredName := proxyResponseCacheHash("expired")
	foreign := map[string]string{
		"package.json":                     `{"name":"app"}`,
		"package.body":                     "kept with it",
		"notes.json":                       "not json",
		"data.json":                        `{"key":"k","expires_at":"2000-01-01T00:00:00Z"}`,
		"data.body":                        "body of data",
		"UPPER" + brokenName[:8] + ".json": "{",
	}
	for name, content := range foreign {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, brokenName+".json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	expired := `{"key":"expired","status":200,"header":{},"expires_at":"2000-01-01T00:00:00Z"}`
	if err := os.WriteFile(filepath.Join(dir, expiredName+".json"), []byte(expired), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, expiredName+".body"), []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}

	reloaded, err := newProxyResponseCacheStore(responseCacheConfig{Enabled: true, StoreDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	cached, ok := reloaded.Load(proxyResponseCacheKey(req, nil), req)
	if ok {
		_ = cached.Body.Close()
	}
	if !ok || reloaded.Snapshot().EntryCount != 1 {
		t.Fatalf("entries=%d, want the stored page", reloaded.Snapshot().EntryCount)
	}
	for name, content := range foreign {
		if got, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(got) != content {
			t.Fatalf("%s: content=%q err=%v, want it left alone", name, got, err)
		}
	}
	for _, name := range []string{brokenName + ".json", expiredName + ".json", expiredName + ".body"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("%s: err=%v, want the unusable file of the cache removed", name, err)
		}
	}
}

func cacheFilesForTest(t *testing.T, dir string) int {
	t.Helper()
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return len(files)
}

// A response without a body still takes two files and memory. A client that
// varies the query string must not be able to create more than max_bytes allows.
func TestServeProxyWithCacheCountsEntriesWithoutBody(t *testing.T) {
	for _, tc := range []struct {
		name   string
		method string
		status int
	}{
		{"HEAD", http.MethodHead, http.StatusOK},
		{"204", http.MethodGet, http.StatusNoContent},
		{"404", http.MethodGet, http.StatusNotFound},
		{"302", http.MethodGet, http.StatusFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := initProxyResponseCacheTransportForTest(t, testRoundTripperFunc(func(r *http.Request) (*http.Response, error) {
				return &http.Response{Request: r, StatusCode: tc.status, Header: make(http.Header), Body: http.NoBody}, nil
			}))
			rt := currentResponseCacheRuntime()
			const limit = 10 * proxyResponseCacheEntryOverhead
			rt.cfg.MaxBytes = limit
			if err := rt.store.Reconfigure(rt.cfg); err != nil {
				t.Fatal(err)
			}
			for i := range 200 {
				ServeProxyWithCacheHTTP(httptest.NewRecorder(), httptest.NewRequest(tc.method, "/static/page?n="+strconv.Itoa(i), nil))
			}
			stats := rt.store.Snapshot()
			if stats.EntryCount == 0 || stats.EntryCount >= 10 || stats.SizeBytes > limit || stats.Evictions == 0 {
				t.Fatalf("entries=%d size=%d evictions=%d, want some entries within %d bytes", stats.EntryCount, stats.SizeBytes, stats.Evictions, limit)
			}
			if files := cacheFilesForTest(t, dir); files != 2*stats.EntryCount {
				t.Fatalf("files=%d for %d entries, want two each", files, stats.EntryCount)
			}
		})
	}
}

func TestProxyResponseCacheRejectsEntryOverLimitWithoutEvicting(t *testing.T) {
	const limit = 3 * proxyResponseCacheEntryOverhead
	store, err := newProxyResponseCacheStore(responseCacheConfig{Enabled: true, StoreDir: t.TempDir(), MaxBytes: limit})
	if err != nil {
		t.Fatal(err)
	}
	small := httptest.NewRequest(http.MethodGet, "/static/small", nil)
	storeProxyResponseForTest(t, store, small, "small")
	// The body fits max_bytes, but with the overhead the entry does not.
	big := httptest.NewRequest(http.MethodGet, "/static/big", nil)
	storeProxyResponseForTest(t, store, big, strings.Repeat("b", limit-100))
	if stats := store.Snapshot(); stats.EntryCount != 1 || stats.SizeBytes > limit {
		t.Fatalf("entries=%d size=%d, want the small entry only", stats.EntryCount, stats.SizeBytes)
	}
	cached, ok := store.Load(proxyResponseCacheKey(small, nil), small)
	if ok {
		_ = cached.Body.Close()
	}
	if !ok {
		t.Fatal("the small entry was evicted by an entry that does not fit")
	}
	requireNoCacheTempBodies(t, store.dir)
}

// An existing cache directory is counted by the same rule, so that the limit
// holds from the first start.
func TestProxyResponseCacheCountsLoadedEntries(t *testing.T) {
	dir := t.TempDir()
	store, err := newProxyResponseCacheStore(responseCacheConfig{Enabled: true, StoreDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	for i := range 6 {
		storeProxyResponseForTest(t, store, httptest.NewRequest(http.MethodGet, "/static/page?n="+strconv.Itoa(i), nil), "")
	}
	before := store.Snapshot()
	if before.EntryCount != 6 || before.SizeBytes < 6*proxyResponseCacheEntryOverhead {
		t.Fatalf("entries=%d size=%d, want 6 entries of at least %d", before.EntryCount, before.SizeBytes, proxyResponseCacheEntryOverhead)
	}
	reloaded, err := newProxyResponseCacheStore(responseCacheConfig{Enabled: true, StoreDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if after := reloaded.Snapshot(); after.EntryCount != 6 || after.SizeBytes != before.SizeBytes {
		t.Fatalf("after a restart: entries=%d size=%d, want 6 and %d", after.EntryCount, after.SizeBytes, before.SizeBytes)
	}
	smaller, err := newProxyResponseCacheStore(responseCacheConfig{Enabled: true, StoreDir: dir, MaxBytes: 3 * proxyResponseCacheEntryOverhead})
	if err != nil {
		t.Fatal(err)
	}
	if stats := smaller.Snapshot(); stats.EntryCount == 0 || stats.EntryCount >= 3 || stats.SizeBytes > 3*proxyResponseCacheEntryOverhead {
		t.Fatalf("entries=%d size=%d, want fewer than 3 entries within the limit", stats.EntryCount, stats.SizeBytes)
	}
	if files := cacheFilesForTest(t, dir); files != 2*smaller.Snapshot().EntryCount {
		t.Fatalf("files=%d, want two for each remaining entry", files)
	}
}

// Every store removes expired entries from a few places only. The work does
// not depend on the number of entries, and a busy cache still loses them all.
func TestProxyResponseCacheExpiresEntriesGradually(t *testing.T) {
	const total = 500
	store, err := newProxyResponseCacheStore(responseCacheConfig{Enabled: true, StoreDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	for i := range total {
		storeProxyResponseForTest(t, store, httptest.NewRequest(http.MethodGet, "/static/page?n="+strconv.Itoa(i), nil), "")
	}
	store.mu.Lock()
	for _, entry := range store.entries {
		entry.ExpiresAt = time.Now().Add(-time.Minute)
	}
	store.mu.Unlock()

	storeProxyResponseForTest(t, store, httptest.NewRequest(http.MethodGet, "/static/live", nil), "live")
	if removed := total - (store.Snapshot().EntryCount - 1); removed > proxyResponseCacheExpireSample {
		t.Fatalf("one store removed %d expired entries, want at most %d", removed, proxyResponseCacheExpireSample)
	}
	for i := 0; store.Snapshot().EntryCount > 1 && i < 20*total; i++ {
		storeProxyResponseForTest(t, store, httptest.NewRequest(http.MethodGet, "/static/live", nil), "live")
	}
	if got := store.Snapshot().EntryCount; got != 1 {
		t.Fatalf("entries=%d, want only the live one", got)
	}
	if files := cacheFilesForTest(t, store.dir); files != 2 {
		t.Fatalf("files=%d, want the live entry's two", files)
	}
}

type cacheReplayWriter struct {
	*httptest.ResponseRecorder
	afterWrite func()
}

func (w *cacheReplayWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseRecorder.Write(p)
	if w.afterWrite != nil {
		w.afterWrite()
		w.afterWrite = nil
	}
	return n, err
}

func TestProxyResponseCacheStreamsOpenFile(t *testing.T) {
	const size = 96 << 10
	for _, op := range []string{"expire", "clear", "evict", "replace", "truncate", "disconnect", "head"} {
		t.Run(op, func(t *testing.T) {
			cfg := responseCacheConfig{Enabled: true, StoreDir: t.TempDir(), MaxBytes: size + 8192, MemoryEnabled: true, MemoryMaxBytes: size - 1}
			s, err := newProxyResponseCacheStore(cfg)
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodGet, "/static/page", nil)
			ctx, state := withNewProxyRequestContextState(req.Context())
			req = req.WithContext(ctx)
			key := proxyResponseCacheKey(req, nil)
			body := strings.Repeat("abc", size/3)
			storeProxyResponseForTest(t, s, req, body)
			s.entries[key].Header.Set("Content-Length", strconv.Itoa(size))
			s.entries[key].Header.Set("Content-Encoding", "gzip")
			if op == "head" {
				req.Method = http.MethodHead
			}
			hit, ok := s.Load(key, req)
			if !ok || hit.MemoryHit || len(openFilesIn(t, s.dir)) != 1 || s.Snapshot().MemoryEntryCount != 0 {
				t.Fatalf("disk hit=%t, open files=%v", ok, openFilesIn(t, s.dir))
			}
			rec := &cacheReplayWriter{ResponseRecorder: httptest.NewRecorder()}
			rec.afterWrite = func() {
				if rec.Body.Len() >= size {
					t.Fatal("body was not streamed")
				}
				switch op {
				case "expire":
					s.entries[key].ExpiresAt = time.Time{}
					if _, ok := s.Load(key, req); ok {
						t.Fatal("expired hit")
					}
				case "clear":
					if _, err := s.Clear(); err != nil {
						t.Fatal(err)
					}
				case "evict":
					storeProxyResponseForTest(t, s, httptest.NewRequest(http.MethodGet, "/other", nil), body)
					if s.entries[key] != nil {
						t.Fatal("entry not evicted")
					}
				case "replace":
					storeProxyResponseForTest(t, s, req, "new")
				case "truncate":
					if err := os.Truncate(hit.Entry.BodyPath, 1); err != nil {
						t.Fatal(err)
					}
				}
			}
			if op == "disconnect" {
				serveProxyCachedResponse(&failingResponseWriter{}, req, hit)
			} else {
				serveProxyCachedResponse(rec, req, hit)
				if rec.Header().Get("Content-Length") != strconv.Itoa(size) || rec.Header().Get("Content-Encoding") != "gzip" {
					t.Fatalf("headers=%v", rec.Header())
				}
				if op == "head" {
					body = ""
				}
				if op != "truncate" && rec.Body.String() != body {
					t.Fatalf("body length=%d", rec.Body.Len())
				}
			}
			if state.ResponseAborted != (op == "truncate" || op == "disconnect") || len(openFilesIn(t, s.dir)) != 0 {
				t.Fatalf("aborted=%v open=%v", state.ResponseAborted, openFilesIn(t, s.dir))
			}
		})
	}
}

// A burst of slow clients can use up the file descriptors of the process.
func TestProxyResponseCacheKeepsEntryWithoutFileDescriptors(t *testing.T) {
	s, err := newProxyResponseCacheStore(responseCacheConfig{Enabled: true, StoreDir: t.TempDir(), MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/static/page", nil)
	storeProxyResponseForTest(t, s, req, "body")
	key := proxyResponseCacheKey(req, nil)
	var limit syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &syscall.Rlimit{Cur: 0, Max: limit.Max}); err != nil {
		t.Fatal(err)
	}
	_, hit := s.Load(key, req)
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &limit); err != nil {
		t.Fatal(err)
	}
	if hit {
		t.Fatal("hit without a file descriptor")
	}
	cached, ok := s.Load(key, req)
	if !ok {
		t.Fatal("the entry was deleted")
	}
	defer cached.Body.Close()
	if body, err := io.ReadAll(cached.Body); err != nil || string(body) != "body" {
		t.Fatalf("body=%q err=%v", body, err)
	}
}

func TestProxyResponseCacheInvalidFileMiss(t *testing.T) {
	for _, op := range []string{"missing", "short", "long", "directory"} {
		t.Run(op, func(t *testing.T) {
			s, err := newProxyResponseCacheStore(responseCacheConfig{Enabled: true, StoreDir: t.TempDir()})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodGet, "/page", nil)
			key := proxyResponseCacheKey(req, nil)
			storeProxyResponseForTest(t, s, req, "data")
			path := s.entries[key].BodyPath
			switch op {
			case "short":
				err = os.Truncate(path, 3)
			case "long":
				err = os.Truncate(path, 5)
			default:
				err = os.Remove(path)
				if err == nil && op == "directory" {
					err = os.Mkdir(path, 0700)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, ok := s.Load(key, req); ok || s.Snapshot().EntryCount != 0 || len(openFilesIn(t, s.dir)) != 0 {
				t.Fatal("invalid file left in cache or open")
			}
		})
	}
}

func TestProxyResponseCacheDiskReplayPopulatesMemory(t *testing.T) {
	for _, op := range []string{"complete", "disconnect", "replace", "head"} {
		t.Run(op, func(t *testing.T) {
			cfg := responseCacheConfig{Enabled: true, StoreDir: t.TempDir(), MemoryEnabled: true, MemoryMaxBytes: 4}
			s, err := newProxyResponseCacheStore(cfg)
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodGet, "/static/page", nil)
			key := proxyResponseCacheKey(req, nil)
			storeProxyResponseForTest(t, s, req, "disk")
			if err := s.Reconfigure(cfg); err != nil {
				t.Fatal(err)
			}
			if op == "head" {
				req.Method = http.MethodHead
			}
			hit, ok := s.Load(key, req)
			if !ok || hit.MemoryHit {
				t.Fatal("expected disk hit")
			}
			if op == "replace" {
				storeProxyResponseForTest(t, s, req, "next")
			}
			var w http.ResponseWriter = httptest.NewRecorder()
			if op == "disconnect" {
				w = &failingResponseWriter{}
			}
			serveProxyCachedResponse(w, req, hit)
			if len(openFilesIn(t, s.dir)) != 0 {
				t.Fatal("cache file left open")
			}
			req.Method = http.MethodGet
			next, ok := s.Load(key, req)
			if !ok {
				t.Fatal("cache miss")
			}
			defer next.Body.Close()
			want := "disk"
			if op == "replace" {
				want = "next"
			}
			if data, err := io.ReadAll(next.Body); err != nil || string(data) != want || next.MemoryHit != (op == "complete" || op == "replace") {
				t.Fatalf("memory=%t data=%q err=%v", next.MemoryHit, data, err)
			}
		})
	}
}

func TestServeProxyWithCacheDiskRangeAndGzip(t *testing.T) {
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	if _, err := io.WriteString(gz, "cached content"); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	dir := initProxyResponseCacheTransportForTest(t, testRoundTripperFunc(func(r *http.Request) (*http.Response, error) {
		status, body := http.StatusOK, compressed.String()
		if r.Header.Get("Range") != "" {
			status, body = http.StatusPartialContent, body[:3]
		}
		return &http.Response{Request: r, StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)), Header: http.Header{"Content-Encoding": {"gzip"}, "Content-Length": {strconv.Itoa(len(body))}}}, nil
	}))
	for _, step := range []struct{ method, byteRange, cache string }{{"GET", "", "MISS"}, {"HEAD", "", "HIT"}, {"GET", "bytes=0-2", ""}, {"GET", "", "HIT"}} {
		req := httptest.NewRequest(step.method, "/static/page", nil)
		req.Header.Set("Accept-Encoding", "gzip")
		if step.byteRange != "" {
			req.Header.Set("Range", step.byteRange)
		}
		rec := httptest.NewRecorder()
		ServeProxyWithCacheHTTP(rec, req)
		body, code := compressed.String(), http.StatusOK
		if step.byteRange != "" {
			body, code = body[:3], http.StatusPartialContent
		}
		length := len(body)
		if step.method == "HEAD" {
			body = ""
		}
		if rec.Code != code || rec.Header().Get(proxyResponseCacheHeader) != step.cache || rec.Body.String() != body || rec.Header().Get("Content-Length") != strconv.Itoa(length) || rec.Header().Get("Content-Encoding") != "gzip" || len(openFilesIn(t, dir)) != 0 {
			t.Fatalf("%+v: status=%d headers=%v length=%d", step, rec.Code, rec.Header(), rec.Body.Len())
		}
	}
}

func TestProxyResponseCacheMemorySharesImmutableBody(t *testing.T) {
	s, err := newProxyResponseCacheStore(responseCacheConfig{Enabled: true, StoreDir: t.TempDir(), MemoryEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/static/page", nil)
	key := proxyResponseCacheKey(req, nil)
	storeProxyResponseForTest(t, s, req, "entry")
	data := []byte("entry")
	s.mu.Lock()
	s.storeMemoryLocked(key, data, time.Now())
	s.mu.Unlock()
	if &s.memEntries[key].Body[0] != &data[0] {
		t.Fatal("memory insertion copied the body")
	}
	hit, ok := s.Load(key, req)
	if !ok || !hit.MemoryHit {
		t.Fatal("memory miss")
	}
	defer hit.Body.Close()
	storeProxyResponseForTest(t, s, req, "second")
	if got, err := io.ReadAll(hit.Body); err != nil || string(got) != "entry" {
		t.Fatalf("body=%q err=%v", got, err)
	}
}

func TestProxyResponseCacheStoreChecksFileBeforeMemoryInsert(t *testing.T) {
	s, err := newProxyResponseCacheStore(responseCacheConfig{Enabled: true, StoreDir: t.TempDir(), MemoryEnabled: true, MemoryMaxBytes: 5})
	if err != nil {
		t.Fatal(err)
	}
	f, path, err := s.NewTempBodyFile()
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteString("abc")
	if closeErr := f.Close(); err != nil || closeErr != nil {
		t.Fatalf("write=%v close=%v", err, closeErr)
	}
	if err := s.Store("entry", "", 60, http.StatusOK, http.Header{}, path, 5); err != nil {
		t.Fatal(err)
	}
	if s.Snapshot().MemoryEntryCount != 0 {
		t.Fatal("stored a short body in memory")
	}
}

func TestServeProxyWithCacheClientClosesAtLastByte(t *testing.T) {
	for _, tc := range []struct {
		name, length string
		readErr      error
		want         int
	}{
		{"complete", "5", nil, 1}, {"padded", "005", nil, 1}, {"short", "6", nil, 0}, {"unknown", "", nil, 0}, {"aborted", "5", io.ErrUnexpectedEOF, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := initProxyResponseCacheTransportForTest(t, testRoundTripperFunc(func(r *http.Request) (*http.Response, error) {
				h := make(http.Header)
				if tc.length != "" {
					h.Set("Content-Length", tc.length)
				}
				var body io.Reader = strings.NewReader("hello")
				if tc.readErr != nil {
					body = io.MultiReader(body, iotest.ErrReader(tc.readErr))
				}
				return &http.Response{Request: r, StatusCode: http.StatusOK, Header: h, ContentLength: -1, Body: io.NopCloser(body)}, nil
			}))
			req := httptest.NewRequest(http.MethodGet, "/static/page", nil)
			ctx, cancel := context.WithCancel(req.Context())
			defer cancel()
			w := &cacheReplayWriter{ResponseRecorder: httptest.NewRecorder(), afterWrite: cancel}
			ServeProxyWithCacheHTTP(w, req.WithContext(ctx))
			if got := currentResponseCacheRuntime().store.Snapshot().EntryCount; got != tc.want || w.Body.String() != "hello" || ctx.Err() == nil {
				t.Fatalf("entries=%d body=%q err=%v", got, w.Body.String(), ctx.Err())
			}
			requireNoCacheTempBodies(t, dir)
		})
	}
}

func TestProxyResponseCacheConcurrentDiskHitsShareMemoryFill(t *testing.T) {
	cfg := responseCacheConfig{Enabled: true, StoreDir: t.TempDir(), MemoryEnabled: true, MemoryMaxBytes: 4}
	store, err := newProxyResponseCacheStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/static/page", nil)
	key := proxyResponseCacheKey(req, nil)
	storeProxyResponseForTest(t, store, req, "disk")
	if err := store.Reconfigure(cfg); err != nil {
		t.Fatal(err)
	}
	before := store.Snapshot().MemoryStores
	hits := make([]proxyResponseCacheLoadResult, 2)
	for i := range hits {
		hit, ok := store.Load(key, req)
		if !ok || hit.MemoryHit {
			t.Fatal("expected disk hit")
		}
		hits[i] = hit
	}
	for _, hit := range hits {
		w := httptest.NewRecorder()
		serveProxyCachedResponse(w, req, hit)
		if w.Body.String() != "disk" {
			t.Fatalf("body=%q", w.Body.String())
		}
	}
	if added := store.Snapshot().MemoryStores - before; added != 1 || len(openFilesIn(t, store.dir)) != 0 {
		t.Fatalf("memory stores=%d open files=%v", added, openFilesIn(t, store.dir))
	}
}

func TestProxyResponseCacheReloadDropsShortFile(t *testing.T) {
	cfg := responseCacheConfig{Enabled: true, StoreDir: t.TempDir()}
	store, err := newProxyResponseCacheStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/static/page", nil)
	storeProxyResponseForTest(t, store, req, "disk")
	if err := os.Truncate(store.entries[proxyResponseCacheKey(req, nil)].BodyPath, 1); err != nil {
		t.Fatal(err)
	}
	if err := store.Reconfigure(cfg); err != nil {
		t.Fatal(err)
	}
	if store.Snapshot().EntryCount != 0 || cacheFilesForTest(t, store.dir) != 0 {
		t.Fatal("short file left in cache")
	}
}
