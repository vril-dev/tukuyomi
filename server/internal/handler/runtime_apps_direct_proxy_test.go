package handler

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"tukuyomi/internal/adminauth"
	"tukuyomi/internal/cacheconf"
	"tukuyomi/internal/config"
	"tukuyomi/internal/waf"
)

func TestWriteDirectProxyResponsePreservesContextRequestID(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://docs.example.com/index.php", nil)
	req = req.WithContext(context.WithValue(req.Context(), ctxKeyReqID, "req-direct-context"))
	rec := httptest.NewRecorder()
	rec.Header().Set("X-Request-ID", "req-writer")
	resp := &http.Response{
		StatusCode: http.StatusOK,
		Header: http.Header{
			"Content-Type": []string{"text/plain"},
			"X-Request-ID": []string{"req-upstream"},
		},
		Body:    io.NopCloser(strings.NewReader("ok")),
		Request: req,
	}

	if err := writeDirectProxyResponse(rec, req, resp); err != nil {
		t.Fatalf("writeDirectProxyResponse: %v", err)
	}
	if got := rec.Header().Get("X-Request-ID"); got != "req-direct-context" {
		t.Fatalf("X-Request-ID=%q want req-direct-context", got)
	}
	if got := rec.Body.String(); got != "ok" {
		t.Fatalf("body=%q want ok", got)
	}
}

func TestBuildDirectVhostResponseProxiesPSGI(t *testing.T) {
	docroot := t.TempDir()
	if err := os.WriteFile(filepath.Join(docroot, "static.txt"), []byte("static"), 0o644); err != nil {
		t.Fatalf("write static: %v", err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mt.cgi" || r.URL.RawQuery != "q=1" {
			http.Error(w, fmt.Sprintf("path=%q query=%q", r.URL.Path, r.URL.RawQuery), http.StatusBadGateway)
			return
		}
		if got := r.Header.Get("Proxy"); got != "" {
			http.Error(w, fmt.Sprintf("Proxy header forwarded: %q", got), http.StatusBadGateway)
			return
		}
		w.Header().Set("X-Upstream-Host", r.Host)
		_, _ = w.Write([]byte("psgi ok"))
	}))
	t.Cleanup(upstream.Close)
	_, portText, err := net.SplitHostPort(strings.TrimPrefix(upstream.URL, "http://"))
	if err != nil {
		t.Fatalf("split host port: %v", err)
	}
	var port int
	if _, err := fmt.Sscanf(portText, "%d", &port); err != nil {
		t.Fatalf("parse port: %v", err)
	}

	vhost := normalizeVhostConfigFile(VhostConfigFile{Vhosts: []VhostConfig{{
		Name:         "mt-site",
		Mode:         "psgi",
		Hostname:     "127.0.0.1",
		ListenPort:   port,
		DocumentRoot: docroot,
		RuntimeID:    "perl538",
		AppRoot:      docroot,
		PSGIFile:     "mt.psgi",
		TryFiles:     []string{"$uri", "$uri/", "@psgi"},
	}}}).Vhosts[0]
	req := httptest.NewRequest(http.MethodGet, "http://mt.example.test/mt.cgi?q=1", nil)
	req.Header.Set("Proxy", "http://attacker.invalid")
	decision := proxyRouteDecision{
		Target:         mustURL("psgi://127.0.0.1:" + portText),
		RewrittenPath:  "/mt.cgi",
		RewrittenQuery: "q=1",
	}
	resp, err := buildDirectVhostResponse(req, decision, vhost)
	if err != nil {
		t.Fatalf("buildDirectVhostResponse: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if string(body) != "psgi ok" {
		t.Fatalf("body=%q", body)
	}
}

func TestWriteDirectProxyResponseFallsBackToInboundRequestID(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "http://docs.example.com/index.php", nil)
	req.Header.Set("X-Request-ID", "req-inbound")
	rec := httptest.NewRecorder()
	resp := &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"text/plain"}},
		Body:       io.NopCloser(strings.NewReader("ok")),
		Request:    req,
	}

	if err := writeDirectProxyResponse(rec, req, resp); err != nil {
		t.Fatalf("writeDirectProxyResponse: %v", err)
	}
	if got := rec.Header().Get("X-Request-ID"); got != "req-inbound" {
		t.Fatalf("X-Request-ID=%q want req-inbound", got)
	}
}

func TestServeProxyServesStaticVhostAssets(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()

	tmp := t.TempDir()
	docroot := filepath.Join(tmp, "static")
	if err := os.MkdirAll(docroot, 0o755); err != nil {
		t.Fatalf("MkdirAll(docroot): %v", err)
	}
	if err := os.WriteFile(filepath.Join(docroot, "index.html"), []byte("static-index\n"), 0o644); err != nil {
		t.Fatalf("WriteFile(index): %v", err)
	}
	if err := os.WriteFile(filepath.Join(docroot, "app.js"), []byte("console.log('ok');\n"), 0o644); err != nil {
		t.Fatalf("WriteFile(app.js): %v", err)
	}

	inventoryPath := filepath.Join(tmp, "inventory.json")
	vhostPath := filepath.Join(tmp, "vhosts.json")
	proxyPath := filepath.Join(tmp, "proxy.json")
	if err := os.WriteFile(inventoryPath, []byte(defaultPHPRuntimeInventoryRaw), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	vhosts := `{
  "vhosts": [
    {
      "name": "docs",
      "mode": "static",
      "hostname": "127.0.0.1",
      "listen_port": 9401,
      "document_root": "` + filepath.ToSlash(docroot) + `",
      "generated_target": "docs-static",
      "linked_upstream_name": "docs"
    }
  ]
}`
	if err := os.WriteFile(vhostPath, []byte(vhosts), 0o600); err != nil {
		t.Fatalf("write vhosts: %v", err)
	}
	proxyRaw := `{
  "upstreams": [
    { "name": "docs", "url": "static://docs-static", "weight": 1, "enabled": true }
  ],
  "default_route": {
    "action": {
      "upstream": "docs"
    }
  }
}`
	if err := os.WriteFile(proxyPath, []byte(proxyRaw), 0o600); err != nil {
		t.Fatalf("write proxy: %v", err)
	}
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}
	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}
	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://docs.example.com/app.js", nil)
	decision, err := resolveProxyRouteDecision(req, currentProxyConfig(), proxyRuntimeHealth())
	if err != nil {
		t.Fatalf("resolveProxyRouteDecision: %v", err)
	}
	req = req.WithContext(withProxyRouteDecision(req.Context(), decision))
	rec := httptest.NewRecorder()
	ServeProxy(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "console.log('ok');") {
		t.Fatalf("unexpected body=%q", rec.Body.String())
	}
}

func TestServeProxyWithCacheCachesStaticVhostAssets(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()

	tmp := t.TempDir()
	docroot := filepath.Join(tmp, "static")
	if err := os.MkdirAll(docroot, 0o755); err != nil {
		t.Fatalf("MkdirAll(docroot): %v", err)
	}
	if err := os.WriteFile(filepath.Join(docroot, "test.html"), []byte("static cache body\n"), 0o644); err != nil {
		t.Fatalf("WriteFile(test.html): %v", err)
	}

	inventoryPath := filepath.Join(tmp, "inventory.json")
	vhostPath := filepath.Join(tmp, "vhosts.json")
	proxyPath := filepath.Join(tmp, "proxy.json")
	if err := os.WriteFile(inventoryPath, []byte(defaultPHPRuntimeInventoryRaw), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	vhosts := `{
  "vhosts": [
    {
      "name": "docs",
      "mode": "static",
      "hostname": "127.0.0.1",
      "listen_port": 9401,
      "document_root": "` + filepath.ToSlash(docroot) + `",
      "generated_target": "docs-static",
      "linked_upstream_name": "docs"
    }
  ]
}`
	if err := os.WriteFile(vhostPath, []byte(vhosts), 0o600); err != nil {
		t.Fatalf("write vhosts: %v", err)
	}
	proxyRaw := `{
  "upstreams": [
    { "name": "docs", "url": "static://docs-static", "weight": 1, "enabled": true }
  ],
  "default_route": {
    "action": {
      "upstream": "docs"
    }
  }
}`
	if err := os.WriteFile(proxyPath, []byte(proxyRaw), 0o600); err != nil {
		t.Fatalf("write proxy: %v", err)
	}
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}
	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}
	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	cacheStorePath := filepath.Join(t.TempDir(), "cache-store.json")
	cacheStoreDir := t.TempDir()
	if err := os.WriteFile(cacheStorePath, []byte(`{"enabled":true,"store_dir":`+strconv.Quote(cacheStoreDir)+`,"max_bytes":1048576}`), 0o600); err != nil {
		t.Fatalf("write cache store: %v", err)
	}
	if err := InitResponseCacheRuntime(cacheStorePath); err != nil {
		t.Fatalf("InitResponseCacheRuntime: %v", err)
	}
	previousRules := cacheconf.Get()
	t.Cleanup(func() {
		if previousRules != nil {
			cacheconf.Set(previousRules)
			return
		}
		emptyRules, _ := cacheconf.LoadFromString("")
		cacheconf.Set(emptyRules)
	})
	rules, err := cacheconf.LoadFromString(`ALLOW prefix=/test.html methods=GET,HEAD ttl=600 vary=Accept-Encoding`)
	if err != nil {
		t.Fatalf("load cache rules: %v", err)
	}
	cacheconf.Set(rules)

	for i, want := range []string{"MISS", "HIT"} {
		req := httptest.NewRequest(http.MethodGet, "http://docs.example.com/test.html", nil)
		req.AddCookie(&http.Cookie{Name: adminauth.SessionCookieName, Value: "admin-session"})
		req.AddCookie(&http.Cookie{Name: adminauth.CSRFCookieName, Value: "admin-csrf"})
		decision, err := resolveProxyRouteDecision(req, currentProxyConfig(), proxyRuntimeHealth())
		if err != nil {
			t.Fatalf("resolveProxyRouteDecision %d: %v", i+1, err)
		}
		req = req.WithContext(withProxyRouteDecision(req.Context(), decision))
		rec := httptest.NewRecorder()
		ServeProxyWithCacheHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("request %d status=%d body=%s", i+1, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get(proxyResponseCacheHeader); got != want {
			t.Fatalf("request %d %s=%q want=%q headers=%v", i+1, proxyResponseCacheHeader, got, want, rec.Header())
		}
	}
	_, _, _, stats := ResponseCacheSnapshot()
	if stats.Stores != 1 || stats.EntryCount != 1 || stats.Hits != 1 || stats.Misses != 1 {
		t.Fatalf("cache stats stores=%d entries=%d hits=%d misses=%d", stats.Stores, stats.EntryCount, stats.Hits, stats.Misses)
	}
}

func TestServeProxyServesStaticVhostAssetsViaExplicitUpstream(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()

	tmp := t.TempDir()
	docroot := filepath.Join(tmp, "static")
	if err := os.MkdirAll(docroot, 0o755); err != nil {
		t.Fatalf("MkdirAll(docroot): %v", err)
	}
	if err := os.WriteFile(filepath.Join(docroot, "app.js"), []byte("console.log('linked');\n"), 0o644); err != nil {
		t.Fatalf("WriteFile(app.js): %v", err)
	}

	inventoryPath := filepath.Join(tmp, "inventory.json")
	vhostPath := filepath.Join(tmp, "vhosts.json")
	proxyPath := filepath.Join(tmp, "proxy.json")
	if err := os.WriteFile(inventoryPath, []byte(defaultPHPRuntimeInventoryRaw), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	vhosts := `{
  "vhosts": [
    {
      "name": "docs",
      "mode": "static",
      "hostname": "127.0.0.1",
      "listen_port": 9401,
      "document_root": "` + filepath.ToSlash(docroot) + `",
      "generated_target": "docs-static",
      "linked_upstream_name": "docs"
    }
  ]
}`
	if err := os.WriteFile(vhostPath, []byte(vhosts), 0o600); err != nil {
		t.Fatalf("write vhosts: %v", err)
	}
	proxyRaw := `{
  "upstreams": [
    { "name": "docs", "url": "static://docs-static", "weight": 1, "enabled": true }
  ],
  "backend_pools": [
    {
      "name": "docs-pool",
      "members": ["docs"]
    }
  ],
  "default_route": {
    "action": {
      "backend_pool": "docs-pool"
    }
  }
}`
	if err := os.WriteFile(proxyPath, []byte(proxyRaw), 0o600); err != nil {
		t.Fatalf("write proxy: %v", err)
	}
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}
	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}
	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://docs.example.com/app.js", nil)
	decision, err := resolveProxyRouteDecision(req, currentProxyConfig(), proxyRuntimeHealth())
	if err != nil {
		t.Fatalf("resolveProxyRouteDecision: %v", err)
	}
	req = req.WithContext(withProxyRouteDecision(req.Context(), decision))
	rec := httptest.NewRecorder()
	ServeProxy(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if decision.SelectedUpstream != "docs" {
		t.Fatalf("selected_upstream=%q want=%q", decision.SelectedUpstream, "docs")
	}
	if !strings.Contains(rec.Body.String(), "console.log('linked');") {
		t.Fatalf("unexpected body=%q", rec.Body.String())
	}
}

func TestServeProxyStreamsLargeStaticVhostAssets(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()

	tmp := t.TempDir()
	docroot := filepath.Join(tmp, "static")
	if err := os.MkdirAll(docroot, 0o755); err != nil {
		t.Fatalf("MkdirAll(docroot): %v", err)
	}
	largeBody := bytes.Repeat([]byte("a"), 2*1024*1024)
	if err := os.WriteFile(filepath.Join(docroot, "large.txt"), largeBody, 0o644); err != nil {
		t.Fatalf("WriteFile(large.txt): %v", err)
	}

	inventoryPath := filepath.Join(tmp, "inventory.json")
	vhostPath := filepath.Join(tmp, "vhosts.json")
	proxyPath := filepath.Join(tmp, "proxy.json")
	if err := os.WriteFile(inventoryPath, []byte(defaultPHPRuntimeInventoryRaw), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	vhosts := `{
  "vhosts": [
    {
      "name": "docs",
      "mode": "static",
      "hostname": "127.0.0.1",
      "listen_port": 9401,
      "document_root": "` + filepath.ToSlash(docroot) + `",
      "generated_target": "docs-static",
      "linked_upstream_name": "docs"
    }
  ]
}`
	if err := os.WriteFile(vhostPath, []byte(vhosts), 0o600); err != nil {
		t.Fatalf("write vhosts: %v", err)
	}
	proxyRaw := `{
  "upstreams": [
    { "name": "docs", "url": "static://docs-static", "weight": 1, "enabled": true }
  ],
  "default_route": {
    "action": {
      "upstream": "docs"
    }
  }
}`
	if err := os.WriteFile(proxyPath, []byte(proxyRaw), 0o600); err != nil {
		t.Fatalf("write proxy: %v", err)
	}
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}
	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}
	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://docs.example.com/large.txt", nil)
	decision, err := resolveProxyRouteDecision(req, currentProxyConfig(), proxyRuntimeHealth())
	if err != nil {
		t.Fatalf("resolveProxyRouteDecision: %v", err)
	}
	req = req.WithContext(withProxyRouteDecision(req.Context(), decision))
	rec := httptest.NewRecorder()
	ServeProxy(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body-prefix=%q", rec.Code, rec.Body.String()[:min(128, rec.Body.Len())])
	}
	if rec.Body.Len() != len(largeBody) {
		t.Fatalf("body len=%d want=%d", rec.Body.Len(), len(largeBody))
	}
	if got := rec.Header().Get("Content-Length"); got != strconv.Itoa(len(largeBody)) {
		t.Fatalf("content-length=%q want=%d", got, len(largeBody))
	}
}

func TestServeProxyStaticVhostReturnsValidatorsAndNotModified(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()

	tmp := t.TempDir()
	docroot := filepath.Join(tmp, "static")
	if err := os.MkdirAll(docroot, 0o755); err != nil {
		t.Fatalf("MkdirAll(docroot): %v", err)
	}
	filePath := filepath.Join(docroot, "app.js")
	if err := os.WriteFile(filePath, []byte("console.log('ok');\n"), 0o644); err != nil {
		t.Fatalf("WriteFile(app.js): %v", err)
	}
	modTime := time.Date(2026, 4, 16, 12, 34, 56, 0, time.UTC)
	if err := os.Chtimes(filePath, modTime, modTime); err != nil {
		t.Fatalf("Chtimes(app.js): %v", err)
	}

	inventoryPath := filepath.Join(tmp, "inventory.json")
	vhostPath := filepath.Join(tmp, "vhosts.json")
	proxyPath := filepath.Join(tmp, "proxy.json")
	if err := os.WriteFile(inventoryPath, []byte(defaultPHPRuntimeInventoryRaw), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	vhosts := `{
  "vhosts": [
    {
      "name": "docs",
      "mode": "static",
      "hostname": "127.0.0.1",
      "listen_port": 9401,
      "document_root": "` + filepath.ToSlash(docroot) + `",
      "generated_target": "docs-static",
      "linked_upstream_name": "docs"
    }
  ]
}`
	if err := os.WriteFile(vhostPath, []byte(vhosts), 0o600); err != nil {
		t.Fatalf("write vhosts: %v", err)
	}
	proxyRaw := `{
  "upstreams": [
    { "name": "docs", "url": "static://docs-static", "weight": 1, "enabled": true }
  ],
  "default_route": {
    "action": {
      "upstream": "docs"
    }
  }
}`
	if err := os.WriteFile(proxyPath, []byte(proxyRaw), 0o600); err != nil {
		t.Fatalf("write proxy: %v", err)
	}
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}
	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}
	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://docs.example.com/app.js", nil)
	decision, err := resolveProxyRouteDecision(req, currentProxyConfig(), proxyRuntimeHealth())
	if err != nil {
		t.Fatalf("resolveProxyRouteDecision: %v", err)
	}
	req = req.WithContext(withProxyRouteDecision(req.Context(), decision))
	rec := httptest.NewRecorder()
	ServeProxy(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	etag := rec.Header().Get("ETag")
	lastModified := rec.Header().Get("Last-Modified")
	if etag == "" {
		t.Fatal("missing ETag")
	}
	if lastModified == "" {
		t.Fatal("missing Last-Modified")
	}
	if got := rec.Header().Get("Cache-Control"); got != "public, max-age=0, must-revalidate" {
		t.Fatalf("cache-control=%q", got)
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("x-content-type-options=%q", got)
	}

	notModifiedReq := httptest.NewRequest(http.MethodGet, "http://docs.example.com/app.js", nil)
	notModifiedReq.Header.Set("If-None-Match", etag)
	notModifiedDecision, err := resolveProxyRouteDecision(notModifiedReq, currentProxyConfig(), proxyRuntimeHealth())
	if err != nil {
		t.Fatalf("resolveProxyRouteDecision(not-modified): %v", err)
	}
	notModifiedReq = notModifiedReq.WithContext(withProxyRouteDecision(notModifiedReq.Context(), notModifiedDecision))
	notModifiedRec := httptest.NewRecorder()
	ServeProxy(notModifiedRec, notModifiedReq)
	if notModifiedRec.Code != http.StatusNotModified {
		t.Fatalf("if-none-match status=%d body=%q", notModifiedRec.Code, notModifiedRec.Body.String())
	}

	ifModifiedReq := httptest.NewRequest(http.MethodGet, "http://docs.example.com/app.js", nil)
	ifModifiedReq.Header.Set("If-Modified-Since", lastModified)
	ifModifiedDecision, err := resolveProxyRouteDecision(ifModifiedReq, currentProxyConfig(), proxyRuntimeHealth())
	if err != nil {
		t.Fatalf("resolveProxyRouteDecision(if-modified-since): %v", err)
	}
	ifModifiedReq = ifModifiedReq.WithContext(withProxyRouteDecision(ifModifiedReq.Context(), ifModifiedDecision))
	ifModifiedRec := httptest.NewRecorder()
	ServeProxy(ifModifiedRec, ifModifiedReq)
	if ifModifiedRec.Code != http.StatusNotModified {
		t.Fatalf("if-modified-since status=%d body=%q", ifModifiedRec.Code, ifModifiedRec.Body.String())
	}
}

func TestServeProxyStaticVhostBlocksSymlinkEscape(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()

	tmp := t.TempDir()
	docroot := filepath.Join(tmp, "static")
	if err := os.MkdirAll(docroot, 0o755); err != nil {
		t.Fatalf("MkdirAll(docroot): %v", err)
	}
	secretPath := filepath.Join(tmp, "secret.txt")
	if err := os.WriteFile(secretPath, []byte("do-not-serve\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(secret): %v", err)
	}
	linkPath := filepath.Join(docroot, "secret.txt")
	if err := os.Symlink(secretPath, linkPath); err != nil {
		if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.ENOTSUP) {
			t.Skipf("symlink unsupported: %v", err)
		}
		t.Fatalf("Symlink(secret): %v", err)
	}

	inventoryPath := filepath.Join(tmp, "inventory.json")
	vhostPath := filepath.Join(tmp, "vhosts.json")
	proxyPath := filepath.Join(tmp, "proxy.json")
	if err := os.WriteFile(inventoryPath, []byte(defaultPHPRuntimeInventoryRaw), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	vhosts := `{
  "vhosts": [
    {
      "name": "docs",
      "mode": "static",
      "hostname": "127.0.0.1",
      "listen_port": 9401,
      "document_root": "` + filepath.ToSlash(docroot) + `",
      "generated_target": "docs-static",
      "linked_upstream_name": "docs"
    }
  ]
}`
	if err := os.WriteFile(vhostPath, []byte(vhosts), 0o600); err != nil {
		t.Fatalf("write vhosts: %v", err)
	}
	proxyRaw := `{
  "upstreams": [
    { "name": "docs", "url": "static://docs-static", "weight": 1, "enabled": true }
  ],
  "default_route": {
    "action": {
      "upstream": "docs"
    }
  }
}`
	if err := os.WriteFile(proxyPath, []byte(proxyRaw), 0o600); err != nil {
		t.Fatalf("write proxy: %v", err)
	}
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}
	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}
	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://docs.example.com/secret.txt", nil)
	decision, err := resolveProxyRouteDecision(req, currentProxyConfig(), proxyRuntimeHealth())
	if err != nil {
		t.Fatalf("resolveProxyRouteDecision: %v", err)
	}
	req = req.WithContext(withProxyRouteDecision(req.Context(), decision))
	rec := httptest.NewRecorder()
	ServeProxy(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d body=%q", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "do-not-serve") {
		t.Fatalf("symlink escape leaked body=%q", rec.Body.String())
	}
}

// The application owns the document root and can change it between the check of
// a path and the open.
func TestStaticVhostResponseChecksOpenedFile(t *testing.T) {
	for _, tc := range []struct {
		name    string
		replace func(dir, file, outside string) error
		ok      bool
	}{
		{"unchanged", func(string, string, string) error { return nil }, true},
		{"removed", func(_, file, _ string) error { return os.Rename(file, file+".old") }, false},
		{"file becomes a link", func(_, file, outside string) error {
			return errors.Join(os.Remove(file), os.Symlink(filepath.Join(outside, "page.txt"), file))
		}, false},
		{"directory becomes a link", func(dir, _, outside string) error {
			return errors.Join(os.Rename(dir, dir+".old"), os.Symlink(outside, dir))
		}, false},
		{"file becomes a FIFO", func(_, file, _ string) error {
			return errors.Join(os.Remove(file), syscall.Mkfifo(file, 0o600))
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmp, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			docroot, outside := filepath.Join(tmp, "docroot"), filepath.Join(tmp, "outside")
			dir := filepath.Join(docroot, "docs")
			file := filepath.Join(dir, "page.txt")
			if err := errors.Join(
				os.MkdirAll(dir, 0o755), os.MkdirAll(outside, 0o755),
				os.WriteFile(file, []byte("page"), 0o600), os.WriteFile(filepath.Join(outside, "page.txt"), []byte("private"), 0o600),
			); err != nil {
				t.Fatal(err)
			}
			resolvedPath, _, err := resolveVhostFilesystemPath(docroot, "/docs/page.txt")
			if err != nil {
				t.Fatal(err)
			}
			if err := tc.replace(dir, file, outside); err != nil {
				t.Fatal(err)
			}
			for _, rangeHeader := range []string{"", "bytes=1-2"} {
				req := httptest.NewRequest(http.MethodGet, "/docs/page.txt", nil)
				if rangeHeader != "" {
					req.Header.Set("Range", rangeHeader)
				}
				resp, err := buildStaticVhostResponse(req, vhostResolvedRequest{FilePath: resolvedPath})
				if (err == nil) != tc.ok {
					t.Fatalf("Range=%q: err=%v, want ok=%t", rangeHeader, err, tc.ok)
				}
				if err == nil {
					want := map[string]string{"": "page", "bytes=1-2": "ag"}[rangeHeader]
					if body, err := io.ReadAll(resp.Body); err != nil || string(body) != want {
						t.Fatalf("Range=%q: body=%q err=%v", rangeHeader, body, err)
					}
					_ = resp.Body.Close()
				}
			}
		})
	}
}

func TestServeProxyStaticVhostBlocksHiddenPathsByDefault(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()

	tmp := t.TempDir()
	docroot := filepath.Join(tmp, "static")
	if err := os.MkdirAll(docroot, 0o755); err != nil {
		t.Fatalf("MkdirAll(docroot): %v", err)
	}
	if err := os.WriteFile(filepath.Join(docroot, ".env"), []byte("APP_KEY=secret\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(.env): %v", err)
	}
	if err := os.MkdirAll(filepath.Join(docroot, ".git"), 0o755); err != nil {
		t.Fatalf("MkdirAll(.git): %v", err)
	}
	if err := os.WriteFile(filepath.Join(docroot, ".git", "config"), []byte("[core]\n"), 0o600); err != nil {
		t.Fatalf("WriteFile(.git/config): %v", err)
	}

	inventoryPath := filepath.Join(tmp, "inventory.json")
	vhostPath := filepath.Join(tmp, "vhosts.json")
	proxyPath := filepath.Join(tmp, "proxy.json")
	if err := os.WriteFile(inventoryPath, []byte(defaultPHPRuntimeInventoryRaw), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	vhosts := `{
  "vhosts": [
    {
      "name": "docs",
      "mode": "static",
      "hostname": "127.0.0.1",
      "listen_port": 9401,
      "document_root": "` + filepath.ToSlash(docroot) + `",
      "generated_target": "docs-static",
      "linked_upstream_name": "docs"
    }
  ]
}`
	if err := os.WriteFile(vhostPath, []byte(vhosts), 0o600); err != nil {
		t.Fatalf("write vhosts: %v", err)
	}
	proxyRaw := `{
  "upstreams": [
    { "name": "docs", "url": "static://docs-static", "weight": 1, "enabled": true }
  ],
  "default_route": {
    "action": {
      "upstream": "docs"
    }
  }
}`
	if err := os.WriteFile(proxyPath, []byte(proxyRaw), 0o600); err != nil {
		t.Fatalf("write proxy: %v", err)
	}
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}
	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}
	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	for _, requestPath := range []string{"/.env", "/%2eenv", "/.%65nv", "/.git/config", "/%2egit/config", "/safe/%2e%2e/.env"} {
		req := httptest.NewRequest(http.MethodGet, "http://docs.example.com"+requestPath, nil)
		decision, err := resolveProxyRouteDecision(req, currentProxyConfig(), proxyRuntimeHealth())
		if err != nil {
			t.Fatalf("resolveProxyRouteDecision(%s): %v", requestPath, err)
		}
		req = req.WithContext(withProxyRouteDecision(req.Context(), decision))
		rec := httptest.NewRecorder()
		ServeProxy(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("path=%s status=%d body=%q", requestPath, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "APP_KEY=secret") || strings.Contains(rec.Body.String(), "[core]") {
			t.Fatalf("path=%s leaked body=%q", requestPath, rec.Body.String())
		}
	}
}

func TestServeProxyPSGIDoesNotFallbackForHiddenPath(t *testing.T) {
	tmp := t.TempDir()
	docroot := filepath.Join(tmp, "static")
	if err := os.MkdirAll(docroot, 0o755); err != nil {
		t.Fatalf("MkdirAll(docroot): %v", err)
	}
	var hits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("psgi fallback reached"))
	}))
	defer server.Close()
	target, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("Parse(server.URL): %v", err)
	}
	port, err := strconv.Atoi(target.Port())
	if err != nil {
		t.Fatalf("Atoi(port): %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://app.example.com/%2eenv", nil)
	resp, err := buildDirectVhostResponse(req, proxyRouteDecision{
		Target:        &url.URL{Scheme: "psgi", Host: target.Host},
		RewrittenPath: req.URL.Path,
	}, VhostConfig{
		Name:                "psgi-app",
		Mode:                "psgi",
		Hostname:            target.Hostname(),
		ListenPort:          port,
		DocumentRoot:        docroot,
		TryFiles:            []string{"$uri", "$uri/", "@psgi"},
		MaxRequestBodyBytes: defaultVhostMaxRequestBodyBytes,
	})
	if err != nil {
		t.Fatalf("buildDirectVhostResponse: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d body=%q", resp.StatusCode, body)
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("psgi fallback hits=%d want 0", got)
	}
}

func TestServeProxyPSGIDoesNotFallbackWithoutTryFiles(t *testing.T) {
	tmp := t.TempDir()
	docroot := filepath.Join(tmp, "static")
	if err := os.MkdirAll(docroot, 0o755); err != nil {
		t.Fatalf("MkdirAll(docroot): %v", err)
	}
	var hits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("psgi fallback reached"))
	}))
	defer server.Close()
	target, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("Parse(server.URL): %v", err)
	}
	port, err := strconv.Atoi(target.Port())
	if err != nil {
		t.Fatalf("Atoi(port): %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://app.example.com/favicon.ico", nil)
	resp, err := buildDirectVhostResponse(req, proxyRouteDecision{
		Target:        &url.URL{Scheme: "psgi", Host: target.Host},
		RewrittenPath: req.URL.Path,
	}, VhostConfig{
		Name:                "psgi-app",
		Mode:                "psgi",
		Hostname:            target.Hostname(),
		ListenPort:          port,
		DocumentRoot:        docroot,
		MaxRequestBodyBytes: defaultVhostMaxRequestBodyBytes,
	})
	if err != nil {
		t.Fatalf("buildDirectVhostResponse: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d want=%d body=%q", resp.StatusCode, http.StatusNotFound, body)
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("psgi fallback hits=%d want 0", got)
	}
}

func TestServeProxyStaticVhostAllowsWellKnownPaths(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()

	tmp := t.TempDir()
	docroot := filepath.Join(tmp, "static")
	wellKnownDir := filepath.Join(docroot, ".well-known", "acme-challenge")
	if err := os.MkdirAll(wellKnownDir, 0o755); err != nil {
		t.Fatalf("MkdirAll(.well-known): %v", err)
	}
	if err := os.WriteFile(filepath.Join(wellKnownDir, "token"), []byte("challenge-ok\n"), 0o644); err != nil {
		t.Fatalf("WriteFile(token): %v", err)
	}

	inventoryPath := filepath.Join(tmp, "inventory.json")
	vhostPath := filepath.Join(tmp, "vhosts.json")
	proxyPath := filepath.Join(tmp, "proxy.json")
	if err := os.WriteFile(inventoryPath, []byte(defaultPHPRuntimeInventoryRaw), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	vhosts := `{
  "vhosts": [
    {
      "name": "docs",
      "mode": "static",
      "hostname": "127.0.0.1",
      "listen_port": 9401,
      "document_root": "` + filepath.ToSlash(docroot) + `",
      "generated_target": "docs-static",
      "linked_upstream_name": "docs"
    }
  ]
}`
	if err := os.WriteFile(vhostPath, []byte(vhosts), 0o600); err != nil {
		t.Fatalf("write vhosts: %v", err)
	}
	proxyRaw := `{
  "upstreams": [
    { "name": "docs", "url": "static://docs-static", "weight": 1, "enabled": true }
  ],
  "default_route": {
    "action": {
      "upstream": "docs"
    }
  }
}`
	if err := os.WriteFile(proxyPath, []byte(proxyRaw), 0o600); err != nil {
		t.Fatalf("write proxy: %v", err)
	}
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}
	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}
	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://docs.example.com/.well-known/acme-challenge/token", nil)
	decision, err := resolveProxyRouteDecision(req, currentProxyConfig(), proxyRuntimeHealth())
	if err != nil {
		t.Fatalf("resolveProxyRouteDecision: %v", err)
	}
	req = req.WithContext(withProxyRouteDecision(req.Context(), decision))
	rec := httptest.NewRecorder()
	ServeProxy(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "challenge-ok") {
		t.Fatalf("unexpected body=%q", rec.Body.String())
	}
}

func TestConfiguredUpstreamDoesNotBecomeImplicitVhostTarget(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()

	tmp := t.TempDir()
	docroot := filepath.Join(tmp, "static")
	if err := os.MkdirAll(docroot, 0o755); err != nil {
		t.Fatalf("MkdirAll(docroot): %v", err)
	}
	if err := os.WriteFile(filepath.Join(docroot, "index.html"), []byte("static-index\n"), 0o644); err != nil {
		t.Fatalf("WriteFile(index): %v", err)
	}

	inventoryPath := filepath.Join(tmp, "inventory.json")
	vhostPath := filepath.Join(tmp, "vhosts.json")
	proxyPath := filepath.Join(tmp, "proxy.json")
	if err := os.WriteFile(inventoryPath, []byte(defaultPHPRuntimeInventoryRaw), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	vhosts := `{
  "vhosts": [
    {
      "name": "docs",
      "mode": "static",
      "hostname": "127.0.0.1",
      "listen_port": 9401,
      "document_root": "` + filepath.ToSlash(docroot) + `",
      "generated_target": "docs-static",
      "linked_upstream_name": "docs"
    }
  ]
}`
	if err := os.WriteFile(vhostPath, []byte(vhosts), 0o600); err != nil {
		t.Fatalf("write vhosts: %v", err)
	}
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("primary-upstream\n"))
	}))
	defer primary.Close()

	proxyRaw := `{
  "upstreams": [
    { "name": "docs", "url": "` + primary.URL + `", "weight": 1, "enabled": true }
  ],
  "default_route": {
    "name": "fallback",
    "action": { "upstream": "docs" }
  }
}`
	if err := os.WriteFile(proxyPath, []byte(proxyRaw), 0o600); err != nil {
		t.Fatalf("write proxy: %v", err)
	}
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}
	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}
	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://localhost:9090/", nil)
	decision, err := resolveProxyRouteDecision(req, currentProxyConfig(), proxyRuntimeHealth())
	if err != nil {
		t.Fatalf("resolveProxyRouteDecision: %v", err)
	}
	if decision.SelectedUpstream != "docs" {
		t.Fatalf("selected_upstream=%q want docs", decision.SelectedUpstream)
	}
	if decision.Target == nil || decision.Target.String() != primary.URL {
		t.Fatalf("target=%v want %s", decision.Target, primary.URL)
	}
	req = req.WithContext(withProxyRouteDecision(req.Context(), decision))
	rec := httptest.NewRecorder()
	ServeProxy(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%q", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "primary-upstream") {
		t.Fatalf("unexpected body=%q", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "static-index") {
		t.Fatalf("vhost body leaked through configured upstream: %q", rec.Body.String())
	}
}

func TestServeProxyRunsFastCGITryFilesAndStaticAssets(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()

	tmp := t.TempDir()
	docroot := filepath.Join(tmp, "php-app", "public")
	if err := os.MkdirAll(docroot, 0o755); err != nil {
		t.Fatalf("MkdirAll(docroot): %v", err)
	}
	if err := os.WriteFile(filepath.Join(docroot, "index.php"), []byte("<?php echo 'index';"), 0o644); err != nil {
		t.Fatalf("WriteFile(index.php): %v", err)
	}
	if err := os.WriteFile(filepath.Join(docroot, "style.css"), []byte("body{color:#123;}\n"), 0o644); err != nil {
		t.Fatalf("WriteFile(style.css): %v", err)
	}

	listener, address := startTestFastCGIServer(t, "tcp", "127.0.0.1:0")
	defer listener.Close()
	_, portText, _ := net.SplitHostPort(address)
	port, _ := strconv.Atoi(portText)

	inventoryPath := filepath.Join(tmp, "inventory.json")
	vhostPath := filepath.Join(tmp, "vhosts.json")
	proxyPath := filepath.Join(tmp, "proxy.json")
	inventory := defaultPHPRuntimeInventoryRaw
	if err := os.WriteFile(inventoryPath, []byte(inventory), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	vhosts := `{
  "vhosts": [
    {
      "name": "app",
      "mode": "php-fpm",
      "hostname": "127.0.0.1",
      "listen_port": ` + strconv.Itoa(port) + `,
      "document_root": "` + filepath.ToSlash(docroot) + `",
      "generated_target": "app-php",
      "linked_upstream_name": "app",
      "runtime_id": "php82",
      "try_files": ["$uri", "$uri/", "/index.php?$query_string"],
      "rewrite_rules": [{"pattern": "^/old/(.*)$", "replacement": "/new/$1", "flag": "last"}],
      "access_rules": [{"path_pattern": "/admin", "action": "deny"}]
    }
  ]
}`
	if err := os.WriteFile(vhostPath, []byte(vhosts), 0o600); err != nil {
		t.Fatalf("write vhosts: %v", err)
	}
	proxyRaw := `{
  "upstreams": [
    { "name": "app", "url": "fcgi://127.0.0.1:` + strconv.Itoa(port) + `", "weight": 1, "enabled": true }
  ],
  "default_route": {
    "action": {
      "upstream": "app"
    }
  }
}`
	if err := os.WriteFile(proxyPath, []byte(proxyRaw), 0o600); err != nil {
		t.Fatalf("write proxy: %v", err)
	}
	writeTestPHPRuntimeArtifact(t, inventoryPath, "php82", testPHPRuntimeArtifactOptions{
		DisplayName: "PHP 8.2",
		Version:     "PHP 8.2.99 (fpm-fcgi)",
		Modules:     []string{"mbstring", "redis"},
	})
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}
	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}
	forwardManagedPHPFPMSocketForTest(t, port)
	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	staticReq := httptest.NewRequest(http.MethodGet, "http://app.example.com/style.css", nil)
	staticDecision, err := resolveProxyRouteDecision(staticReq, currentProxyConfig(), proxyRuntimeHealth())
	if err != nil {
		t.Fatalf("resolveProxyRouteDecision(static): %v", err)
	}
	staticReq = staticReq.WithContext(withProxyRouteDecision(staticReq.Context(), staticDecision))
	staticRec := httptest.NewRecorder()
	ServeProxy(staticRec, staticReq)
	if staticRec.Code != http.StatusOK {
		t.Fatalf("static status=%d body=%s", staticRec.Code, staticRec.Body.String())
	}
	if !strings.Contains(staticRec.Body.String(), "color:#123") {
		t.Fatalf("unexpected static body=%q", staticRec.Body.String())
	}

	phpReq := httptest.NewRequest(http.MethodGet, "http://app.example.com/users?id=7", nil)
	phpDecision, err := resolveProxyRouteDecision(phpReq, currentProxyConfig(), proxyRuntimeHealth())
	if err != nil {
		t.Fatalf("resolveProxyRouteDecision(php): %v", err)
	}
	phpReq = phpReq.WithContext(withProxyRouteDecision(phpReq.Context(), phpDecision))
	phpRec := httptest.NewRecorder()
	ServeProxy(phpRec, phpReq)
	if phpRec.Code != http.StatusOK {
		t.Fatalf("php status=%d body=%s", phpRec.Code, phpRec.Body.String())
	}
	body := phpRec.Body.String()
	if !strings.Contains(body, "script=/index.php") || !strings.Contains(body, "uri=/users?id=7") || !strings.Contains(body, "query=id=7") {
		t.Fatalf("unexpected php body=%q", body)
	}

	// REQUEST_URI is the request target as received (escaped); QUERY_STRING and
	// the script come from the resolved request. A rewrite rule that fired
	// replaces it by the rewritten target.
	for _, tc := range []struct {
		target string
		uri    string
	}{
		{"/admin%3fx?id=7", "/admin%3fx?id=7"},
		{"/admin%23x?id=7", "/admin%23x?id=7"},
		{"/a%2Fb?id=7", "/a%2Fb?id=7"},
		{"/a%252Fb?id=7", "/a%252Fb?id=7"},
		{"/users//7?id=7", "/users//7?id=7"},
		{"/users;x=1?id=7", "/users;x=1?id=7"},
		{"/users?a=%3F&b=%23", "/users?a=%3F&b=%23"},
		{"/users", "/users"},
		{"/old/x?id=7", "/new/x"},
		{"/old/a%2Fb?id=7", "/new/a/b"},
		// White space at the end is a part of the name: the file and the script
		// without it are not served.
		{"/old/x%20?id=7", "/new/x%20"},
		{"/style.css%20?id=7", "/style.css%20?id=7"},
		{"/style.css%C2%A0?id=7", "/style.css%C2%A0?id=7"},
		{"/style.css%E3%80%80?id=7", "/style.css%E3%80%80?id=7"},
	} {
		req := httptest.NewRequest(http.MethodGet, "http://app.example.com"+tc.target, nil)
		decision, err := resolveProxyRouteDecision(req, currentProxyConfig(), proxyRuntimeHealth())
		if err != nil {
			t.Fatalf("resolveProxyRouteDecision(%s): %v", tc.target, err)
		}
		req = req.WithContext(withProxyRouteDecision(req.Context(), decision))
		rec := httptest.NewRecorder()
		ServeProxy(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status=%d body=%s", tc.target, rec.Code, rec.Body.String())
		}
		if want := "\nuri=" + tc.uri + "\n"; !strings.Contains("\n"+rec.Body.String(), want) {
			t.Errorf("%s: want %q in body=%q", tc.target, want, rec.Body.String())
		}
	}

	// The access rule for /admin and the application read an encoded "?" the
	// same way: /admin%3fx is not /admin for either.
	denied := httptest.NewRequest(http.MethodGet, "http://app.example.com/admin", nil)
	deniedDecision, err := resolveProxyRouteDecision(denied, currentProxyConfig(), proxyRuntimeHealth())
	if err != nil {
		t.Fatalf("resolveProxyRouteDecision(admin): %v", err)
	}
	denied = denied.WithContext(withProxyRouteDecision(denied.Context(), deniedDecision))
	deniedRec := httptest.NewRecorder()
	ServeProxy(deniedRec, denied)
	if deniedRec.Code != http.StatusForbidden {
		t.Errorf("/admin: status=%d want %d", deniedRec.Code, http.StatusForbidden)
	}
}

func TestServeProxyDoesNotFallbackToPHPIndexWithoutTryFiles(t *testing.T) {
	gin.SetMode(gin.TestMode)

	restore := resetPHPProxyFoundationForTest(t)
	defer restore()

	tmp := t.TempDir()
	docroot := filepath.Join(tmp, "php-app", "public")
	if err := os.MkdirAll(docroot, 0o755); err != nil {
		t.Fatalf("MkdirAll(docroot): %v", err)
	}
	if err := os.WriteFile(filepath.Join(docroot, "index.php"), []byte("<?php echo 'index';"), 0o644); err != nil {
		t.Fatalf("WriteFile(index.php): %v", err)
	}

	listener, address := startTestFastCGIServer(t, "tcp", "127.0.0.1:0")
	defer listener.Close()
	_, portText, _ := net.SplitHostPort(address)
	port, _ := strconv.Atoi(portText)

	inventoryPath := filepath.Join(tmp, "inventory.json")
	vhostPath := filepath.Join(tmp, "vhosts.json")
	proxyPath := filepath.Join(tmp, "proxy.json")
	if err := os.WriteFile(inventoryPath, []byte(defaultPHPRuntimeInventoryRaw), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	vhosts := `{
  "vhosts": [
    {
      "name": "app",
      "mode": "php-fpm",
      "hostname": "127.0.0.1",
      "listen_port": ` + strconv.Itoa(port) + `,
      "document_root": "` + filepath.ToSlash(docroot) + `",
      "generated_target": "app-php",
      "linked_upstream_name": "app",
      "runtime_id": "php82"
    }
  ]
}`
	if err := os.WriteFile(vhostPath, []byte(vhosts), 0o600); err != nil {
		t.Fatalf("write vhosts: %v", err)
	}
	proxyRaw := `{
  "upstreams": [
    { "name": "app", "url": "fcgi://127.0.0.1:` + strconv.Itoa(port) + `", "weight": 1, "enabled": true }
  ],
  "default_route": {
    "action": {
      "upstream": "app"
    }
  }
}`
	if err := os.WriteFile(proxyPath, []byte(proxyRaw), 0o600); err != nil {
		t.Fatalf("write proxy: %v", err)
	}
	writeTestPHPRuntimeArtifact(t, inventoryPath, "php82", testPHPRuntimeArtifactOptions{
		DisplayName: "PHP 8.2",
		Version:     "PHP 8.2.99 (fpm-fcgi)",
		Modules:     []string{"mbstring"},
	})
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}
	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}
	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://app.example.com/favicon.ico", nil)
	decision, err := resolveProxyRouteDecision(req, currentProxyConfig(), proxyRuntimeHealth())
	if err != nil {
		t.Fatalf("resolveProxyRouteDecision: %v", err)
	}
	req = req.WithContext(withProxyRouteDecision(req.Context(), decision))
	rec := httptest.NewRecorder()
	ServeProxy(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status=%d want=%d body=%q", rec.Code, http.StatusNotFound, rec.Body.String())
	}

	initConfigDBStoreForTest(t)
	router := gin.New()
	router.NoRoute(ProxyHandler)
	srv := httptest.NewServer(router)
	defer srv.Close()

	res, err := http.Get(srv.URL + "/favicon.ico")
	if err != nil {
		t.Fatalf("http get direct runtime app: %v", err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusNotFound {
		t.Fatalf("http status=%d want=%d", res.StatusCode, http.StatusNotFound)
	}
	evt := findLastProxyLogEvent(t, readProxyLogEvents(t), "proxy_access")
	if got := anyToString(evt["path"]); got != "/favicon.ico" {
		t.Fatalf("proxy_access path=%q want=/favicon.ico", got)
	}
	if got := intValue(evt["status"]); got != http.StatusNotFound {
		t.Fatalf("proxy_access status=%d want=%d", got, http.StatusNotFound)
	}
}

func TestRuntimeAppPHPRequestBodyLimitReturns413(t *testing.T) {
	tmp := t.TempDir()
	docroot := filepath.Join(tmp, "php-app", "public")
	if err := os.MkdirAll(docroot, 0o755); err != nil {
		t.Fatalf("MkdirAll(docroot): %v", err)
	}
	if err := os.WriteFile(filepath.Join(docroot, "index.php"), []byte("<?php echo 'index';"), 0o644); err != nil {
		t.Fatalf("WriteFile(index.php): %v", err)
	}
	var hits atomic.Int64
	listener, address := startTestFastCGIServerFunc(t, "tcp", "127.0.0.1:0", func(conn net.Conn) {
		hits.Add(1)
		_ = conn.Close()
	})
	defer listener.Close()
	target := &url.URL{Scheme: "fcgi", Host: address}
	req := httptest.NewRequest(http.MethodPost, "http://app.example.com/index.php", strings.NewReader("abcd"))
	resp, err := buildDirectVhostResponse(req, proxyRouteDecision{
		Target:        target,
		RewrittenPath: req.URL.Path,
	}, VhostConfig{
		Name:                "php-app",
		Mode:                "php-fpm",
		DocumentRoot:        docroot,
		MaxRequestBodyBytes: 3,
	})
	if err != nil {
		t.Fatalf("buildDirectVhostResponse: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d body=%q", resp.StatusCode, body)
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("fastcgi hits=%d want 0", got)
	}
}

func TestRuntimeAppPSGIRequestBodyLimitReturns413(t *testing.T) {
	tmp := t.TempDir()
	docroot := filepath.Join(tmp, "static")
	if err := os.MkdirAll(docroot, 0o755); err != nil {
		t.Fatalf("MkdirAll(docroot): %v", err)
	}
	var hits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	target, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("Parse(server.URL): %v", err)
	}
	port, err := strconv.Atoi(target.Port())
	if err != nil {
		t.Fatalf("Atoi(port): %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, "http://app.example.com/submit", strings.NewReader("abcd"))
	resp, err := buildDirectVhostResponse(req, proxyRouteDecision{
		Target:        &url.URL{Scheme: "psgi", Host: target.Host},
		RewrittenPath: req.URL.Path,
	}, VhostConfig{
		Name:                "psgi-app",
		Mode:                "psgi",
		Hostname:            target.Hostname(),
		ListenPort:          port,
		DocumentRoot:        docroot,
		TryFiles:            []string{"$uri", "$uri/", "@psgi"},
		MaxRequestBodyBytes: 3,
	})
	if err != nil {
		t.Fatalf("buildDirectVhostResponse: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d body=%q", resp.StatusCode, body)
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("psgi hits=%d want 0", got)
	}
}

func TestRuntimeAppReceivesFullBodyAfterWAFInspection(t *testing.T) {
	startBodyInspectionProxyForTest(t, 1024, config.WAFRequestBodyOversizeInspectPrefix)
	engine := waf.GetBaseEngine()
	if engine == nil {
		t.Fatal("expected base WAF engine")
	}
	body := "name=alice&pad=" + strings.Repeat("a", 4096)
	newInspectedRequest := func(target string) *http.Request {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req = attachProxyRequestBodyCounter(req)
		decision, err := engine.InspectRequest(req)
		if err != nil {
			t.Fatalf("InspectRequest: %v", err)
		}
		if decision.Interruption != nil || !decision.RequestBody.Truncated {
			t.Fatalf("decision=%+v body=%+v, want truncated inspection without block", decision.Interruption, decision.RequestBody)
		}
		return req
	}

	var received atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ := io.ReadAll(r.Body)
		received.Store(string(got))
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()
	target, err := url.Parse(server.URL)
	if err != nil {
		t.Fatalf("Parse(server.URL): %v", err)
	}
	port, err := strconv.Atoi(target.Port())
	if err != nil {
		t.Fatalf("Atoi(port): %v", err)
	}
	docroot := t.TempDir()

	req := newInspectedRequest("http://app.example.com/submit")
	resp, err := buildDirectVhostResponse(req, proxyRouteDecision{
		Target:        &url.URL{Scheme: "psgi", Host: target.Host},
		RewrittenPath: req.URL.Path,
	}, VhostConfig{
		Name:                "psgi-app",
		Mode:                "psgi",
		Hostname:            target.Hostname(),
		ListenPort:          port,
		DocumentRoot:        docroot,
		TryFiles:            []string{"@psgi"},
		MaxRequestBodyBytes: 1 << 20,
	})
	if err != nil {
		t.Fatalf("buildDirectVhostResponse: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("psgi status=%d", resp.StatusCode)
	}
	if got, _ := received.Load().(string); got != body {
		t.Fatalf("psgi received %d bytes, want %d", len(got), len(body))
	}
	if got := proxyRequestBodyBytes(req); got != int64(len(body)) {
		t.Fatalf("counted %d bytes, want %d", got, len(body))
	}

	req = newInspectedRequest("http://app.example.com/index.php")
	params, fcgiBody, err := buildFastCGIRequest(req, VhostConfig{Name: "php-app", Mode: "php-fpm", DocumentRoot: docroot, MaxRequestBodyBytes: 1 << 20}, vhostResolvedRequest{RequestPath: "/index.php"})
	if err != nil {
		t.Fatalf("buildFastCGIRequest: %v", err)
	}
	if got, _ := io.ReadAll(fcgiBody.Reader()); string(got) != body || params["CONTENT_LENGTH"] != strconv.Itoa(len(body)) {
		t.Fatalf("fastcgi body=%d bytes CONTENT_LENGTH=%q, want %d", len(got), params["CONTENT_LENGTH"], len(body))
	}
}

func TestFastCGIRequestOmitsHTTPProxyHeader(t *testing.T) {
	tmp := t.TempDir()
	docroot := filepath.Join(tmp, "php-app", "public")
	if err := os.MkdirAll(docroot, 0o755); err != nil {
		t.Fatalf("MkdirAll(docroot): %v", err)
	}
	script := filepath.Join(docroot, "index.php")
	req := httptest.NewRequest(http.MethodGet, "http://app.example.com/index.php", nil)
	req.Header.Set("Proxy", "http://attacker.invalid")
	req.Header.Set("X-Api-Key", "ok")
	params, _, err := buildFastCGIRequest(req, VhostConfig{
		Name:                "php-app",
		Mode:                "php-fpm",
		DocumentRoot:        docroot,
		MaxRequestBodyBytes: defaultVhostMaxRequestBodyBytes,
	}, vhostResolvedRequest{
		Kind:           "php",
		ScriptFilename: script,
		ScriptName:     "/index.php",
		RequestPath:    "/index.php",
	})
	if err != nil {
		t.Fatalf("buildFastCGIRequest: %v", err)
	}
	if _, exists := params["HTTP_PROXY"]; exists {
		t.Fatalf("HTTP_PROXY was forwarded: %#v", params["HTTP_PROXY"])
	}
	if got := params["HTTP_X_API_KEY"]; got != "ok" {
		t.Fatalf("HTTP_X_API_KEY=%q want ok", got)
	}
}

func TestFastCGIRequestSetsHTTPHostFromRequestHost(t *testing.T) {
	tmp := t.TempDir()
	docroot := filepath.Join(tmp, "php-app", "public")
	if err := os.MkdirAll(docroot, 0o755); err != nil {
		t.Fatalf("MkdirAll(docroot): %v", err)
	}
	script := filepath.Join(docroot, "index.php")
	req := httptest.NewRequest(http.MethodGet, "http://runtime.example.test:8443/index.php", nil)
	params, _, err := buildFastCGIRequest(req, VhostConfig{
		Name:                "php-app",
		Mode:                "php-fpm",
		DocumentRoot:        docroot,
		MaxRequestBodyBytes: defaultVhostMaxRequestBodyBytes,
	}, vhostResolvedRequest{
		Kind:           "php",
		ScriptFilename: script,
		ScriptName:     "/index.php",
		RequestPath:    "/index.php",
	})
	if err != nil {
		t.Fatalf("buildFastCGIRequest: %v", err)
	}
	if got := params["HTTP_HOST"]; got != "runtime.example.test:8443" {
		t.Fatalf("HTTP_HOST=%q want runtime.example.test:8443", got)
	}
	if got := params["SERVER_NAME"]; got != "runtime.example.test" {
		t.Fatalf("SERVER_NAME=%q want runtime.example.test", got)
	}
	if got := params["SERVER_PORT"]; got != "8443" {
		t.Fatalf("SERVER_PORT=%q want 8443", got)
	}
}

func TestServeProxyReturnsGeneric500ForFastCGIStderrOnly(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()

	tmp := t.TempDir()
	docroot := filepath.Join(tmp, "php-app", "public")
	if err := os.MkdirAll(docroot, 0o755); err != nil {
		t.Fatalf("MkdirAll(docroot): %v", err)
	}
	if err := os.WriteFile(filepath.Join(docroot, "index.php"), []byte("<?php syntax error"), 0o644); err != nil {
		t.Fatalf("WriteFile(index.php): %v", err)
	}

	listener, address := startTestFastCGIServerFunc(t, "tcp", "127.0.0.1:0", func(conn net.Conn) {
		defer conn.Close()
		if _, _, err := readTestFastCGIRequest(conn); err != nil {
			panic(fmt.Sprintf("readTestFastCGIRequest: %v", err))
		}
		stderr := "PHP Parse error: syntax error, unexpected token in /app/index.php on line 1"
		if err := writeFastCGIRecord(conn, fcgiStderr, fcgiRequestID, []byte(stderr)); err != nil {
			panic(fmt.Sprintf("write stderr: %v", err))
		}
		if err := writeFastCGIRecord(conn, fcgiStderr, fcgiRequestID, nil); err != nil {
			panic(fmt.Sprintf("write stderr eof: %v", err))
		}
		if err := writeFastCGIRecord(conn, fcgiEndRequest, fcgiRequestID, make([]byte, 8)); err != nil {
			panic(fmt.Sprintf("write end request: %v", err))
		}
	})
	defer listener.Close()
	_, portText, _ := net.SplitHostPort(address)
	port, _ := strconv.Atoi(portText)

	inventoryPath := filepath.Join(tmp, "inventory.json")
	vhostPath := filepath.Join(tmp, "vhosts.json")
	proxyPath := filepath.Join(tmp, "proxy.json")
	if err := os.WriteFile(inventoryPath, []byte(defaultPHPRuntimeInventoryRaw), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	vhosts := `{
  "vhosts": [
    {
      "name": "app",
      "mode": "php-fpm",
      "hostname": "127.0.0.1",
      "listen_port": ` + strconv.Itoa(port) + `,
      "document_root": "` + filepath.ToSlash(docroot) + `",
      "generated_target": "app-php",
      "linked_upstream_name": "app",
      "runtime_id": "php82"
    }
  ]
}`
	if err := os.WriteFile(vhostPath, []byte(vhosts), 0o600); err != nil {
		t.Fatalf("write vhosts: %v", err)
	}
	proxyRaw := `{
  "upstreams": [
    { "name": "app", "url": "fcgi://127.0.0.1:` + strconv.Itoa(port) + `", "weight": 1, "enabled": true }
  ],
  "default_route": {
    "action": {
      "upstream": "app"
    }
  }
}`
	if err := os.WriteFile(proxyPath, []byte(proxyRaw), 0o600); err != nil {
		t.Fatalf("write proxy: %v", err)
	}
	writeTestPHPRuntimeArtifact(t, inventoryPath, "php82", testPHPRuntimeArtifactOptions{
		DisplayName: "PHP 8.2",
		Version:     "PHP 8.2.99 (fpm-fcgi)",
		Modules:     []string{"mbstring", "redis"},
	})
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}
	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}
	forwardManagedPHPFPMSocketForTest(t, port)
	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://app.example.com/index.php", nil)
	decision, err := resolveProxyRouteDecision(req, currentProxyConfig(), proxyRuntimeHealth())
	if err != nil {
		t.Fatalf("resolveProxyRouteDecision: %v", err)
	}
	req = req.WithContext(withProxyRouteDecision(req.Context(), decision))
	rec := httptest.NewRecorder()
	ServeProxy(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d want=500 body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "PHP Parse error") {
		t.Fatalf("client body leaked php stderr: %q", rec.Body.String())
	}
}

// Only the end record completes a response. An application that closes the
// connection before it, as a PHP-FPM worker that dies does, has cut the
// response short.
func TestBuildFastCGIVhostResponseRejectsResponseWithoutEndRecord(t *testing.T) {
	for _, tc := range []struct {
		name       string
		recordType uint8
		content    string
	}{
		{"cut body", fcgiStdout, "Content-Type: text/plain\r\n\r\npartial"},
		{"stderr only", fcgiStderr, "PHP Fatal error"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			listener, address := startTestFastCGIServerFunc(t, "tcp", "127.0.0.1:0", func(conn net.Conn) {
				defer conn.Close()
				if _, _, err := readTestFastCGIRequest(conn); err != nil {
					panic(fmt.Sprintf("readTestFastCGIRequest: %v", err))
				}
				if err := writeFastCGIRecord(conn, tc.recordType, fcgiRequestID, []byte(tc.content)); err != nil {
					panic(fmt.Sprintf("write record: %v", err))
				}
			})
			defer listener.Close()

			req := httptest.NewRequest(http.MethodGet, "http://app.example.com/index.php", nil)
			resp, err := buildFastCGIVhostResponse(req, &url.URL{Scheme: "fcgi", Host: address}, VhostConfig{Name: "app"}, vhostResolvedRequest{ScriptName: "/index.php"})
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				status := 0
				if resp != nil {
					status = resp.StatusCode
				}
				t.Fatalf("status=%d err=%v, want io.ErrUnexpectedEOF", status, err)
			}
		})
	}
}

// What PHP wrote to stderr is kept for the log however the response was cut
// short: between records, inside a record, or in its padding.
func TestReadFastCGIResponseKeepsStderrOfCutResponse(t *testing.T) {
	var stream bytes.Buffer
	if err := writeFastCGIRecord(&stream, fcgiStderr, fcgiRequestID, []byte("PHP Fatal error")); err != nil {
		t.Fatal(err)
	}
	stderrEnd := stream.Len()
	if err := writeFastCGIRecord(&stream, fcgiStdout, fcgiRequestID, []byte("Content-Type: text/plain\r\n\r\nbody")); err != nil {
		t.Fatal(err)
	}
	full := stream.Bytes()
	for name, cut := range map[string]int{
		"between records": stderrEnd,
		"in the header":   stderrEnd + 4,
		"in the content":  stderrEnd + 8 + 10,
		"in the padding":  len(full) - 1,
	} {
		t.Run(name, func(t *testing.T) {
			stdout := &fastCGIStdout{r: bufio.NewReader(bytes.NewReader(full[:cut]))}
			finished := 0
			resp, err := readFastCGIResponse(stdout, nil, func() { finished++ })
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("err=%v want io.ErrUnexpectedEOF", err)
			}
			if resp != nil || string(stdout.stderr) != "PHP Fatal error" || finished != 1 {
				t.Fatalf("resp=%v stderr=%q finished=%d", resp, stdout.stderr, finished)
			}
		})
	}
}

func TestServeProxyRunsFastCGIOverUnixSocket(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()

	tmp := t.TempDir()
	docroot := filepath.Join(tmp, "php-app", "public")
	if err := os.MkdirAll(docroot, 0o755); err != nil {
		t.Fatalf("MkdirAll(docroot): %v", err)
	}
	if err := os.WriteFile(filepath.Join(docroot, "index.php"), []byte("<?php echo 'index';"), 0o644); err != nil {
		t.Fatalf("WriteFile(index.php): %v", err)
	}

	socketPath := filepath.Join(tmp, "php-fpm.sock")
	listener, _ := startTestFastCGIServer(t, "unix", socketPath)
	defer listener.Close()

	inventoryPath := filepath.Join(tmp, "inventory.json")
	vhostPath := filepath.Join(tmp, "vhosts.json")
	proxyPath := filepath.Join(tmp, "proxy.json")
	inventory := defaultPHPRuntimeInventoryRaw
	if err := os.WriteFile(inventoryPath, []byte(inventory), 0o600); err != nil {
		t.Fatalf("write inventory: %v", err)
	}
	vhosts := `{
  "vhosts": [
    {
      "name": "app",
      "mode": "php-fpm",
      "hostname": "127.0.0.1",
      "listen_port": 9402,
      "document_root": "` + filepath.ToSlash(docroot) + `",
      "generated_target": "app-php",
      "linked_upstream_name": "app",
      "runtime_id": "php82"
    }
  ]
}`
	if err := os.WriteFile(vhostPath, []byte(vhosts), 0o600); err != nil {
		t.Fatalf("write vhosts: %v", err)
	}
	proxyRaw := `{
  "upstreams": [
    {
      "name": "app",
      "url": "fcgi:///` + filepath.ToSlash(socketPath) + `",
      "enabled": true
    }
  ],
  "routes": [
    {
      "name": "app-direct",
      "match": {
        "hosts": ["app.example.com"]
      },
      "action": {
        "upstream": "app"
      }
    }
  ],
  "default_route": {
    "action": {
      "upstream": "app"
    }
  }
}`
	if err := os.WriteFile(proxyPath, []byte(proxyRaw), 0o600); err != nil {
		t.Fatalf("write proxy: %v", err)
	}
	writeTestPHPRuntimeArtifact(t, inventoryPath, "php82", testPHPRuntimeArtifactOptions{
		DisplayName: "PHP 8.2",
		Version:     "PHP 8.2.99 (fpm-fcgi)",
		Modules:     []string{"mbstring", "redis"},
	})
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}
	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}
	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://app.example.com/index.php/extra?lang=ja", nil)
	decision, err := resolveProxyRouteDecision(req, currentProxyConfig(), proxyRuntimeHealth())
	if err != nil {
		t.Fatalf("resolveProxyRouteDecision: %v", err)
	}
	req = req.WithContext(withProxyRouteDecision(req.Context(), decision))
	rec := httptest.NewRecorder()
	ServeProxy(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if !strings.Contains(body, "script=/index.php") || !strings.Contains(body, "path_info=/extra") || !strings.Contains(body, "query=lang=ja") {
		t.Fatalf("unexpected body=%q", body)
	}
}

// forwardManagedPHPFPMSocketForTest passes connections on the socket of the
// first Runtime App on to the test server at port.
func forwardManagedPHPFPMSocketForTest(t *testing.T, port int) {
	t.Helper()
	endpoint := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	pool, ok := managedPHPFPMPool(currentVhostConfig().Vhosts[0], &url.URL{Scheme: "fcgi", Host: endpoint})
	if !ok {
		return // the path is too long, so the app listens on TCP
	}
	listener, err := net.Listen("unix", pool.socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			in, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer in.Close()
				out, err := net.Dial("tcp", endpoint)
				if err != nil {
					return
				}
				defer out.Close()
				go func() { _, _ = io.Copy(out, in) }()
				_, _ = io.Copy(in, out)
			}()
		}
	}()
}

func startTestFastCGIServer(t *testing.T, network string, address string) (net.Listener, string) {
	return startTestFastCGIServerFunc(t, network, address, handleTestFastCGIConn)
}

func startTestFastCGIServerFunc(t *testing.T, network string, address string, handler func(net.Conn)) (net.Listener, string) {
	t.Helper()
	if network == "unix" {
		_ = os.Remove(address)
	}
	listener, err := net.Listen(network, address)
	if err != nil {
		t.Fatalf("net.Listen(%s, %s): %v", network, address, err)
	}
	t.Cleanup(func() {
		_ = listener.Close()
		if network == "unix" {
			_ = os.Remove(address)
		}
	})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			conn, err := listener.Accept()
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Temporary() {
					time.Sleep(10 * time.Millisecond)
					continue
				}
				return
			}
			go handler(conn)
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		wg.Wait()
	})
	return listener, listener.Addr().String()
}

func handleTestFastCGIConn(conn net.Conn) {
	defer conn.Close()
	params, body, err := readTestFastCGIRequest(conn)
	if err != nil {
		panic(fmt.Sprintf("readTestFastCGIRequest: %v", err))
	}
	responseBody := fmt.Sprintf(
		"script=%s\nuri=%s\npath_info=%s\nquery=%s\nmethod=%s\nbody=%s\n",
		params["SCRIPT_NAME"],
		params["REQUEST_URI"],
		params["PATH_INFO"],
		params["QUERY_STRING"],
		params["REQUEST_METHOD"],
		string(body),
	)
	stdout := "Status: 200 OK\r\nContent-Type: text/plain\r\n\r\n" + responseBody
	if err := writeFastCGIRecord(conn, fcgiStdout, fcgiRequestID, []byte(stdout)); err != nil {
		panic(fmt.Sprintf("write stdout: %v", err))
	}
	if err := writeFastCGIRecord(conn, fcgiStdout, fcgiRequestID, nil); err != nil {
		panic(fmt.Sprintf("write stdout eof: %v", err))
	}
	if err := writeFastCGIRecord(conn, fcgiEndRequest, fcgiRequestID, make([]byte, 8)); err != nil {
		panic(fmt.Sprintf("write end request: %v", err))
	}
}

func readTestFastCGIRequest(r io.Reader) (map[string]string, []byte, error) {
	header := make([]byte, 8)
	params := make(map[string]string)
	var body bytes.Buffer
	for {
		if _, err := io.ReadFull(r, header); err != nil {
			return nil, nil, err
		}
		contentLength := int(header[4])<<8 | int(header[5])
		paddingLength := int(header[6])
		content := make([]byte, contentLength)
		if _, err := io.ReadFull(r, content); err != nil {
			return nil, nil, err
		}
		if paddingLength > 0 {
			if _, err := io.CopyN(io.Discard, r, int64(paddingLength)); err != nil {
				return nil, nil, err
			}
		}
		switch header[1] {
		case fcgiParams:
			if contentLength == 0 {
				continue
			}
			if err := parseTestFastCGIParams(content, params); err != nil {
				return nil, nil, err
			}
		case fcgiStdin:
			if contentLength == 0 {
				return params, body.Bytes(), nil
			}
			body.Write(content)
		}
	}
}

func parseTestFastCGIParams(content []byte, out map[string]string) error {
	for offset := 0; offset < len(content); {
		nameLen, next, err := readTestFastCGILength(content, offset)
		if err != nil {
			return err
		}
		offset = next
		valueLen, next, err := readTestFastCGILength(content, offset)
		if err != nil {
			return err
		}
		offset = next
		if offset+nameLen+valueLen > len(content) {
			return io.ErrUnexpectedEOF
		}
		name := content[offset : offset+nameLen]
		offset += nameLen
		value := content[offset : offset+valueLen]
		offset += valueLen
		out[string(name)] = string(value)
	}
	return nil
}

func readTestFastCGILength(content []byte, offset int) (int, int, error) {
	if offset >= len(content) {
		return 0, offset, io.ErrUnexpectedEOF
	}
	b := content[offset]
	offset++
	if b&0x80 == 0 {
		return int(b), offset, nil
	}
	if offset+3 > len(content) {
		return 0, offset, io.ErrUnexpectedEOF
	}
	return int(b&0x7f)<<24 | int(content[offset])<<16 | int(content[offset+1])<<8 | int(content[offset+2]), offset + 3, nil
}

type directProxyFailingBody struct{ sent bool }

func (b *directProxyFailingBody) Read(p []byte) (int, error) {
	if b.sent {
		return 0, io.ErrUnexpectedEOF
	}
	b.sent = true
	return copy(p, "partial"), nil
}

func (b *directProxyFailingBody) Close() error { return nil }

// A Runtime App body that fails after the status is written marks the
// response as aborted, so the server does not finish it as complete.
func TestWriteDirectProxyResponseMarksAbortedBody(t *testing.T) {
	// Compression reads the body before the status is written.
	proxyCfgPath := filepath.Join(t.TempDir(), "proxy.json")
	if err := os.WriteFile(proxyCfgPath, []byte(`{"upstreams":[{"name":"primary","url":"http://127.0.0.1:1","enabled":true}],"default_route":{"name":"default","action":{"upstream":"primary"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := InitProxyRuntime(proxyCfgPath, 8); err != nil {
		t.Fatal(err)
	}
	for _, failing := range []bool{false, true} {
		req := httptest.NewRequest(http.MethodGet, "http://app.example.com/", nil)
		ctx, _ := withNewProxyRequestContextState(req.Context())
		req = req.WithContext(ctx)
		var body io.ReadCloser = io.NopCloser(strings.NewReader("complete"))
		if failing {
			body = &directProxyFailingBody{}
		}
		resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": []string{"text/plain"}}, Body: body, Request: req}
		err := writeDirectProxyResponse(httptest.NewRecorder(), req, resp)
		if failing != (err != nil) {
			t.Fatalf("failing=%v err=%v", failing, err)
		}
		if got := proxyContextResponseAborted(req.Context()); got != failing {
			t.Fatalf("failing=%v aborted=%v", failing, got)
		}
	}
}

// staticRangeSite is a static Runtime App behind the response cache and
// ServeProxy, for the tests of Range requests.
type staticRangeSite struct {
	docroot string
}

// staticRangeModTime is the modification time of the files of a staticRangeSite.
var staticRangeModTime = time.Date(2026, 4, 16, 12, 34, 56, 0, time.UTC)

// newStaticRangeSite serves files, name to content, from a static Runtime App.
// proxyExtra is added to the proxy configuration, as members of its JSON object.
func newStaticRangeSite(t *testing.T, files map[string]string, proxyExtra string, tryFiles ...string) *staticRangeSite {
	t.Helper()
	restore := resetPHPProxyFoundationForTest(t)
	t.Cleanup(restore)

	tmp := t.TempDir()
	docroot := filepath.Join(tmp, "static")
	if err := os.MkdirAll(docroot, 0o755); err != nil {
		t.Fatalf("MkdirAll(docroot): %v", err)
	}
	for name, content := range files {
		path := filepath.Join(docroot, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("MkdirAll(%s): %v", name, err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatalf("WriteFile(%s): %v", name, err)
		}
		if err := os.Chtimes(path, staticRangeModTime, staticRangeModTime); err != nil {
			t.Fatalf("Chtimes(%s): %v", name, err)
		}
	}
	tryFilesJSON := ""
	if len(tryFiles) > 0 {
		quoted := make([]string, len(tryFiles))
		for i, entry := range tryFiles {
			quoted[i] = strconv.Quote(entry)
		}
		tryFilesJSON = `, "try_files": [` + strings.Join(quoted, ",") + `]`
	}
	if proxyExtra != "" {
		proxyExtra = ", " + proxyExtra
	}
	inventoryPath := filepath.Join(tmp, "inventory.json")
	vhostPath := filepath.Join(tmp, "vhosts.json")
	proxyPath := filepath.Join(tmp, "proxy.json")
	vhosts := `{"vhosts": [{"name": "docs", "mode": "static", "hostname": "127.0.0.1", "listen_port": 9401,
"document_root": ` + strconv.Quote(filepath.ToSlash(docroot)) + `, "generated_target": "docs-static", "linked_upstream_name": "docs"` + tryFilesJSON + `}]}`
	proxyRaw := `{"upstreams": [{"name": "docs", "url": "static://docs-static", "weight": 1, "enabled": true}],
"default_route": {"action": {"upstream": "docs"}}` + proxyExtra + `}`
	for path, raw := range map[string]string{inventoryPath: defaultPHPRuntimeInventoryRaw, vhostPath: vhosts, proxyPath: proxyRaw} {
		if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
			t.Fatalf("write %s: %v", filepath.Base(path), err)
		}
	}
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}
	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}
	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}
	return &staticRangeSite{docroot: docroot}
}

// ServeHTTP routes the request to the static Runtime App and serves it as the
// listener does, through the response cache.
func (s *staticRangeSite) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	decision, err := resolveProxyRouteDecision(r, currentProxyConfig(), proxyRuntimeHealth())
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	ServeProxyWithCacheHTTP(w, r.WithContext(withProxyRouteDecision(r.Context(), decision)))
}

func (s *staticRangeSite) request(t *testing.T, method, target string, header http.Header) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, "http://docs.example.com"+target, nil)
	for name, values := range header {
		req.Header[name] = values
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	return rec
}

func TestServeProxyStaticVhostRange(t *testing.T) {
	const digits = "0123456789"
	site := newStaticRangeSite(t, map[string]string{
		"digits.txt":      digits,
		"empty.txt":       "",
		"docs/index.html": "<html>docs</html>",
	}, "")
	modified := staticRangeModTime.Format(http.TimeFormat)
	partial := func(start, end int, total int) (string, string) {
		return fmt.Sprintf("bytes %d-%d/%d", start, end, total), strconv.Itoa(end - start + 1)
	}
	for _, tc := range []struct {
		name, method, target string
		header               http.Header
		status               int
		body                 string
		contentRange         string // "" for none
	}{
		{"no range", "GET", "/digits.txt", nil, 200, digits, ""},
		{"first to last", "GET", "/digits.txt", http.Header{"Range": {"bytes=2-4"}}, 206, "234", "bytes 2-4/10"},
		{"one byte", "GET", "/digits.txt", http.Header{"Range": {"bytes=9-9"}}, 206, "9", "bytes 9-9/10"},
		{"from first to the end", "GET", "/digits.txt", http.Header{"Range": {"bytes=0-"}}, 206, digits, "bytes 0-9/10"},
		{"from the middle", "GET", "/digits.txt", http.Header{"Range": {"bytes=7-"}}, 206, "789", "bytes 7-9/10"},
		{"suffix", "GET", "/digits.txt", http.Header{"Range": {"bytes=-3"}}, 206, "789", "bytes 7-9/10"},
		{"suffix longer than the file", "GET", "/digits.txt", http.Header{"Range": {"bytes=-99"}}, 206, digits, "bytes 0-9/10"},
		{"last beyond the end", "GET", "/digits.txt", http.Header{"Range": {"bytes=8-99"}}, 206, "89", "bytes 8-9/10"},
		{"last beyond the int64 range", "GET", "/digits.txt", http.Header{"Range": {"bytes=8-99999999999999999999999"}}, 206, "89", "bytes 8-9/10"},
		{"suffix beyond the int64 range", "GET", "/digits.txt", http.Header{"Range": {"bytes=-99999999999999999999999"}}, 206, digits, "bytes 0-9/10"},
		{"spaces around the numbers", "GET", "/digits.txt", http.Header{"Range": {"bytes= 2 - 4 "}}, 206, "234", "bytes 2-4/10"},
		{"unit in capitals", "GET", "/digits.txt", http.Header{"Range": {"BYTES=2-4"}}, 206, "234", "bytes 2-4/10"},
		{"first at the size", "GET", "/digits.txt", http.Header{"Range": {"bytes=10-"}}, 416, "", "bytes */10"},
		{"first beyond the int64 range", "GET", "/digits.txt", http.Header{"Range": {"bytes=99999999999999999999999-"}}, 416, "", "bytes */10"},
		{"last before first", "GET", "/digits.txt", http.Header{"Range": {"bytes=5-3"}}, 416, "", "bytes */10"},
		{"suffix of zero", "GET", "/digits.txt", http.Header{"Range": {"bytes=-0"}}, 416, "", "bytes */10"},
		{"no numbers", "GET", "/digits.txt", http.Header{"Range": {"bytes=-"}}, 416, "", "bytes */10"},
		{"no dash", "GET", "/digits.txt", http.Header{"Range": {"bytes=5"}}, 416, "", "bytes */10"},
		{"letters", "GET", "/digits.txt", http.Header{"Range": {"bytes=a-b"}}, 416, "", "bytes */10"},
		{"sign", "GET", "/digits.txt", http.Header{"Range": {"bytes=+1-3"}}, 416, "", "bytes */10"},
		{"negative last", "GET", "/digits.txt", http.Header{"Range": {"bytes=1--3"}}, 416, "", "bytes */10"},
		{"several ranges", "GET", "/digits.txt", http.Header{"Range": {"bytes=0-1,4-5"}}, 200, digits, ""},
		{"overlapping ranges", "GET", "/digits.txt", http.Header{"Range": {"bytes=0-9,0-9,0-9"}}, 200, digits, ""},
		{"many ranges", "GET", "/digits.txt", http.Header{"Range": {"bytes=" + strings.Repeat("0-0,", 1000) + "1-1"}}, 200, digits, ""},
		{"no range after the unit", "GET", "/digits.txt", http.Header{"Range": {"bytes= "}}, 200, digits, ""},
		{"another unit", "GET", "/digits.txt", http.Header{"Range": {"items=2-4"}}, 200, digits, ""},
		{"empty header", "GET", "/digits.txt", http.Header{"Range": {""}}, 200, digits, ""},
		{"empty file from first", "GET", "/empty.txt", http.Header{"Range": {"bytes=0-"}}, 200, "", ""},
		{"empty file suffix", "GET", "/empty.txt", http.Header{"Range": {"bytes=-5"}}, 200, "", ""},
		{"head", "HEAD", "/digits.txt", http.Header{"Range": {"bytes=2-4"}}, 206, "", "bytes 2-4/10"},
		{"head unsatisfiable", "HEAD", "/digits.txt", http.Header{"Range": {"bytes=20-"}}, 416, "", "bytes */10"},
		{"index file of a directory", "GET", "/docs/", http.Header{"Range": {"bytes=1-4"}}, 206, "html", "bytes 1-4/17"},
		{"missing file", "GET", "/missing.txt", http.Header{"Range": {"bytes=0-1"}}, 404, "Not Found\n", ""},
		{"post", "POST", "/digits.txt", http.Header{"Range": {"bytes=0-1"}}, 405, "Method Not Allowed\n", ""},
		{"matching If-Range date", "GET", "/digits.txt", http.Header{"Range": {"bytes=2-4"}, "If-Range": {modified}}, 206, "234", "bytes 2-4/10"},
		{"other If-Range date", "GET", "/digits.txt", http.Header{"Range": {"bytes=2-4"}, "If-Range": {staticRangeModTime.Add(-time.Hour).Format(http.TimeFormat)}}, 200, digits, ""},
		{"If-Range that is no date", "GET", "/digits.txt", http.Header{"Range": {"bytes=2-4"}, "If-Range": {"yesterday"}}, 200, digits, ""},
		{"If-Range with the tag", "GET", "/digits.txt", http.Header{"Range": {"bytes=2-4"}, "If-Range": {`"a-18a6d673d35e6000"`}}, 206, "234", "bytes 2-4/10"},
		{"If-Range with the tag made weak", "GET", "/digits.txt", http.Header{"Range": {"bytes=2-4"}, "If-Range": {`W/"a-18a6d673d35e6000"`}}, 200, digits, ""},
		{"If-Range with another tag", "GET", "/digits.txt", http.Header{"Range": {"bytes=2-4"}, "If-Range": {`"a-18a6d673d35e6001"`}}, 200, digits, ""},
		{"If-Match with the tag", "GET", "/digits.txt", http.Header{"Range": {"bytes=2-4"}, "If-Match": {`"a-18a6d673d35e6000"`}}, 206, "234", "bytes 2-4/10"},
		{"If-Match with the tag made weak", "GET", "/digits.txt", http.Header{"Range": {"bytes=2-4"}, "If-Match": {`W/"a-18a6d673d35e6000"`}}, 412, "Precondition Failed\n", ""},
		{"If-Range does not rescue a bad range", "GET", "/digits.txt", http.Header{"Range": {"bytes=5-3"}, "If-Range": {"yesterday"}}, 200, digits, ""},
		{"If-None-Match first", "GET", "/digits.txt", http.Header{"Range": {"bytes=2-4"}, "If-None-Match": {"*"}}, 304, "", ""},
		{"If-None-Match with the tag", "GET", "/digits.txt", http.Header{"If-None-Match": {`"a-18a6d673d35e6000"`}}, 304, "", ""},
		{"If-None-Match with the weak tag of earlier versions", "GET", "/digits.txt", http.Header{"If-None-Match": {`W/"a-18a6d673d35e6000"`}}, 304, "", ""},
		{"If-Modified-Since first", "GET", "/digits.txt", http.Header{"Range": {"bytes=2-4"}, "If-Modified-Since": {modified}}, 304, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := site.request(t, tc.method, tc.target, tc.header)
			if rec.Code != tc.status {
				t.Fatalf("status=%d want %d body=%q", rec.Code, tc.status, rec.Body.String())
			}
			if tc.status != 416 && rec.Body.String() != tc.body {
				t.Fatalf("body=%q want %q", rec.Body.String(), tc.body)
			}
			if got := rec.Header().Get("Content-Range"); got != tc.contentRange {
				t.Fatalf("Content-Range=%q want %q", got, tc.contentRange)
			}
			if got := rec.Header().Get("Content-Encoding"); got != "" {
				t.Fatalf("Content-Encoding=%q", got)
			}
			switch tc.status {
			case 200, 206:
				if got := rec.Header().Get("Accept-Ranges"); got != "bytes" {
					t.Fatalf("Accept-Ranges=%q", got)
				}
				if rec.Header().Get("ETag") == "" || rec.Header().Get("Last-Modified") != modified {
					t.Fatalf("validators: ETag=%q Last-Modified=%q", rec.Header().Get("ETag"), rec.Header().Get("Last-Modified"))
				}
				wantLength := strconv.Itoa(len(tc.body))
				if tc.method == "HEAD" && tc.status == 206 {
					_, wantLength = partial(2, 4, 10)
				}
				if tc.method == "HEAD" && tc.status == 200 {
					wantLength = ""
				}
				if wantLength != "" && rec.Header().Get("Content-Length") != wantLength {
					t.Fatalf("Content-Length=%q want %q", rec.Header().Get("Content-Length"), wantLength)
				}
			case 304, 416:
				if got := rec.Header().Get("Accept-Ranges"); tc.status == 304 && got != "" {
					t.Fatalf("Accept-Ranges=%q on a 304", got)
				}
				if rec.Body.Len() != 0 && tc.status == 304 {
					t.Fatalf("304 with body %q", rec.Body.String())
				}
			}
		})
	}
}

func TestServeProxyStaticVhostRangeOfTryFilesFallback(t *testing.T) {
	site := newStaticRangeSite(t, map[string]string{"app/shell.html": "<html>shell</html>"}, "", "$uri", "/app/shell.html")
	rec := site.request(t, "GET", "/app/missing", http.Header{"Range": {"bytes=-7"}})
	if rec.Code != 206 || rec.Body.String() != "</html>" || rec.Header().Get("Content-Range") != "bytes 11-17/18" {
		t.Fatalf("status=%d Content-Range=%q body=%q", rec.Code, rec.Header().Get("Content-Range"), rec.Body.String())
	}
}

// TestStaticRequestedRangeMatchesServeContent compares the answer to one byte
// range, with and without If-Range, with that of net/http.ServeContent. The
// cases left out are those in which ServeContent sends an invalid
// Content-Range (an empty file, a suffix of zero bytes), reads a number with a
// sign, or beyond the int64 range, as an error, or serves several ranges.
// TestServeProxyStaticVhostRange covers them.
func TestStaticRequestedRangeMatchesServeContent(t *testing.T) {
	const etag = `"a-18a6d673d35e6000"`
	modTime := staticRangeModTime
	numbers := []string{"", "0", "1", "2", "4", "9", "10", "11", "254", "299", "300", "301", " 3", "x", "-1", "00", "09", "99999999999999999999x"}
	ifRanges := []string{"", staticRangeModTime.Format(http.TimeFormat), staticRangeModTime.Add(time.Second).Format(http.TimeFormat), etag, `W/"a-18a6d673d35e6000"`, `"a-18a6d673d35e6001"`, "x"}
	headers := []string{"bytes=", "bytes= ", "bytes=,"}
	for _, first := range numbers {
		for _, last := range numbers {
			if first != "" || strings.Trim(last, "0") != "" { // a suffix of zero bytes is left out
				headers = append(headers, "bytes="+first+"-"+last)
			}
		}
	}
	compared := 0
	for _, size := range []int{1, 10, 300} {
		content := make([]byte, size)
		for i := range content {
			content[i] = byte('a' + i%26)
		}
		for _, header := range headers {
			for _, ifRange := range ifRanges {
				req := httptest.NewRequest(http.MethodGet, "/file", nil)
				req.Header.Set("Range", header)
				if ifRange != "" {
					req.Header.Set("If-Range", ifRange)
				}
				want := httptest.NewRecorder()
				want.Header().Set("ETag", etag)
				http.ServeContent(want, req, "file.txt", modTime, bytes.NewReader(content))

				start, length, result := staticRequestedRange(req, int64(size), etag, modTime)
				switch result {
				case staticRangeNone:
					if want.Code != http.StatusOK {
						t.Fatalf("size=%d %q If-Range=%q: whole file, ServeContent answers %d", size, header, ifRange, want.Code)
					}
				case staticRangePartial:
					if want.Code != http.StatusPartialContent {
						t.Fatalf("size=%d %q If-Range=%q: range, ServeContent answers %d", size, header, ifRange, want.Code)
					}
					if got, wantRange := fmt.Sprintf("bytes %d-%d/%d", start, start+length-1, size), want.Header().Get("Content-Range"); got != wantRange {
						t.Fatalf("size=%d %q If-Range=%q: Content-Range=%q, ServeContent %q", size, header, ifRange, got, wantRange)
					}
					if got := string(content[start : start+length]); got != want.Body.String() {
						t.Fatalf("size=%d %q If-Range=%q: body=%q, ServeContent %q", size, header, ifRange, got, want.Body.String())
					}
				case staticRangeUnsatisfiable:
					if want.Code != http.StatusRequestedRangeNotSatisfiable {
						t.Fatalf("size=%d %q If-Range=%q: unsatisfiable, ServeContent answers %d", size, header, ifRange, want.Code)
					}
				}
				compared++
			}
		}
	}
	if compared < 1000 {
		t.Fatalf("compared only %d requests", compared)
	}
}

func TestStaticVhostPreconditionsMatchServeContent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file.txt")
	content := []byte("0123456789")
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, staticRangeModTime, staticRangeModTime); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	etag := buildStaticVhostETag(info)
	same := staticRangeModTime.Format(http.TimeFormat)
	older := staticRangeModTime.Add(-time.Hour).Format(http.TimeFormat)
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		for _, headers := range []map[string]string{
			{"If-Match": etag},
			{"If-Match": `"nope"`},
			{"If-Match": "*"},
			{"If-Match": `"a", *`},
			{"If-Unmodified-Since": same},
			{"If-Unmodified-Since": older},
			{"If-Unmodified-Since": "x"},
			{"If-Match": "*", "If-Unmodified-Since": older},
			{"If-Unmodified-Since": older, "If-None-Match": etag},
		} {
			for _, ranged := range []string{"", "bytes=5-"} {
				req := httptest.NewRequest(method, "/file.txt", nil)
				for name, value := range headers {
					req.Header.Set(name, value)
				}
				if ranged != "" {
					req.Header.Set("Range", ranged)
				}
				want := httptest.NewRecorder()
				want.Header().Set("ETag", etag)
				http.ServeContent(want, req, "file.txt", staticRangeModTime, bytes.NewReader(content))

				res, err := buildStaticVhostResponse(req, vhostResolvedRequest{FilePath: path})
				if err != nil {
					t.Fatal(err)
				}
				_ = res.Body.Close()
				if res.StatusCode != want.Code {
					t.Errorf("%s %v Range=%q: status=%d, ServeContent %d", method, headers, ranged, res.StatusCode, want.Code)
				}
			}
		}
	}
}

func FuzzStaticRequestedRange(f *testing.F) {
	for _, seed := range []string{"bytes=0-", "bytes=-1", "bytes=1-2", "bytes=9-1", "bytes=99999999999999999999-", "bytes=0-0,1-1", "bytes=", "bytes", "-", ""} {
		f.Add(seed, int64(10))
	}
	f.Fuzz(func(t *testing.T, header string, size int64) {
		req := httptest.NewRequest(http.MethodGet, "/file", nil)
		req.Header.Set("Range", header)
		start, length, result := staticRequestedRange(req, size, `W/"x"`, staticRangeModTime)
		if result != staticRangePartial {
			return
		}
		if size <= 0 || start < 0 || length <= 0 || start >= size || length > size-start {
			t.Fatalf("Range %q on %d bytes: start=%d length=%d", header, size, start, length)
		}
	})
}

func TestServeProxyWithCacheDoesNotStoreStaticRange(t *testing.T) {
	site := newStaticRangeSite(t, map[string]string{"digits.txt": "0123456789"}, "")
	cacheStorePath := filepath.Join(t.TempDir(), "cache-store.json")
	if err := os.WriteFile(cacheStorePath, []byte(`{"enabled":true,"store_dir":`+strconv.Quote(t.TempDir())+`,"max_bytes":1048576}`), 0o600); err != nil {
		t.Fatalf("write cache store: %v", err)
	}
	if err := InitResponseCacheRuntime(cacheStorePath); err != nil {
		t.Fatalf("InitResponseCacheRuntime: %v", err)
	}
	previousRules := cacheconf.Get()
	t.Cleanup(func() {
		if previousRules != nil {
			cacheconf.Set(previousRules)
			return
		}
		emptyRules, _ := cacheconf.LoadFromString("")
		cacheconf.Set(emptyRules)
	})
	rules, err := cacheconf.LoadFromString(`ALLOW prefix=/digits.txt methods=GET,HEAD ttl=600 vary=Accept-Encoding`)
	if err != nil {
		t.Fatalf("load cache rules: %v", err)
	}
	cacheconf.Set(rules)

	rangeHeader := http.Header{"Range": {"bytes=2-4"}}
	step := func(name string, header http.Header, wantCode int, wantBody, wantCache string) {
		t.Helper()
		rec := site.request(t, "GET", "/digits.txt", header)
		if rec.Code != wantCode || rec.Body.String() != wantBody || rec.Header().Get(proxyResponseCacheHeader) != wantCache {
			t.Fatalf("%s: status=%d body=%q cache=%q, want %d %q %q", name, rec.Code, rec.Body.String(), rec.Header().Get(proxyResponseCacheHeader), wantCode, wantBody, wantCache)
		}
	}
	// A partial answer is not stored, and a stored full answer is not sent for a range.
	step("range on an empty cache", rangeHeader, 206, "234", "")
	if _, _, _, stats := ResponseCacheSnapshot(); stats.Stores != 0 || stats.EntryCount != 0 {
		t.Fatalf("a 206 was stored: stores=%d entries=%d", stats.Stores, stats.EntryCount)
	}
	step("plain, first", nil, 200, "0123456789", "MISS")
	step("plain, second", nil, 200, "0123456789", "HIT")
	step("range on a stored full answer", rangeHeader, 206, "234", "")
	step("plain after the range", nil, 200, "0123456789", "HIT")
	if rec := site.request(t, "HEAD", "/digits.txt", rangeHeader); rec.Code != 206 || rec.Body.Len() != 0 || rec.Header().Get(proxyResponseCacheHeader) != "" {
		t.Fatalf("HEAD with a range: status=%d cache=%q", rec.Code, rec.Header().Get(proxyResponseCacheHeader))
	}
	if _, _, _, stats := ResponseCacheSnapshot(); stats.Stores != 1 || stats.EntryCount != 1 || stats.Hits != 2 || stats.Misses != 1 {
		t.Fatalf("stores=%d entries=%d hits=%d misses=%d", stats.Stores, stats.EntryCount, stats.Hits, stats.Misses)
	}
}

// Static files are sent as they are, whatever the client accepts, so that the
// bytes of a range are those of the file.
func TestServeProxyStaticVhostRangeIsNotCompressed(t *testing.T) {
	body := strings.Repeat("0123456789", 100)
	site := newStaticRangeSite(t, map[string]string{"big.txt": body},
		`"max_response_buffer_bytes": 1048576, "response_compression": {"enabled": true, "algorithms": ["gzip"], "min_bytes": 1, "mime_types": ["text/*"]}`)
	for _, tc := range []struct {
		rangeHeader string
		status      int
		want        string
	}{{"", 200, body}, {"bytes=100-199", 206, body[100:200]}, {"bytes=-5", 206, body[995:]}} {
		header := http.Header{"Accept-Encoding": {"gzip"}}
		if tc.rangeHeader != "" {
			header.Set("Range", tc.rangeHeader)
		}
		rec := site.request(t, "GET", "/big.txt", header)
		if rec.Code != tc.status || rec.Body.String() != tc.want || rec.Header().Get("Content-Encoding") != "" {
			t.Fatalf("Range=%q: status=%d Content-Encoding=%q body length=%d, want %d with %d plain bytes", tc.rangeHeader, rec.Code, rec.Header().Get("Content-Encoding"), rec.Body.Len(), tc.status, len(tc.want))
		}
		if got := rec.Header().Get("Content-Length"); got != strconv.Itoa(len(tc.want)) {
			t.Fatalf("Range=%q: Content-Length=%q want %d", tc.rangeHeader, got, len(tc.want))
		}
	}
}

// The script that the bot defense adds to a page changes the bytes of the
// answer, so a range of the file does not describe it, and a range of the file
// is not changed.
func TestServeProxyStaticVhostRangeAndBotDefenseTelemetry(t *testing.T) {
	const page = "<html><body>hello</body></html>"
	site := newStaticRangeSite(t, map[string]string{"page.html": page}, "")
	rt, err := ValidateBotDefenseRaw(`{
  "enabled": true,
  "mode": "suspicious",
  "path_prefixes": ["/"],
  "device_signals": {"enabled": true, "invisible_html_injection": true, "invisible_max_body_bytes": 4096, "score_threshold": 2, "risk_score_per_signal": 2}
}`)
	if err != nil {
		t.Fatalf("ValidateBotDefenseRaw() unexpected error: %v", err)
	}
	restore := saveBotDefenseStateForTest()
	defer restore()
	botDefenseMu.Lock()
	botDefenseRuntime = rt
	botDefenseMu.Unlock()
	browser := func() http.Header {
		return http.Header{
			"User-Agent": {"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/123.0.0.0 Safari/537.36"},
			"Accept":     {"text/html,application/xhtml+xml"},
		}
	}

	whole := site.request(t, "GET", "/page.html", browser())
	if whole.Code != 200 || whole.Header().Get("X-Tukuyomi-Bot-Telemetry") != "injected" || whole.Body.String() == page {
		t.Fatalf("the page was not changed: status=%d header=%v", whole.Code, whole.Header())
	}
	if got := whole.Header().Get("Accept-Ranges"); got != "" {
		t.Fatalf("a changed page offers ranges: Accept-Ranges=%q", got)
	}
	// An If-Range with the date of the file would bring a part of the file,
	// which is not a part of this page.
	if got := whole.Header().Get("Last-Modified"); got != "" {
		t.Fatalf("a changed page carries the date of the file: Last-Modified=%q", got)
	}
	header := browser()
	header.Set("Range", "bytes=6-11")
	part := site.request(t, "GET", "/page.html", header)
	if part.Code != 206 || part.Body.String() != page[6:12] || part.Header().Get("Content-Range") != "bytes 6-11/31" || part.Header().Get("X-Tukuyomi-Bot-Telemetry") != "" {
		t.Fatalf("range: status=%d Content-Range=%q body=%q header=%v", part.Code, part.Header().Get("Content-Range"), part.Body.String(), part.Header())
	}
}

func TestServeProxyStaticVhostRangeDoesNotReadTheWholeFile(t *testing.T) {
	const size = 1 << 29
	site := newStaticRangeSite(t, nil, "")
	path := filepath.Join(site.docroot, "huge.bin")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(file.Truncate(size), writeAt(file, "TAIL", size-4), file.Close()); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		rangeHeader, want string
	}{
		{"bytes=-4", "TAIL"},
		{"bytes=" + strconv.Itoa(size-4) + "-", "TAIL"},
		{"bytes=" + strconv.Itoa(size/2) + "-" + strconv.Itoa(size/2+3), "\x00\x00\x00\x00"},
	} {
		var before, after runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&before)
		rec := site.request(t, "GET", "/huge.bin", http.Header{"Range": {tc.rangeHeader}})
		runtime.ReadMemStats(&after)
		if rec.Code != 206 || rec.Body.String() != tc.want {
			t.Fatalf("Range=%q: status=%d body=%q", tc.rangeHeader, rec.Code, rec.Body.String())
		}
		if allocated := after.TotalAlloc - before.TotalAlloc; allocated > 8<<20 {
			t.Fatalf("Range=%q allocated %d bytes of a %d byte file", tc.rangeHeader, allocated, size)
		}
	}
}

func writeAt(file *os.File, content string, offset int64) error {
	_, err := file.WriteAt([]byte(content), offset)
	return err
}

// The answer comes from the file that was opened, whatever happens to the path
// afterwards, and ends where the file ends.
func TestStaticVhostRangeBodyFollowsTheOpenedFile(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(file string) error
		want   string
		short  bool
	}{
		{"replaced", func(file string) error {
			return errors.Join(os.WriteFile(file+".new", []byte("ABCDEFGHIJ"), 0o600), os.Rename(file+".new", file))
		}, "234", false},
		{"removed", os.Remove, "234", false},
		{"truncated", func(file string) error { return os.Truncate(file, 3) }, "2", true},
		{"extended", func(file string) error {
			return os.WriteFile(file, []byte("0123456789-and-more"), 0o600)
		}, "234", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "digits.txt")
			if err := os.WriteFile(file, []byte("0123456789"), 0o600); err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodGet, "/digits.txt", nil)
			req.Header.Set("Range", "bytes=2-4")
			resp, err := buildStaticVhostResponse(req, vhostResolvedRequest{FilePath: file})
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != 206 || resp.ContentLength != 3 || resp.Header.Get("Content-Range") != "bytes 2-4/10" {
				t.Fatalf("status=%d length=%d Content-Range=%q", resp.StatusCode, resp.ContentLength, resp.Header.Get("Content-Range"))
			}
			if err := tc.change(file); err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			if err != nil || string(body) != tc.want {
				t.Fatalf("body=%q err=%v, want %q", body, err, tc.want)
			}
		})
	}
}

// A file that ends before the length that was announced must end the
// connection, not leave it open for the next request.
func TestNativeHTTP1ServerEndsConnectionAfterShortStaticRange(t *testing.T) {
	file := filepath.Join(t.TempDir(), "digits.txt")
	if err := os.WriteFile(file, []byte("0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, addr := nativeHTTP1StartTestServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp, err := buildStaticVhostResponse(r, vhostResolvedRequest{FilePath: file})
		if err != nil {
			t.Errorf("buildStaticVhostResponse: %v", err)
			return
		}
		if err := os.Truncate(file, 3); err != nil { // the file shrinks while it is sent
			t.Errorf("Truncate: %v", err)
		}
		_ = writeDirectProxyResponse(w, r, resp)
	}))
	defer srv.Close()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)
	if _, err := io.WriteString(conn, "GET /digits.txt HTTP/1.1\r\nHost: example.com\r\nRange: bytes=2-8\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 206 || resp.ContentLength != 7 {
		t.Fatalf("status=%d length=%d", resp.StatusCode, resp.ContentLength)
	}
	if body, err := io.ReadAll(resp.Body); !errors.Is(err, io.ErrUnexpectedEOF) || string(body) != "2" {
		t.Fatalf("body=%q err=%v, want the first byte and an unexpected EOF", body, err)
	}
	if _, err := io.WriteString(conn, "GET /digits.txt HTTP/1.1\r\nHost: example.com\r\n\r\n"); err == nil {
		if _, err := http.ReadResponse(br, nil); err == nil {
			t.Fatal("the connection took another request after a short body")
		}
	}
}

func TestNativeHTTP1ServerServesStaticRangesOnOneConnection(t *testing.T) {
	site := newStaticRangeSite(t, map[string]string{"digits.txt": "0123456789"}, "")
	srv, addr := nativeHTTP1StartTestServer(t, site)
	defer srv.Close()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReader(conn)
	for i, tc := range []struct {
		method, rangeHeader string
		status              int
		contentRange, body  string
	}{
		{"GET", "bytes=2-4", 206, "bytes 2-4/10", "234"},
		{"GET", "bytes=20-", 416, "bytes */10", "Requested Range Not Satisfiable\n"},
		{"HEAD", "bytes=-3", 206, "bytes 7-9/10", ""},
		{"GET", "", 200, "", "0123456789"},
	} {
		request := tc.method + " /digits.txt HTTP/1.1\r\nHost: docs.example.com\r\n"
		if tc.rangeHeader != "" {
			request += "Range: " + tc.rangeHeader + "\r\n"
		}
		if _, err := io.WriteString(conn, request+"\r\n"); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		resp, err := http.ReadResponse(br, &http.Request{Method: tc.method})
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != tc.status || resp.Header.Get("Content-Range") != tc.contentRange || string(body) != tc.body {
			t.Fatalf("request %d: status=%d Content-Range=%q body=%q err=%v", i, resp.StatusCode, resp.Header.Get("Content-Range"), body, err)
		}
	}
	if got := srv.keepAliveReuses.Load(); got != 3 {
		t.Fatalf("keepAliveReuses=%d want 3", got)
	}
}

// The access log records what was sent, not the status of the whole file.
func TestServeProxyStaticVhostRangeIsLoggedAsSent(t *testing.T) {
	site := newStaticRangeSite(t, map[string]string{"digits.txt": "0123456789"}, "")
	req := httptest.NewRequest(http.MethodGet, "http://docs.example.com/digits.txt", nil)
	req.Header.Set("Range", "bytes=2-4")
	ctx, _ := withNewProxyRequestContextState(req.Context())
	req = req.WithContext(ctx)
	rec := httptest.NewRecorder()
	site.ServeHTTP(newProxyObservedResponseWriter(rec, ctx, req.Method), req)
	if got := proxyContextResponseStatus(ctx); got != 206 {
		t.Fatalf("logged status=%d", got)
	}
	if got := proxyContextResponseBytes(ctx); got != 3 {
		t.Fatalf("logged bytes=%d", got)
	}
}

func TestServeProxyStaticVhostRangeStaysBelowTheDocumentRoot(t *testing.T) {
	site := newStaticRangeSite(t, map[string]string{"public.txt": "public", ".env": "SECRET=1"}, "")
	outside := filepath.Join(t.TempDir(), "secret.txt")
	if err := os.WriteFile(outside, []byte("do-not-serve"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(site.docroot, "link.txt")); err != nil {
		t.Skipf("symlink: %v", err)
	}
	for _, target := range []string{"/link.txt", "/.env", "/%2e%2e/%2e%2e/etc/passwd"} {
		rec := site.request(t, "GET", target, http.Header{"Range": {"bytes=0-"}})
		if rec.Code != http.StatusNotFound || strings.Contains(rec.Body.String(), "do-not-serve") || strings.Contains(rec.Body.String(), "SECRET") {
			t.Fatalf("%s: status=%d body=%q", target, rec.Code, rec.Body.String())
		}
	}
}

func TestServeProxyRuntimeAppWritesNothingAfterTheClientHasGone(t *testing.T) {
	site := newStaticRangeSite(t, map[string]string{"digits.txt": "0123456789"}, "")
	req := httptest.NewRequest(http.MethodGet, "http://docs.example.com/digits.txt", nil)
	ctx, cancel := context.WithCancel(req.Context())
	ctx, _ = withNewProxyRequestContextState(ctx)
	req = req.WithContext(ctx)
	cancel()
	rec := httptest.NewRecorder()
	w := newProxyObservedResponseWriter(rec, ctx, req.Method)
	site.ServeHTTP(w, req)
	if got := proxyAccessLogStatus(req, w); got != proxyStatusClientClosedRequest {
		t.Fatalf("logged status=%d", got)
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("wrote %q to a client that has gone", rec.Body.String())
	}
}

// fastCGIRecordStream returns a complete FastCGI response with stdout.
func fastCGIRecordStream(t *testing.T, stdout io.Reader) io.Reader {
	t.Helper()
	pr, pw := io.Pipe()
	t.Cleanup(func() { _ = pr.Close() })
	go func() {
		err := writeFastCGIStream(pw, fcgiStdout, fcgiRequestID, stdout)
		if err == nil {
			err = writeFastCGIRecord(pw, fcgiEndRequest, fcgiRequestID, make([]byte, 8))
		}
		_ = pw.CloseWithError(err)
	}()
	return pr
}

func TestReadFastCGIResponseHeaders(t *testing.T) {
	get := httptest.NewRequest(http.MethodGet, "http://app.example.com/", nil)
	head := httptest.NewRequest(http.MethodHead, "http://app.example.com/", nil)
	for _, tc := range []struct {
		name, stdout string
		req          *http.Request
		status       int
		body         string
		length       int64
		badHeader    bool
	}{
		{"crlf", "Status: 404 Gone Away\r\nX-A: 1\r\n\r\nbody\r\n\r\nmore", get, 404, "body\r\n\r\nmore", 12, false},
		{"lf, and a blank crlf line in the body", "X-A: 1\n\nbody\r\n\r\nmore", get, 200, "body\r\n\r\nmore", 12, false},
		{"head", "X-A: 1\r\n\r\nbody", head, 200, "", 4, false},
		{"no body", "X-A: 1\r\n\r\n", get, 200, "", 0, false},
		{"empty", "", get, 0, "", 0, true},
		{"no blank line", "X-A: 1\r\nbody", get, 0, "", 0, true},
		{"header too large", "X-A: " + strings.Repeat("a", maxFastCGIHeaderBytes) + "\r\n\r\nbody", get, 0, "", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			finished := 0
			stdout := &fastCGIStdout{r: bufio.NewReader(fastCGIRecordStream(t, strings.NewReader(tc.stdout)))}
			resp, err := readFastCGIResponse(stdout, tc.req, func() { finished++ })
			if finished != 1 {
				t.Fatalf("finish was called %d times", finished)
			}
			if tc.badHeader {
				if !errors.Is(err, errFastCGIResponseHeader) {
					t.Fatalf("err=%v want errFastCGIResponseHeader", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil || resp.StatusCode != tc.status || string(body) != tc.body || resp.ContentLength != tc.length || resp.Header.Get("Status") != "" {
				t.Fatalf("status=%d body=%q length=%d err=%v", resp.StatusCode, body, resp.ContentLength, err)
			}
		})
	}
}

type countedPattern struct{ left int64 }

func (c *countedPattern) Read(p []byte) (int, error) {
	if c.left == 0 {
		return 0, io.EOF
	}
	n := int(min(int64(len(p)), c.left))
	for i := range p[:n] {
		p[i] = 'x'
	}
	c.left -= int64(n)
	return n, nil
}

// A response up to maxFastCGISpoolBytes frees the app before the client reads
// it. A larger one goes on while the client reads, and none is held in memory.
func TestReadFastCGIResponseDoesNotKeepLargeBodiesInMemory(t *testing.T) {
	t.Chdir(t.TempDir())
	req := httptest.NewRequest(http.MethodGet, "http://app.example.com/", nil)
	for _, tc := range []struct {
		name  string
		size  int64
		reads bool
	}{
		{"within the limit", 80 << 20, false},
		{"over the limit", maxFastCGISpoolBytes + 5<<20, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var before, during runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&before)
			finished := false
			source := io.MultiReader(strings.NewReader("X-A: 1\r\n\r\n"), &countedPattern{left: tc.size})
			resp, err := readFastCGIResponse(&fastCGIStdout{r: bufio.NewReader(fastCGIRecordStream(t, source))}, req, func() { finished = true })
			if err != nil {
				t.Fatal(err)
			}
			if finished == tc.reads {
				t.Fatalf("app free before the client reads: %v", finished)
			}
			if wantLength := map[bool]int64{false: tc.size, true: -1}[tc.reads]; resp.ContentLength != wantLength {
				t.Fatalf("ContentLength=%d want %d", resp.ContentLength, wantLength)
			}
			runtime.GC()
			runtime.ReadMemStats(&during)
			if grown := int64(during.HeapAlloc) - int64(before.HeapAlloc); grown > 8<<20 {
				t.Fatalf("the response holds %d bytes of memory", grown)
			}
			n, err := io.Copy(io.Discard, resp.Body)
			if err != nil || n != tc.size {
				t.Fatalf("read %d of %d bytes, err=%v", n, tc.size, err)
			}
			_ = resp.Body.Close()
			if !finished {
				t.Fatal("the app is not free after Close")
			}
		})
	}
}

// A client that leaves ends the request at the app, also while the app is
// silent.
func TestFastCGIRequestEndsWhenClientLeaves(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	closed := make(chan struct{})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		_, _ = io.Copy(io.Discard, conn)
		close(closed)
	}()
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest(http.MethodGet, "http://app.example.com/index.php", nil).WithContext(ctx)
	time.AfterFunc(50*time.Millisecond, cancel)
	if _, err := buildFastCGIVhostResponse(req, &url.URL{Scheme: "fcgi", Host: ln.Addr().String()}, VhostConfig{Name: "app"}, vhostResolvedRequest{ScriptName: "/index.php"}); err == nil {
		t.Fatal("no error after the client left")
	}
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the connection to the app is still open")
	}
}

func TestStaticIfModifiedSinceSecondBoundary(t *testing.T) {
	mod := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		r := httptest.NewRequest(method, "/a", nil)
		for _, delta := range []time.Duration{-time.Second, 0, time.Second} {
			r.Header.Set("If-Modified-Since", mod.Add(delta).Format(http.TimeFormat))
			if got := shouldReturnNotModifiedForStatic(r, `"tag"`, mod); got != (delta >= 0) {
				t.Errorf("%s delta=%v not modified=%t", method, delta, got)
			}
		}
		r.Header.Set("If-None-Match", `"different"`)
		if shouldReturnNotModifiedForStatic(r, `"tag"`, mod) {
			t.Error("date overrode an ETag mismatch")
		}
	}
}
