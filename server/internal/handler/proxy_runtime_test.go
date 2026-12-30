package handler

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"testing/synctest"
	"time"

	"tukuyomi/internal/proxyaccesslog"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
)

func TestValidateProxyRulesRaw(t *testing.T) {
	good := `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8080", "weight": 1, "enabled": true }
  ],
  "dial_timeout": 5,
  "response_header_timeout": 10,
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
  "health_check_path": "/healthz",
  "health_check_interval_sec": 15,
  "health_check_timeout_sec": 2
}`

	cfg, err := ValidateProxyRulesRaw(good)
	if err != nil {
		t.Fatalf("ValidateProxyRulesRaw(good): %v", err)
	}
	if len(cfg.Upstreams) != 1 || cfg.Upstreams[0].URL != "http://127.0.0.1:8080" {
		t.Fatalf("unexpected upstreams: %#v", cfg.Upstreams)
	}
	if cfg.UpstreamKeepAliveSec != defaultProxyUpstreamKeepAliveSec {
		t.Fatalf("upstream_keepalive_sec=%d want=%d", cfg.UpstreamKeepAliveSec, defaultProxyUpstreamKeepAliveSec)
	}
	if cfg.ErrorHTMLFile != "" || cfg.ErrorRedirectURL != "" {
		t.Fatalf("unexpected default proxy error config: %#v", cfg)
	}
	if cfg.EmitUpstreamNameRequestHeader {
		t.Fatal("emit_upstream_name_request_header should default to false")
	}
	if cfg.AccessLogMode != proxyaccesslog.ModeFull {
		t.Fatalf("access_log_mode=%q want %q", cfg.AccessLogMode, proxyaccesslog.ModeFull)
	}

	bad := strings.Replace(good, "http://127.0.0.1:8080", "ftp://127.0.0.1:8080", 1)
	if _, err := ValidateProxyRulesRaw(bad); err == nil {
		t.Fatal("expected invalid scheme error")
	}

	badPath := strings.Replace(good, `"/healthz"`, `"healthz"`, 1)
	if _, err := ValidateProxyRulesRaw(badPath); err != nil {
		t.Fatalf("health_check_path should be normalized: %v", err)
	}

	tlsBad := strings.Replace(good, `"tls_client_cert": ""`, `"tls_client_cert": "/tmp/cert.pem"`, 1)
	if _, err := ValidateProxyRulesRaw(tlsBad); err == nil {
		t.Fatal("expected mTLS pair validation error")
	}

	badRedirect := strings.Replace(good, `"health_check_timeout_sec": 2`, `"health_check_timeout_sec": 2, "error_redirect_url": "maintenance"`, 1)
	if _, err := ValidateProxyRulesRaw(badRedirect); err == nil {
		t.Fatal("expected error_redirect_url validation error")
	}

	badKeepAlive := strings.Replace(good, `"idle_conn_timeout": 90,`, "\"idle_conn_timeout\": 90,\n  \"upstream_keepalive_sec\": -1,", 1)
	if _, err := ValidateProxyRulesRaw(badKeepAlive); err == nil {
		t.Fatal("expected upstream_keepalive_sec validation error")
	}

	badAccessLogMode := strings.Replace(good, `"flush_interval_ms": 0,`, `"flush_interval_ms": 0, "access_log_mode": "verbose",`, 1)
	if _, err := ValidateProxyRulesRaw(badAccessLogMode); err == nil {
		t.Fatal("expected access_log_mode validation error")
	}
}

func TestValidateProxyRulesRawRejectsMissingErrorHTMLFile(t *testing.T) {
	raw := `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8080", "weight": 1, "enabled": true }
  ],
  "error_html_file": "/does/not/exist.html"
}`
	if _, err := ValidateProxyRulesRaw(raw); err == nil {
		t.Fatal("expected missing error_html_file validation error")
	}
}

func TestProxyUpstreamKeepAliveDuration(t *testing.T) {
	if got := proxyUpstreamKeepAliveDuration(ProxyRulesConfig{}); got != defaultProxyUpstreamKeepAliveSec*time.Second {
		t.Fatalf("default keepalive=%s want=%s", got, defaultProxyUpstreamKeepAliveSec*time.Second)
	}
	if got := proxyUpstreamKeepAliveDuration(ProxyRulesConfig{UpstreamKeepAliveSec: 45}); got != 45*time.Second {
		t.Fatalf("configured keepalive=%s want=45s", got)
	}
}

func TestValidateProxyRulesRawRejectsErrorHTMLAndRedirectTogether(t *testing.T) {
	raw := `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8080", "weight": 1, "enabled": true }
  ],
  "error_html_file": "/tmp/maintenance.html",
  "error_redirect_url": "/maintenance"
}`
	if _, err := ValidateProxyRulesRaw(raw); err == nil {
		t.Fatal("expected mutually exclusive proxy error config validation error")
	}
}

func TestValidateProxyRulesRawRejectsMixedH2CUpstreams(t *testing.T) {
	raw := `{
  "upstreams": [
    { "name": "primary", "url": "https://127.0.0.1:8443", "weight": 1, "enabled": true }
  ],
  "h2c_upstream": true
}`
	if _, err := ValidateProxyRulesRaw(raw); err == nil {
		t.Fatal("expected mixed h2c validation error")
	}
}

func TestValidateProxyRulesRawRejectsH2CWithMTLS(t *testing.T) {
	raw := `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8080", "weight": 1, "enabled": true }
  ],
  "h2c_upstream": true,
  "tls_client_cert": "/tmp/client.crt",
  "tls_client_key": "/tmp/client.key"
}`
	if _, err := ValidateProxyRulesRaw(raw); err == nil {
		t.Fatal("expected h2c + mtls validation error")
	}
}

func TestValidateProxyRulesRawAllowsH2CWhenDisabledHTTPSUpstreamExists(t *testing.T) {
	raw := `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8080", "enabled": true },
    { "name": "standby", "url": "https://127.0.0.1:8443", "enabled": false }
  ],
  "h2c_upstream": true
}`
	if _, err := ValidateProxyRulesRaw(raw); err != nil {
		t.Fatalf("expected disabled https upstream to be ignored: %v", err)
	}
}

func TestValidateProxyRulesRawAllowsEmptyConfig(t *testing.T) {
	cfg, err := ValidateProxyRulesRaw(`{}`)
	if err != nil {
		t.Fatalf("ValidateProxyRulesRaw(empty): %v", err)
	}
	if len(cfg.Upstreams) != 0 {
		t.Fatalf("upstreams=%#v", cfg.Upstreams)
	}
	if cfg.DefaultRoute != nil {
		t.Fatalf("default_route=%#v want=nil", cfg.DefaultRoute)
	}
}

func TestInitProxyRuntimeAllowsEmptyConfigButRouteResolutionFails(t *testing.T) {
	tmp := t.TempDir()
	proxyPath := filepath.Join(tmp, "proxy.json")
	if err := os.WriteFile(proxyPath, []byte("{}\n"), 0o644); err != nil {
		t.Fatalf("write proxy.json: %v", err)
	}

	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime(empty): %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://proxy.local/", nil)
	if _, err := resolveProxyRouteDecision(req, currentProxyConfig(), proxyRuntimeHealth()); err == nil {
		t.Fatal("expected missing proxy route error")
	} else if !strings.Contains(err.Error(), "no proxy route matched") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestProxyRulesApplyAndRollback(t *testing.T) {
	tmp := t.TempDir()
	proxyPath := filepath.Join(tmp, "proxy.json")
	initial := `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8081", "weight": 1, "enabled": true }
  ],
  "dial_timeout": 5,
  "response_header_timeout": 10,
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
  "health_check_timeout_sec": 2
}`
	if err := os.WriteFile(proxyPath, []byte(initial), 0o644); err != nil {
		t.Fatalf("write initial proxy.json: %v", err)
	}
	initConfigDBStoreForTest(t)
	importProxyRuntimeDBForTest(t, initial)

	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}
	_, etag, cfg, _, depth := ProxyRulesSnapshot()
	if etag == "" {
		t.Fatal("etag should not be empty")
	}
	if depth != 0 {
		t.Fatalf("initial rollback depth=%d want=0", depth)
	}
	if len(cfg.Upstreams) != 1 || cfg.Upstreams[0].URL != "http://127.0.0.1:8081" {
		t.Fatalf("initial upstreams=%#v", cfg.Upstreams)
	}

	next := strings.Replace(initial, "127.0.0.1:8081", "127.0.0.1:8082", 1)
	next = strings.Replace(next, `"force_http2": false`, `"force_http2": true`, 1)
	newETag, newCfg, err := ApplyProxyRulesRaw(etag, next)
	if err != nil {
		t.Fatalf("ApplyProxyRulesRaw: %v", err)
	}
	initialPrepared, err := prepareProxyRulesRaw(initial)
	if err != nil {
		t.Fatalf("prepareProxyRulesRaw(initial): %v", err)
	}
	if newETag == etag {
		t.Fatal("etag should change after update")
	}
	if !newCfg.ForceHTTP2 {
		t.Fatal("force_http2 should be true after apply")
	}
	if len(newCfg.Upstreams) != 1 || newCfg.Upstreams[0].URL != "http://127.0.0.1:8082" {
		t.Fatalf("updated upstreams=%#v", newCfg.Upstreams)
	}
	preview, err := ProxyRollbackPreview()
	if err != nil {
		t.Fatalf("ProxyRollbackPreview: %v", err)
	}
	if preview.Raw != initialPrepared.raw {
		t.Fatalf("preview raw mismatch: %q", preview.Raw)
	}
	if preview.ETag != etag {
		t.Fatalf("preview etag=%q want=%q", preview.ETag, etag)
	}
	_, _, _, _, depth = ProxyRulesSnapshot()
	if depth != 1 {
		t.Fatalf("preview should not consume rollback stack, depth=%d", depth)
	}

	if _, _, err := ApplyProxyRulesRaw("stale-etag", next); err == nil {
		t.Fatal("expected etag conflict")
	}

	rolledETag, rolledCfg, _, err := RollbackProxyRules()
	if err != nil {
		t.Fatalf("RollbackProxyRules: %v", err)
	}
	if rolledETag == "" {
		t.Fatal("rollback etag should not be empty")
	}
	if len(rolledCfg.Upstreams) != 1 || rolledCfg.Upstreams[0].URL != "http://127.0.0.1:8081" {
		t.Fatalf("rolled upstreams=%#v", rolledCfg.Upstreams)
	}
	if rolledCfg.ForceHTTP2 {
		t.Fatal("force_http2 should be false after rollback")
	}
	if _, err := ProxyRollbackPreview(); err == nil {
		t.Fatal("expected empty rollback preview after rollback consumed only snapshot")
	}
}

func TestProxyRulesApplyAndRollbackPersistNormalizedDB(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "store.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer func() {
		_ = InitLogsStatsStore(false, "", 0)
	}()

	proxyPath := filepath.Join(tmp, "proxy.json")
	initial := `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8081", "weight": 1, "enabled": true }
  ]
}`
	if err := os.WriteFile(proxyPath, []byte(initial), 0o644); err != nil {
		t.Fatalf("write initial proxy.json: %v", err)
	}
	importProxyRuntimeDBForTest(t, initial)
	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}
	active, rec, found, err := getLogsStatsStore().loadActiveProxyConfig()
	if err != nil {
		t.Fatalf("loadActiveProxyConfig: %v", err)
	}
	if !found {
		t.Fatal("normalized proxy config should be imported before startup")
	}
	if rec.Generation != 1 {
		t.Fatalf("generation=%d want 1", rec.Generation)
	}
	if len(active.Upstreams) != 1 || !strings.Contains(active.Upstreams[0].URL, "8081") {
		t.Fatalf("active upstreams after seed=%#v want 8081", active.Upstreams)
	}
	_, etag, _, _, _ := ProxyRulesSnapshot()
	next := strings.Replace(initial, "127.0.0.1:8081", "127.0.0.1:8082", 1)
	if _, _, err := ApplyProxyRulesRaw(etag, next); err != nil {
		t.Fatalf("ApplyProxyRulesRaw: %v", err)
	}
	active, rec, found, err = getLogsStatsStore().loadActiveProxyConfig()
	if err != nil {
		t.Fatalf("loadActiveProxyConfig after apply: %v", err)
	}
	if !found {
		t.Fatal("normalized proxy config should exist after apply")
	}
	if rec.Generation != 2 {
		t.Fatalf("generation=%d want 2", rec.Generation)
	}
	if len(active.Upstreams) != 1 || !strings.Contains(active.Upstreams[0].URL, "8082") {
		t.Fatalf("active upstreams after apply=%#v want 8082", active.Upstreams)
	}
	if _, _, _, err := RollbackProxyRules(); err != nil {
		t.Fatalf("RollbackProxyRules: %v", err)
	}
	active, rec, found, err = getLogsStatsStore().loadActiveProxyConfig()
	if err != nil {
		t.Fatalf("loadActiveProxyConfig after rollback: %v", err)
	}
	if !found {
		t.Fatal("normalized proxy config should exist after rollback")
	}
	if rec.Generation != 3 {
		t.Fatalf("generation=%d want 3", rec.Generation)
	}
	if rec.RestoredFromVersionID == 0 {
		t.Fatal("rollback generation should record restored_from_version_id")
	}
	if len(active.Upstreams) != 1 || !strings.Contains(active.Upstreams[0].URL, "8081") {
		t.Fatalf("active upstreams after rollback=%#v want 8081", active.Upstreams)
	}
}

func TestInitProxyRuntimeUsesDBBlobBeforeSeedFile(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "store.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	defer func() {
		_ = InitLogsStatsStore(false, "", 0)
	}()

	proxyPath := filepath.Join(tmp, "proxy.json")
	fileRaw := `{"upstreams":[{"name":"file","url":"http://127.0.0.1:8081","weight":1,"enabled":true}]}`
	dbRaw := `{"upstreams":[{"name":"db","url":"http://127.0.0.1:8082","weight":1,"enabled":true}]}`
	if err := os.WriteFile(proxyPath, []byte(fileRaw), 0o644); err != nil {
		t.Fatalf("write proxy seed: %v", err)
	}
	prepared, err := prepareProxyRulesRaw(dbRaw)
	if err != nil {
		t.Fatalf("prepare db raw: %v", err)
	}
	if err := getLogsStatsStore().UpsertConfigBlob(proxyRulesConfigBlobKey, []byte(prepared.raw), prepared.etag, time.Now().UTC()); err != nil {
		t.Fatalf("upsert proxy_rules: %v", err)
	}
	seedUpstreamRuntimeDBForTest(t, prepared.cfg)

	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}
	_, _, cfg, _, _ := ProxyRulesSnapshot()
	if len(cfg.Upstreams) != 1 || cfg.Upstreams[0].Name != "db" {
		t.Fatalf("upstreams=%#v want db blob", cfg.Upstreams)
	}
}

func TestProxyProbe(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})}
	go func() {
		_ = srv.Serve(ln)
	}()
	defer func() {
		_ = srv.Close()
	}()

	raw := `{
  "upstreams": [
    { "name": "primary", "url": "http://` + ln.Addr().String() + `", "weight": 1, "enabled": true }
  ],
  "dial_timeout": 5,
  "response_header_timeout": 10,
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
  "health_check_path": "/",
  "health_check_interval_sec": 15,
  "health_check_timeout_sec": 2
}`

	cfg, addr, latency, err := ProxyProbe(raw, "", 2*time.Second)
	if err != nil {
		t.Fatalf("ProxyProbe: %v", err)
	}
	if len(cfg.Upstreams) == 0 || cfg.Upstreams[0].URL == "" {
		t.Fatal("probe should return proxy config")
	}
	if addr == "" {
		t.Fatal("probe address should not be empty")
	}
	if latency < 0 {
		t.Fatalf("latency=%d", latency)
	}
}

func TestProxyProbeUsesDefaultRouteTarget(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})}
	go func() {
		_ = srv.Serve(ln)
	}()
	defer func() {
		_ = srv.Close()
	}()

	raw := fmt.Sprintf(`{
  "upstreams": [
    { "name": "primary", "url": "http://%s", "weight": 1, "enabled": true }
  ],
  "dial_timeout": 5,
  "response_header_timeout": 10,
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
  "health_check_path": "/",
  "health_check_interval_sec": 15,
  "health_check_timeout_sec": 2,
  "default_route": {
    "name": "default",
    "enabled": true,
    "action": {
      "upstream": "primary"
    }
  }
}`, ln.Addr().String())

	cfg, addr, latency, err := ProxyProbe(raw, "", 2*time.Second)
	if err != nil {
		t.Fatalf("ProxyProbe: %v", err)
	}
	if cfg.DefaultRoute == nil || cfg.DefaultRoute.Action.Upstream != "primary" {
		t.Fatalf("probe should preserve default_route target: %#v", cfg.DefaultRoute)
	}
	if addr != ln.Addr().String() {
		t.Fatalf("probe addr=%q want=%q", addr, ln.Addr().String())
	}
	if latency < 0 {
		t.Fatalf("latency=%d", latency)
	}
}

func TestProxyProbeUsesNamedUpstreamTarget(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})}
	go func() {
		_ = srv.Serve(ln)
	}()
	defer func() {
		_ = srv.Close()
	}()

	raw := fmt.Sprintf(`{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:18080", "weight": 1, "enabled": true },
    { "name": "target", "url": "http://%s", "weight": 1, "enabled": true }
  ]
}`, ln.Addr().String())

	_, addr, latency, err := ProxyProbe(raw, "target", 2*time.Second)
	if err != nil {
		t.Fatalf("ProxyProbe(target): %v", err)
	}
	if addr != ln.Addr().String() {
		t.Fatalf("probe addr=%q want=%q", addr, ln.Addr().String())
	}
	if latency < 0 {
		t.Fatalf("latency=%d", latency)
	}
}

func TestProxyProbeRejectsStaticUpstreamTargets(t *testing.T) {
	raw := `{
  "upstreams": [
    { "name": "docs", "url": "static://docs-static", "weight": 1, "enabled": true }
  ]
}`

	_, addr, _, err := ProxyProbe(raw, "docs", 2*time.Second)
	if err == nil {
		t.Fatal("expected static probe error")
	}
	if !strings.Contains(err.Error(), "static upstream targets do not support network probing") {
		t.Fatalf("unexpected error: %v", err)
	}
	if addr != "static://docs-static" {
		t.Fatalf("probe addr=%q want=%q", addr, "static://docs-static")
	}
}

func TestProxyProbeSupportsFCGIUnixSocketTargets(t *testing.T) {
	socketPath := filepath.Join(t.TempDir(), "php-fpm.sock")
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	raw := `{
  "upstreams": [
    { "name": "php", "url": "fcgi:///` + filepath.ToSlash(socketPath) + `", "weight": 1, "enabled": true }
  ]
}`

	_, addr, latency, err := ProxyProbe(raw, "php", 2*time.Second)
	if err != nil {
		t.Fatalf("ProxyProbe(php unix): %v", err)
	}
	if addr != socketPath {
		t.Fatalf("probe addr=%q want=%q", addr, socketPath)
	}
	if latency < 0 {
		t.Fatalf("latency=%d", latency)
	}
}

func TestPrepareProxyRulesRawDoesNotBindConfiguredUpstreamToVhost(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()

	tmp := t.TempDir()
	proxyPath := filepath.Join(tmp, "proxy.json")
	currentRaw := `{
  "upstreams": [
    { "name": "app", "url": "http://127.0.0.1:8080", "weight": 1, "enabled": true }
  ]
}`
	if err := os.WriteFile(proxyPath, []byte(currentRaw), 0o600); err != nil {
		t.Fatalf("write proxy: %v", err)
	}
	if err := InitProxyRuntime(proxyPath, 2); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	vhosts := VhostConfigFile{
		Vhosts: []VhostConfig{
			{
				Name:               "app",
				Mode:               "php-fpm",
				Hostname:           "127.0.0.1",
				ListenPort:         9401,
				DocumentRoot:       "data/runtime-sites/php-site/public",
				RuntimeID:          "php83",
				GeneratedTarget:    "vhost-1",
				LinkedUpstreamName: "app",
			},
		},
	}

	nextRaw := `{}`
	prepared, err := prepareProxyRulesRawWithSitesAndVhosts(nextRaw, SiteConfigFile{}, vhosts)
	if err != nil {
		t.Fatalf("prepareProxyRulesRawWithSitesAndVhosts: %v", err)
	}
	if _, ok := findProxyUpstreamByName(prepared.effectiveCfg.Upstreams, "app"); ok {
		t.Fatal("configured upstream app should not be synthesized from linked_upstream_name")
	}
	if _, ok := findProxyUpstreamByName(prepared.effectiveCfg.Upstreams, "vhost-1"); !ok {
		t.Fatal("generated vhost upstream missing")
	}
	if _, ok := findProxyRouteByName(prepared.effectiveCfg.Routes, "vhost:app"); ok {
		t.Fatal("vhost runtime listener must not synthesize a Host-header route")
	}
}

func TestBuildProxyTransportUsesH2CPriorKnowledge(t *testing.T) {
	sawMajor := make(chan int, 1)
	server := httptest.NewServer(h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case sawMajor <- r.ProtoMajor:
		default:
		}
		w.WriteHeader(http.StatusNoContent)
	}), &http2.Server{}))
	defer server.Close()

	cfg, err := ValidateProxyRulesRaw(`{
  "upstreams": [
    { "name": "primary", "url": "` + server.URL + `", "weight": 1, "enabled": true }
  ],
  "force_http2": true,
  "h2c_upstream": true,
  "health_check_path": "/healthz"
}`)
	if err != nil {
		t.Fatalf("ValidateProxyRulesRaw: %v", err)
	}

	client := &http.Client{Transport: buildProxyTransport(cfg)}
	resp, err := client.Get(server.URL + "/bench")
	if err != nil {
		t.Fatalf("client.Get: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("unexpected status: %d", resp.StatusCode)
	}

	select {
	case major := <-sawMajor:
		if major != 2 {
			t.Fatalf("proto major=%d want=2", major)
		}
	default:
		t.Fatal("expected upstream request to be observed")
	}
}

func TestProxyHealthCheckRequestSupportsH2CUpstream(t *testing.T) {
	server := httptest.NewServer(h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		if r.ProtoMajor != 2 {
			t.Fatalf("proto major=%d want=2", r.ProtoMajor)
		}
		w.WriteHeader(http.StatusOK)
	}), &http2.Server{}))
	defer server.Close()

	cfg, _, _, _, err := parseProxyRulesRaw(`{
  "upstreams": [
    { "name": "primary", "url": "`+server.URL+`", "weight": 1, "enabled": true }
  ],
  "h2c_upstream": true,
  "health_check_path": "/healthz"
}`, SiteConfigFile{}, VhostConfigFile{})
	if err != nil {
		t.Fatalf("parseProxyRulesRaw: %v", err)
	}

	statusCode, _, err := checkProxyBackendHealth(cfg, mustURL(server.URL), proxyGlobalTransportProfile(cfg, proxyHTTP2ModeH2C))
	if err != nil {
		t.Fatalf("checkProxyBackendHealth: %v", err)
	}
	if statusCode != http.StatusOK {
		t.Fatalf("status=%d want=%d", statusCode, http.StatusOK)
	}
}

func TestValidateProxyRulesRawRejectsHealthCheckHeadersWithoutPath(t *testing.T) {
	raw := `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8080", "enabled": true }
  ],
  "health_check_headers": {
    "X-Health-Token": "ready"
  }
}`
	if _, err := ValidateProxyRulesRaw(raw); err == nil {
		t.Fatal("expected health_check_headers without health_check_path to fail")
	}
}

func TestValidateProxyRulesRawRejectsHealthCheckExpectedBodyAndRegexTogether(t *testing.T) {
	raw := `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8080", "enabled": true }
  ],
  "health_check_path": "/healthz",
  "health_check_expected_body": "ok",
  "health_check_expected_body_regex": "ready"
}`
	if _, err := ValidateProxyRulesRaw(raw); err == nil {
		t.Fatal("expected mutually exclusive health-check body matchers to fail")
	}
}

func TestValidateProxyRulesRawRejectsInvalidHealthCheckExpectedBodyRegex(t *testing.T) {
	raw := `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8080", "enabled": true }
  ],
  "health_check_path": "/healthz",
  "health_check_expected_body_regex": "["
}`
	if _, err := ValidateProxyRulesRaw(raw); err == nil {
		t.Fatal("expected invalid health-check regex to fail")
	}
}

func TestProxyHealthCheckRequestSupportsHeadersAndExpectedBody(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		if got := r.Header.Get("X-Health-Token"); got != "ready" {
			t.Fatalf("x-health-token=%q want=ready", got)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer smoke" {
			t.Fatalf("authorization=%q want=%q", got, "Bearer smoke")
		}
		_, _ = w.Write([]byte("state=ready\n"))
	}))
	defer server.Close()

	cfg, _, _, _, err := parseProxyRulesRaw(`{
  "upstreams": [
    { "name": "primary", "url": "`+server.URL+`", "weight": 1, "enabled": true }
  ],
  "health_check_path": "/healthz",
  "health_check_headers": {
    "X-Health-Token": "ready",
    "Authorization": "Bearer smoke"
  },
  "health_check_expected_body": "state=ready"
}`, SiteConfigFile{}, VhostConfigFile{})
	if err != nil {
		t.Fatalf("parseProxyRulesRaw: %v", err)
	}

	statusCode, latencyMS, err := checkProxyBackendHealth(cfg, mustURL(server.URL), proxyGlobalTransportProfile(cfg, proxyHTTP2ModeDefault))
	if err != nil {
		t.Fatalf("checkProxyBackendHealth: %v", err)
	}
	if statusCode != http.StatusOK {
		t.Fatalf("status=%d want=%d", statusCode, http.StatusOK)
	}
	if latencyMS < 0 {
		t.Fatalf("latency=%d", latencyMS)
	}

	backends, err := buildProxyBackendStates(cfg, nil)
	if err != nil {
		t.Fatalf("buildProxyBackendStates: %v", err)
	}
	monitor := &upstreamHealthMonitor{
		cfg:      cfg,
		backends: backends,
		status:   upstreamHealthStatus{Status: "disabled"},
	}
	monitor.applyConfigLocked(cfg)
	status := monitor.Snapshot()
	if got := status.HealthCheckHeaders["X-Health-Token"]; got != "ready" {
		t.Fatalf("status health header=%q want=ready", got)
	}
	if !status.HealthCheckExpectedBodyConfigured {
		t.Fatal("expected body matcher should be visible in status")
	}
	if status.HealthCheckExpectedBodyRegexConfigured {
		t.Fatal("unexpected regex matcher flag in status")
	}
}

func TestProxyHealthCheckRequestSupportsExpectedBodyRegex(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("version=2026.04.16\nready=true\n"))
	}))
	defer server.Close()

	cfg, _, _, _, err := parseProxyRulesRaw(`{
  "upstreams": [
    { "name": "primary", "url": "`+server.URL+`", "weight": 1, "enabled": true }
  ],
  "health_check_path": "/healthz",
  "health_check_expected_body_regex": "ready=true"
}`, SiteConfigFile{}, VhostConfigFile{})
	if err != nil {
		t.Fatalf("parseProxyRulesRaw: %v", err)
	}

	statusCode, _, err := checkProxyBackendHealth(cfg, mustURL(server.URL), proxyGlobalTransportProfile(cfg, proxyHTTP2ModeDefault))
	if err != nil {
		t.Fatalf("checkProxyBackendHealth: %v", err)
	}
	if statusCode != http.StatusOK {
		t.Fatalf("status=%d want=%d", statusCode, http.StatusOK)
	}
}

func TestEnrollmentAndHealthCheckRedirectsStayOnOrigin(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("unexpected request to another origin")
		w.WriteHeader(http.StatusOK)
	}))
	defer other.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/local":
			http.Redirect(w, r, "/ready", http.StatusTemporaryRedirect)
		case "/other":
			http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusTemporaryRedirect)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer server.Close()
	for _, path := range []string{"/local", "/other", "/loop"} {
		status, _, err := sendEdgeDeviceEnrollment(context.Background(), server.URL+path, "test", edgeDeviceEnrollmentWireRequest{})
		if (err == nil) != (path == "/local") || (err == nil && status != http.StatusOK) {
			t.Errorf("enrollment %s status=%d err=%v", path, status, err)
		}
		cfg := normalizeProxyRulesConfig(ProxyRulesConfig{HealthCheckPath: path})
		status, _, err = checkProxyBackendHealth(cfg, mustURL(server.URL), proxyGlobalTransportProfile(cfg, proxyHTTP2ModeDefault))
		want := http.StatusOK
		if path == "/other" {
			want = http.StatusTemporaryRedirect // the backend's own answer
		}
		if path == "/loop" {
			want = 0 // the checks never reach an answer
		}
		if (err != nil) != (want == 0) || status != want {
			t.Errorf("health check %s status=%d err=%v, want %d", path, status, err, want)
		}
	}
}

func TestProxyHealthCheckRequestFailsWhenExpectedBodyDoesNotMatch(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("state=starting\n"))
	}))
	defer server.Close()

	cfg, _, _, _, err := parseProxyRulesRaw(`{
  "upstreams": [
    { "name": "primary", "url": "`+server.URL+`", "weight": 1, "enabled": true }
  ],
  "health_check_path": "/healthz",
  "health_check_expected_body": "state=ready"
}`, SiteConfigFile{}, VhostConfigFile{})
	if err != nil {
		t.Fatalf("parseProxyRulesRaw: %v", err)
	}

	statusCode, latencyMS, err := checkProxyBackendHealth(cfg, mustURL(server.URL), proxyGlobalTransportProfile(cfg, proxyHTTP2ModeDefault))
	if err == nil {
		t.Fatal("expected health-check body mismatch to fail")
	}
	if !strings.Contains(err.Error(), "expected text") {
		t.Fatalf("unexpected error: %v", err)
	}
	if statusCode != http.StatusOK {
		t.Fatalf("status=%d want=%d", statusCode, http.StatusOK)
	}
	if latencyMS < 0 {
		t.Fatalf("latency=%d", latencyMS)
	}
}

func TestValidateProxyRulesRawRejectsUpstreamTLSOnHTTPUpstream(t *testing.T) {
	raw := `{
  "upstreams": [
    {
      "name": "primary",
      "url": "http://127.0.0.1:8080",
      "enabled": true,
      "tls": {
        "server_name": "backend.internal"
      }
    }
  ]
}`
	if _, err := ValidateProxyRulesRaw(raw); err == nil {
		t.Fatal("expected upstream tls on non-https upstream to fail")
	}
}

func TestCheckProxyBackendHealthSupportsPerUpstreamTLSBundleAndSNI(t *testing.T) {
	certFile, keyFile := writeSiteTestTLSFiles(t, []string{"backend.internal"})
	serverCert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatalf("load server key pair: %v", err)
	}
	var seenServerName string
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		_, _ = w.Write([]byte("ok"))
	}))
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			seenServerName = chi.ServerName
			return &tls.Config{
				MinVersion:   tls.VersionTLS12,
				Certificates: []tls.Certificate{serverCert},
			}, nil
		},
	}
	server.StartTLS()
	defer server.Close()

	raw := fmt.Sprintf(`{
  "upstreams": [
    {
      "name": "primary",
      "url": %q,
      "enabled": true,
      "tls": {
        "server_name": "backend.internal",
        "ca_bundle": %q,
        "min_version": "tls1.2",
        "max_version": "tls1.3"
      }
    }
  ],
  "health_check_path": "/healthz"
}`, server.URL, certFile)
	cfg, _, _, _, err := parseProxyRulesRaw(raw, SiteConfigFile{}, VhostConfigFile{})
	if err != nil {
		t.Fatalf("parseProxyRulesRaw: %v", err)
	}
	profile := proxyConfiguredUpstreamTransportProfile(cfg, &cfg.Upstreams[0], cfg.Upstreams[0].HTTP2Mode)
	statusCode, _, err := checkProxyBackendHealth(cfg, mustURL(server.URL), profile)
	if err != nil {
		t.Fatalf("checkProxyBackendHealth: %v", err)
	}
	if statusCode != http.StatusOK {
		t.Fatalf("status=%d want=%d", statusCode, http.StatusOK)
	}
	if seenServerName != "backend.internal" {
		t.Fatalf("server name=%q want=backend.internal", seenServerName)
	}
}

func TestProxyConfiguredUpstreamTransportProfilePrefersPerUpstreamClientCertPair(t *testing.T) {
	globalCertFile, globalKeyFile := writeSiteTestTLSFiles(t, []string{"global.internal"})
	upstreamCertFile, upstreamKeyFile := writeSiteTestTLSFiles(t, []string{"upstream.internal"})
	cfg, _, _, _, err := parseProxyRulesRaw(fmt.Sprintf(`{
  "upstreams": [
    {
      "name": "primary",
      "url": "https://backend.internal:8443",
      "enabled": true,
      "tls": {
        "client_cert": %q,
        "client_key": %q
      }
    }
  ],
  "tls_client_cert": %q,
  "tls_client_key": %q
}`, upstreamCertFile, upstreamKeyFile, globalCertFile, globalKeyFile), SiteConfigFile{}, VhostConfigFile{})
	if err != nil {
		t.Fatalf("parseProxyRulesRaw: %v", err)
	}

	profile := proxyConfiguredUpstreamTransportProfile(cfg, &cfg.Upstreams[0], cfg.Upstreams[0].HTTP2Mode)
	tlsCfg, err := buildProxyTLSClientConfigForProfile(profile.TLS)
	if err != nil {
		t.Fatalf("buildProxyTLSClientConfigForProfile: %v", err)
	}
	if len(tlsCfg.Certificates) != 1 {
		t.Fatalf("certificates=%d want=1", len(tlsCfg.Certificates))
	}
	expected, err := tls.LoadX509KeyPair(upstreamCertFile, upstreamKeyFile)
	if err != nil {
		t.Fatalf("load expected upstream key pair: %v", err)
	}
	if len(expected.Certificate) == 0 || len(tlsCfg.Certificates[0].Certificate) == 0 {
		t.Fatal("expected certificate chain to be loaded")
	}
	if !bytes.Equal(tlsCfg.Certificates[0].Certificate[0], expected.Certificate[0]) {
		t.Fatal("expected per-upstream client certificate to override global certificate")
	}
}

func TestServeProxyRoutesToDirectH2CUpstream(t *testing.T) {
	sawMajor := make(chan int, 1)
	server := httptest.NewServer(h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case sawMajor <- r.ProtoMajor:
		default:
		}
		w.Header().Set("X-Upstream-Proto", r.Proto)
		w.WriteHeader(http.StatusNoContent)
	}), &http2.Server{}))
	defer server.Close()

	tmp := t.TempDir()
	proxyPath := filepath.Join(tmp, "proxy.json")
	raw := `{
  "upstreams": [
    { "name": "primary", "url": "` + server.URL + `", "weight": 1, "enabled": true }
  ],
  "h2c_upstream": true,
  "routes": [
    {
      "name": "bench",
      "match": {
        "path": { "type": "prefix", "value": "/bench" }
      },
      "action": {
        "upstream": "primary"
      }
    }
  ]
}`
	if err := os.WriteFile(proxyPath, []byte(raw), 0o644); err != nil {
		t.Fatalf("write proxy.json: %v", err)
	}
	if err := InitProxyRuntime(proxyPath, 1); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://proxy.local/bench", nil)
	req.Host = "proxy.local"
	decision, err := resolveProxyRouteDecision(req, currentProxyConfig(), proxyRuntimeHealth())
	if err != nil {
		t.Fatalf("resolveProxyRouteDecision: %v", err)
	}
	req = req.WithContext(withProxyRouteDecision(req.Context(), decision))
	rec := httptest.NewRecorder()
	ServeProxy(rec, req)
	resp := rec.Result()
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status=%d want=%d body=%s", resp.StatusCode, http.StatusNoContent, rec.Body.String())
	}
	if got := resp.Header.Get("X-Upstream-Proto"); !strings.HasPrefix(got, "HTTP/2") {
		t.Fatalf("x-upstream-proto=%q", got)
	}
	select {
	case major := <-sawMajor:
		if major != 2 {
			t.Fatalf("proto major=%d want=2", major)
		}
	default:
		t.Fatal("expected route request to hit upstream")
	}
}

func TestValidateProxyRulesRawAllowsMixedPerUpstreamHTTP2Topologies(t *testing.T) {
	raw := `{
  "tls_insecure_skip_verify": true,
  "upstreams": [
    { "name": "tls", "url": "https://127.0.0.1:8443", "enabled": true, "http2_mode": "force_attempt" },
    { "name": "h2c", "url": "http://127.0.0.1:8080", "enabled": true, "http2_mode": "h2c_prior_knowledge" }
  ]
}`
	if _, err := ValidateProxyRulesRaw(raw); err != nil {
		t.Fatalf("expected mixed upstream http2 modes to validate: %v", err)
	}
}

func TestValidateProxyRulesRawRejectsRouteH2COverrideForHTTPSUpstream(t *testing.T) {
	raw := `{
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:8080", "weight": 1, "enabled": true }
  ],
  "routes": [
    {
      "name": "bad-h2c",
      "match": {
        "path": { "type": "prefix", "value": "/bad" }
      },
      "action": {
        "upstream": "primary",
        "upstream_http2_mode": "h2c_prior_knowledge"
      }
    }
  ]
}`
	if _, err := ValidateProxyRulesRaw(raw); err == nil || !strings.Contains(err.Error(), "is not supported on route targets") {
		t.Fatalf("expected route h2c https validation error, got: %v", err)
	}
}

func TestServeProxyRoutesMixedHTTP2Topologies(t *testing.T) {
	tlsProto := make(chan string, 1)
	tlsServer := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case tlsProto <- r.Proto:
		default:
		}
		w.Header().Set("X-Upstream-Proto", r.Proto)
		w.WriteHeader(http.StatusNoContent)
	}))
	tlsServer.EnableHTTP2 = true
	tlsServer.StartTLS()
	defer tlsServer.Close()

	h2cProto := make(chan string, 1)
	h2cServer := httptest.NewServer(h2c.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case h2cProto <- r.Proto:
		default:
		}
		w.Header().Set("X-Upstream-Proto", r.Proto)
		w.WriteHeader(http.StatusNoContent)
	}), &http2.Server{}))
	defer h2cServer.Close()

	tmp := t.TempDir()
	proxyPath := filepath.Join(tmp, "proxy.json")
	raw := `{
  "tls_insecure_skip_verify": true,
  "upstreams": [
    { "name": "tls", "url": "` + tlsServer.URL + `", "enabled": true, "http2_mode": "force_attempt" },
    { "name": "h2c", "url": "` + h2cServer.URL + `", "enabled": true, "http2_mode": "h2c_prior_knowledge" }
  ],
  "routes": [
    {
      "name": "tls-route",
      "match": {
        "path": { "type": "prefix", "value": "/tls" }
      },
      "action": {
        "upstream": "tls"
      }
    },
    {
      "name": "h2c-route",
      "match": {
        "path": { "type": "prefix", "value": "/h2c" }
      },
      "action": {
        "upstream": "h2c"
      }
    }
  ]
}`
	if err := os.WriteFile(proxyPath, []byte(raw), 0o644); err != nil {
		t.Fatalf("write proxy.json: %v", err)
	}
	if err := InitProxyRuntime(proxyPath, 1); err != nil {
		t.Fatalf("InitProxyRuntime: %v", err)
	}

	t.Run("tls upstream", func(t *testing.T) {
		cfg := currentProxyConfig()
		if got := cfg.Upstreams[0].HTTP2Mode; got != proxyHTTP2ModeForceAttempt {
			t.Fatalf("tls upstream http2_mode=%q", got)
		}
		req := httptest.NewRequest(http.MethodGet, "http://proxy.local/tls", nil)
		req.Host = "proxy.local"
		decision, err := resolveProxyRouteDecision(req, currentProxyConfig(), proxyRuntimeHealth())
		if err != nil {
			t.Fatalf("resolveProxyRouteDecision: %v", err)
		}
		if decision.SelectedTransportKey == "" {
			t.Fatal("expected selected transport key for tls route")
		}
		if decision.SelectedHTTP2Mode != proxyHTTP2ModeForceAttempt {
			t.Fatalf("tls selected http2 mode=%q", decision.SelectedHTTP2Mode)
		}
		profiles, err := proxyTransportProfileCatalog(currentProxyConfig())
		if err != nil {
			t.Fatalf("proxyTransportProfileCatalog: %v", err)
		}
		if _, ok := profiles[decision.SelectedTransportKey]; !ok {
			t.Fatalf("missing tls transport profile for key %q", decision.SelectedTransportKey)
		}
		transports, err := buildProxyTransportSet(currentProxyConfig(), profiles)
		if err != nil {
			t.Fatalf("buildProxyTransportSet: %v", err)
		}
		if _, ok := transports[decision.SelectedTransportKey]; !ok {
			t.Fatalf("missing tls transport for key %q", decision.SelectedTransportKey)
		}
		if _, ok := proxyRoundTripperForCandidate(profiles, transports, decision.SelectedTransportKey, decision.SelectedTransportKey, decision.SelectedHTTP2Mode).(*nativeHTTP2Transport); !ok {
			t.Fatalf("expected nativeHTTP2Transport for tls route")
		}
		req = req.WithContext(withProxyRouteDecision(req.Context(), decision))
		rec := httptest.NewRecorder()
		ServeProxy(rec, req)
		resp := rec.Result()
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("status=%d want=%d body=%s", resp.StatusCode, http.StatusNoContent, rec.Body.String())
		}
		if got := resp.Header.Get("X-Upstream-Proto"); !strings.HasPrefix(got, "HTTP/2") {
			t.Fatalf("tls x-upstream-proto=%q", got)
		}
		select {
		case proto := <-tlsProto:
			if !strings.HasPrefix(proto, "HTTP/2") {
				t.Fatalf("tls proto=%q", proto)
			}
		default:
			t.Fatal("expected tls upstream request to be observed")
		}
	})

	t.Run("h2c upstream", func(t *testing.T) {
		cfg := currentProxyConfig()
		if got := cfg.Upstreams[1].HTTP2Mode; got != proxyHTTP2ModeH2C {
			t.Fatalf("h2c upstream http2_mode=%q", got)
		}
		req := httptest.NewRequest(http.MethodGet, "http://proxy.local/h2c", nil)
		req.Host = "proxy.local"
		decision, err := resolveProxyRouteDecision(req, currentProxyConfig(), proxyRuntimeHealth())
		if err != nil {
			t.Fatalf("resolveProxyRouteDecision: %v", err)
		}
		if decision.SelectedTransportKey == "" {
			t.Fatal("expected selected transport key for h2c route")
		}
		if decision.SelectedHTTP2Mode != proxyHTTP2ModeH2C {
			t.Fatalf("h2c selected http2 mode=%q", decision.SelectedHTTP2Mode)
		}
		profiles, err := proxyTransportProfileCatalog(currentProxyConfig())
		if err != nil {
			t.Fatalf("proxyTransportProfileCatalog: %v", err)
		}
		if _, ok := profiles[decision.SelectedTransportKey]; !ok {
			t.Fatalf("missing h2c transport profile for key %q", decision.SelectedTransportKey)
		}
		transports, err := buildProxyTransportSet(currentProxyConfig(), profiles)
		if err != nil {
			t.Fatalf("buildProxyTransportSet: %v", err)
		}
		if _, ok := transports[decision.SelectedTransportKey]; !ok {
			t.Fatalf("missing h2c transport for key %q", decision.SelectedTransportKey)
		}
		if _, ok := transports[decision.SelectedTransportKey].(*nativeHTTP2Transport); !ok {
			t.Fatalf("selected h2c transport key %q does not map to native http2 transport", decision.SelectedTransportKey)
		}
		if _, ok := proxyRoundTripperForCandidate(profiles, transports, decision.SelectedTransportKey, decision.SelectedTransportKey, decision.SelectedHTTP2Mode).(*nativeHTTP2Transport); !ok {
			t.Fatalf("expected nativeHTTP2Transport for h2c route")
		}
		req = req.WithContext(withProxyRouteDecision(req.Context(), decision))
		rec := httptest.NewRecorder()
		ServeProxy(rec, req)
		resp := rec.Result()
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("status=%d want=%d body=%s", resp.StatusCode, http.StatusNoContent, rec.Body.String())
		}
		if got := resp.Header.Get("X-Upstream-Proto"); !strings.HasPrefix(got, "HTTP/2") {
			t.Fatalf("h2c x-upstream-proto=%q", got)
		}
		select {
		case proto := <-h2cProto:
			if !strings.HasPrefix(proto, "HTTP/2") {
				t.Fatalf("h2c proto=%q", proto)
			}
		default:
			t.Fatal("expected h2c upstream request to be observed")
		}
	})
}

func TestProxyRoundTripperForCandidateDoesNotFallbackToDefaultTransport(t *testing.T) {
	rt := proxyRoundTripperForCandidate(nil, nil, "missing", "", proxyHTTP2ModeDefault)
	if _, ok := rt.(proxyStaticErrorTransport); !ok {
		t.Fatalf("transport=%T want proxyStaticErrorTransport", rt)
	}
	req := httptest.NewRequest(http.MethodGet, "http://backend.example/", nil)
	if _, err := rt.RoundTrip(req); err == nil {
		t.Fatal("RoundTrip succeeded for missing proxy transport")
	}
}

func TestUpstreamHealthMonitorStatusFollowsRequests(t *testing.T) {
	cfg := mustValidateProxyRulesRaw(t, `{
  "passive_health_enabled": true,
  "passive_failure_threshold": 1,
  "circuit_breaker_enabled": true,
  "circuit_breaker_open_sec": 30,
  "upstreams": [
    { "name": "a", "url": "http://127.0.0.1:18081", "weight": 1, "enabled": true },
    { "name": "b", "url": "http://127.0.0.1:18082", "weight": 1, "enabled": true }
  ]
}`)
	tracker := newUpstreamHealthMonitorForTest(t, cfg)
	keyA := proxyBackendLookupKey("a", "http://127.0.0.1:18081")

	byKey := func(step string) upstreamBackendStatus {
		t.Helper()
		backend, ok := tracker.BackendStatusByKey(keyA)
		if !ok {
			t.Fatalf("%s: backend status not found", step)
		}
		return backend
	}
	snapshot := func(step string) upstreamHealthStatus {
		t.Helper()
		status := tracker.Snapshot()
		if len(status.Backends) != 2 || status.Backends[0].Key != keyA {
			t.Fatalf("%s: backends=%+v", step, status.Backends)
		}
		if status.Backends[0] != byKey(step) {
			t.Fatalf("%s: list entry %+v differs from by-key entry %+v", step, status.Backends[0], byKey(step))
		}
		return status
	}

	if _, ok := tracker.AcquireTarget(keyA); !ok {
		t.Fatal("AcquireTarget refused a healthy backend")
	}
	if got := byKey("acquire"); got.InFlight != 1 || !got.EffectiveSelectable {
		t.Fatalf("after acquire status=%+v", got)
	}
	if got := snapshot("acquire").Backends[0]; got.InFlight != 1 {
		t.Fatalf("after acquire snapshot in_flight=%d want 1", got.InFlight)
	}

	tracker.RecordPassiveFailure(keyA, http.StatusServiceUnavailable, nil)
	if got := byKey("failure"); got.CircuitState != "open" || got.EffectiveSelectable || got.Healthy {
		t.Fatalf("after failure status=%+v", got)
	}
	if got := snapshot("failure"); got.ActiveBackends != 2 || got.HealthyBackends != 1 || got.Status != "disabled" || got.Backends[0].CircuitState != "open" {
		t.Fatalf("after failure snapshot=%+v", got)
	}

	tracker.ReleaseTarget(keyA)
	// The answer to a request that was sent before the failure.
	tracker.RecordPassiveSuccess(keyA, http.StatusOK)
	if got := byKey("late success"); got.CircuitState != "open" || got.EffectiveSelectable || got.Healthy {
		t.Fatalf("after a late success status=%+v", got)
	}

	tracker.mu.Lock()
	for _, backend := range tracker.backends {
		if backend.Key == keyA {
			backend.CircuitReopenAt, backend.PassiveRetryAt = time.Now().UTC(), time.Now().UTC()
		}
	}
	tracker.mu.Unlock()
	if _, ok := tracker.AcquireTarget(keyA); !ok {
		t.Fatal("AcquireTarget refused the trial after the wait")
	}
	tracker.RecordPassiveSuccess(keyA, http.StatusOK)
	tracker.ReleaseTarget(keyA)
	if got := byKey("recovery"); got.InFlight != 0 || got.CircuitState != "" || !got.EffectiveSelectable {
		t.Fatalf("after recovery status=%+v", got)
	}
	if got := snapshot("recovery"); got.HealthyBackends != 2 || got.Backends[0].InFlight != 0 {
		t.Fatalf("after recovery snapshot=%+v", got)
	}
	if _, ok := tracker.BackendStatusByKey("missing"); ok {
		t.Fatal("BackendStatusByKey found a backend that does not exist")
	}
}

func TestUpstreamHealthMonitorStatusIsComputedWhenRead(t *testing.T) {
	cfg := mustValidateProxyRulesRaw(t, `{
  "circuit_breaker_enabled": true,
  "circuit_breaker_open_sec": 3600,
  "upstreams": [
    { "name": "a", "url": "http://127.0.0.1:18081", "weight": 1, "enabled": true }
  ]
}`)
	tracker := newUpstreamHealthMonitorForTest(t, cfg)
	key := proxyBackendLookupKey("a", "http://127.0.0.1:18081")

	tracker.RecordPassiveFailure(key, http.StatusServiceUnavailable, nil)
	tracker.RecordPassiveFailure(key, http.StatusServiceUnavailable, nil)
	tracker.RecordPassiveFailure(key, http.StatusServiceUnavailable, nil)
	if got, _ := tracker.BackendStatusByKey(key); got.CircuitState != "open" || got.EffectiveSelectable {
		t.Fatalf("open circuit status=%+v", got)
	}

	// The reopen time passes without another request.
	tracker.mu.Lock()
	tracker.backends[0].CircuitReopenAt = time.Now().UTC().Add(-time.Second)
	tracker.mu.Unlock()

	byKey, ok := tracker.BackendStatusByKey(key)
	if !ok || !byKey.EffectiveSelectable {
		t.Fatalf("by-key status after the reopen time=%+v ok=%v", byKey, ok)
	}
	if list := tracker.Snapshot().Backends; len(list) != 1 || list[0] != byKey {
		t.Fatalf("snapshot %+v differs from by-key status %+v", list, byKey)
	}
}

func TestUpstreamHealthMonitorStatusAggregates(t *testing.T) {
	cfg := mustValidateProxyRulesRaw(t, `{
  "passive_health_enabled": true,
  "passive_failure_threshold": 1,
  "upstreams": [
    { "name": "off", "url": "http://127.0.0.1:18081", "weight": 1, "enabled": false },
    { "name": "a", "url": "http://127.0.0.1:18082", "weight": 1, "enabled": true },
    { "name": "b", "url": "http://127.0.0.1:18083", "weight": 1, "enabled": true }
  ]
}`)
	tracker := newUpstreamHealthMonitorForTest(t, cfg)
	keyA := proxyBackendLookupKey("a", "http://127.0.0.1:18082")
	keyB := proxyBackendLookupKey("b", "http://127.0.0.1:18083")

	tracker.RecordPassiveFailure(keyB, http.StatusBadGateway, nil)
	got := tracker.Snapshot()
	// The first enabled backend gives the last-result fields.
	if got.ActiveBackends != 2 || got.HealthyBackends != 1 || len(got.Backends) != 3 {
		t.Fatalf("counts: %+v", got)
	}
	if got.Endpoint != got.Backends[1].Endpoint || got.LastStatusCode != 0 {
		t.Fatalf("aggregate fields follow %+v", got.Backends[1])
	}

	tracker.RecordPassiveFailure(keyA, http.StatusBadGateway, nil)
	got = tracker.Snapshot()
	if got.HealthyBackends != 0 || got.LastStatusCode != http.StatusBadGateway || got.LastError == "" {
		t.Fatalf("after both failed: %+v", got)
	}
}

func TestUpstreamHealthMonitorRequestPathDoesNotBuildStatusList(t *testing.T) {
	const backends = 500
	var raw strings.Builder
	raw.WriteString(`{"upstreams": [`)
	for i := range backends {
		if i > 0 {
			raw.WriteString(",")
		}
		fmt.Fprintf(&raw, `{ "name": "b%d", "url": "http://127.0.0.1:%d", "weight": 1, "enabled": true }`, i, 20000+i)
	}
	raw.WriteString(`]}`)
	tracker := newUpstreamHealthMonitorForTest(t, mustValidateProxyRulesRaw(t, raw.String()))
	key := proxyBackendLookupKey("b250", "http://127.0.0.1:20250")

	const cycles = 200
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range cycles {
		tracker.AcquireTarget(key)
		tracker.RecordPassiveSuccess(key, http.StatusOK)
		tracker.ReleaseTarget(key)
		tracker.BackendStatusByKey(key)
	}
	runtime.ReadMemStats(&after)
	// A list of every backend is hundreds of KiB; one request allocates a few bytes.
	if perCycle := (after.TotalAlloc - before.TotalAlloc) / cycles; perCycle > 16<<10 {
		t.Fatalf("a request cycle allocated %d bytes with %d backends", perCycle, backends)
	}
	if status := tracker.Snapshot(); len(status.Backends) != backends || status.Backends[250].InFlight != 0 {
		t.Fatalf("snapshot after requests: backends=%d", len(status.Backends))
	}
}

func TestUpstreamHealthMonitorConcurrentRequestsAndSnapshots(t *testing.T) {
	raw := `{
  "passive_health_enabled": true,
  "passive_failure_threshold": 2,
  "circuit_breaker_enabled": true,
  "upstreams": [
    { "name": "a", "url": "http://127.0.0.1:18081", "weight": 1, "enabled": true },
    { "name": "b", "url": "http://127.0.0.1:18082", "weight": 1, "enabled": true }
  ]
}`
	cfg := mustValidateProxyRulesRaw(t, raw)
	tracker := newUpstreamHealthMonitorForTest(t, cfg)
	key := proxyBackendLookupKey("a", "http://127.0.0.1:18081")

	var wg sync.WaitGroup
	for range 4 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := range 200 {
				if _, ok := tracker.AcquireTarget(key); !ok {
					continue
				}
				if i%3 == 0 {
					tracker.RecordPassiveFailure(key, http.StatusBadGateway, nil)
				} else {
					tracker.RecordPassiveSuccess(key, http.StatusOK)
				}
				tracker.BackendStatusByKey(key)
				tracker.ReleaseTarget(key)
			}
		}()
		go func() {
			defer wg.Done()
			for range 200 {
				if status := tracker.Snapshot(); len(status.Backends) != 2 {
					t.Errorf("snapshot has %d backends", len(status.Backends))
					return
				}
			}
		}()
	}
	wg.Wait()
	if backend, ok := tracker.BackendStatusByKey(key); !ok || backend.InFlight != 0 {
		t.Fatalf("in flight after all requests finished: %+v ok=%v", backend, ok)
	}
}

func TestUpstreamHealthMonitorConcurrentUpdateAndStatusReads(t *testing.T) {
	cfg := mustValidateProxyRulesRaw(t, `{
  "upstreams": [
    { "name": "a", "url": "http://127.0.0.1:18081", "weight": 1, "enabled": true },
    { "name": "b", "url": "http://127.0.0.1:18082", "weight": 1, "enabled": true }
  ]
}`)
	tracker := newUpstreamHealthMonitorForTest(t, cfg)
	key := proxyBackendLookupKey("a", "http://127.0.0.1:18081")

	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		for range 20 {
			if err := tracker.Update(cfg); err != nil {
				t.Errorf("Update: %v", err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for range 200 {
			tracker.Snapshot()
		}
	}()
	go func() {
		defer wg.Done()
		for range 200 {
			if _, ok := tracker.BackendStatusByKey(key); !ok {
				t.Error("backend status not found during Update")
				return
			}
		}
	}()
	wg.Wait()
}

// passiveRetryUpstreamForTest answers in the place of the upstream, so that a
// test can run in a synctest bubble.
type passiveRetryUpstreamForTest struct {
	down  atomic.Bool
	calls atomic.Int32
	// hold, when set, delays every answer until it is closed.
	hold chan struct{}
}

func (u *passiveRetryUpstreamForTest) RoundTrip(req *http.Request) (*http.Response, error) {
	u.calls.Add(1)
	if u.hold != nil {
		select {
		case <-u.hold:
		case <-req.Context().Done():
			return nil, req.Context().Err()
		}
	}
	if u.down.Load() {
		return nil, errors.New("connection refused")
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok")), Request: req}, nil
}

type passiveRetryProxyForTest struct {
	cfg       ProxyRulesConfig
	tracker   *upstreamHealthMonitor
	transport *dynamicProxyTransport
	upstream  *passiveRetryUpstreamForTest
	key       string
	// prepared sends the request as the proxy engine has rewritten it, which
	// takes the path for a single target without retries.
	prepared bool
}

// newPassiveRetryProxyForTest builds a proxy with one backend, which passive
// health checks eject after one failure.
func newPassiveRetryProxyForTest(t *testing.T, settings string) *passiveRetryProxyForTest {
	t.Helper()
	cfg := mustValidateProxyRulesRaw(t, `{
  "passive_health_enabled": true,
  "passive_failure_threshold": 1,
  `+settings+`
  "upstreams": [
    { "name": "primary", "url": "http://127.0.0.1:18081", "weight": 1, "enabled": true }
  ],
  "default_route": { "name": "all", "action": { "upstream": "primary" } }
}`)
	tracker := newUpstreamHealthMonitorForTest(t, cfg)
	upstream := &passiveRetryUpstreamForTest{}
	return &passiveRetryProxyForTest{
		cfg:       cfg,
		tracker:   tracker,
		transport: &dynamicProxyTransport{transports: map[string]http.RoundTripper{"test": upstream}, tracker: tracker},
		upstream:  upstream,
		key:       proxyBackendLookupKey("primary", "http://127.0.0.1:18081"),
	}
}

// route selects the targets, as the proxy does before it sends a request.
func (p *passiveRetryProxyForTest) route(ctx context.Context) (*http.Request, error) {
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "http://proxy.local/p", nil)
	decision, err := resolveProxyRouteDecision(req, p.cfg, p.tracker)
	if err != nil {
		return nil, err
	}
	req = req.WithContext(withProxyRouteDecision(req.Context(), decision))
	if p.prepared {
		req = rewriteTukuyomiProxyRequest(req, req.Clone(req.Context()))
	}
	return req, nil
}

func (p *passiveRetryProxyForTest) roundTrip(req *http.Request) error {
	resp, err := p.transport.RoundTrip(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

func (p *passiveRetryProxyForTest) send() error {
	req, err := p.route(context.Background())
	if err != nil {
		return err
	}
	return p.roundTrip(req)
}

// eject makes one request fail, which ejects the backend.
func (p *passiveRetryProxyForTest) eject(t *testing.T) {
	t.Helper()
	p.upstream.down.Store(true)
	if err := p.send(); err == nil {
		t.Fatal("request to a stopped upstream succeeded")
	}
	p.expectCalls(t, "eject", 1)
}

func (p *passiveRetryProxyForTest) expectCalls(t *testing.T, step string, want int32) {
	t.Helper()
	if got := p.upstream.calls.Load(); got != want {
		t.Fatalf("%s: upstream calls=%d want=%d", step, got, want)
	}
}

// expectWait fails unless the backend stays ejected for the whole wait and no
// request reaches the upstream in that time.
func (p *passiveRetryProxyForTest) expectWait(t *testing.T, step string, wait time.Duration) {
	t.Helper()
	calls := p.upstream.calls.Load()
	for _, sleep := range []time.Duration{0, wait - time.Nanosecond} {
		time.Sleep(sleep)
		if err := p.send(); err == nil {
			t.Fatalf("%s: request succeeded while the backend is ejected", step)
		}
		p.expectCalls(t, step, calls)
	}
	time.Sleep(time.Nanosecond)
}

func TestProxyPassiveHealthRetriesEjectedBackend(t *testing.T) {
	for _, tc := range []struct {
		name     string
		prepared bool
	}{
		{"retry loop", false},
		{"single target", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := newPassiveRetryProxyForTest(t, "")
				p.prepared = tc.prepared
				p.eject(t)
				p.expectWait(t, "first wait", 30*time.Second)

				// A failed retry starts the next wait.
				if err := p.send(); err == nil {
					t.Fatal("retry of a stopped upstream succeeded")
				}
				p.expectCalls(t, "failed retry", 2)
				p.expectWait(t, "second wait", 30*time.Second)

				p.upstream.down.Store(false)
				for range 3 {
					if err := p.send(); err != nil {
						t.Fatalf("request after the upstream recovered: %v", err)
					}
				}
				p.expectCalls(t, "recovered", 5)
				status, ok := p.tracker.BackendStatusByKey(p.key)
				if !ok || !status.Healthy || status.PassiveFailures != 0 || status.InFlight != 0 {
					t.Fatalf("recovered status=%+v ok=%v", status, ok)
				}
			})
		})
	}
}

func TestProxyPassiveHealthRetriesWithOneRequestAtATime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPassiveRetryProxyForTest(t, "")
		p.eject(t)
		time.Sleep(30 * time.Second)

		// Every request selects the backend before the first one is sent.
		const requests = 8
		var routed []*http.Request
		for range requests {
			req, err := p.route(context.Background())
			if err != nil {
				t.Fatalf("route after the wait: %v", err)
			}
			routed = append(routed, req)
		}
		p.upstream.down.Store(false)
		p.upstream.hold = make(chan struct{})
		var wg sync.WaitGroup
		var refused atomic.Int32
		for _, req := range routed {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := p.roundTrip(req); err != nil {
					refused.Add(1)
				}
			}()
		}
		synctest.Wait()
		p.expectCalls(t, "concurrent requests", 2)

		// A retry without an answer yet blocks the next one, however long it takes.
		time.Sleep(time.Hour)
		if _, err := p.route(context.Background()); err == nil {
			t.Fatal("the backend was selected while a retry is in flight")
		}

		close(p.upstream.hold)
		wg.Wait()
		if got := refused.Load(); got != requests-1 {
			t.Fatalf("refused requests=%d want=%d", got, requests-1)
		}
		if err := p.send(); err != nil {
			t.Fatalf("request after the retry succeeded: %v", err)
		}
		p.expectCalls(t, "restored", 3)
	})
}

// A retry that ends without saying anything about the upstream leaves the
// next request to retry.
func TestProxyPassiveHealthRetryCanceledByClient(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPassiveRetryProxyForTest(t, "")
		p.eject(t)
		time.Sleep(30 * time.Second)

		p.upstream.down.Store(false)
		p.upstream.hold = make(chan struct{})
		ctx, cancel := context.WithCancel(context.Background())
		req, err := p.route(ctx)
		if err != nil {
			t.Fatalf("route after the wait: %v", err)
		}
		done := make(chan error)
		go func() { done <- p.roundTrip(req) }()
		synctest.Wait()
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled retry: %v", err)
		}

		close(p.upstream.hold)
		if err := p.send(); err != nil {
			t.Fatalf("request after a canceled retry: %v", err)
		}
		p.expectCalls(t, "retry after cancel", 3)
	})
}

// A request sent before the backend was ejected does not end the retry when it
// is released, and neither does a configuration update.
func TestProxyPassiveHealthRetryStaysInFlight(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := newPassiveRetryProxyForTest(t, "")
		if retry, ok := p.tracker.AcquireTarget(p.key); retry || !ok {
			t.Fatalf("request to a healthy backend: retry=%v ok=%v", retry, ok)
		}
		p.tracker.RecordPassiveFailure(p.key, http.StatusBadGateway, nil)
		time.Sleep(30 * time.Second)
		if retry, ok := p.tracker.AcquireTarget(p.key); !retry || !ok {
			t.Fatalf("request after the wait: retry=%v ok=%v", retry, ok)
		}
		p.tracker.ReleaseTarget(p.key) // the older request
		if _, ok := p.tracker.AcquireTarget(p.key); ok {
			t.Fatal("a second retry was allowed after an older request ended")
		}
		if err := p.tracker.Update(p.cfg); err != nil {
			t.Fatalf("Update: %v", err)
		}
		if _, ok := p.tracker.AcquireTarget(p.key); ok {
			t.Fatal("a second retry was allowed after a configuration update")
		}
		p.tracker.EndPassiveRetry(p.key)
		if retry, ok := p.tracker.AcquireTarget(p.key); !retry || !ok {
			t.Fatalf("request after the retry ended: retry=%v ok=%v", retry, ok)
		}
	})
}

// gatedProxyDNSLookup answers every lookup with one address. While gated it
// holds a lookup until it is released.
type gatedProxyDNSLookup struct {
	gated   atomic.Bool
	entered chan struct{}
	release chan struct{}
}

func (g *gatedProxyDNSLookup) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	if g.gated.Load() {
		g.entered <- struct{}{}
		select {
		case <-g.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return []net.IPAddr{{IP: net.ParseIP("127.0.0.10")}}, nil
}

func (g *gatedProxyDNSLookup) LookupSRV(ctx context.Context, service string, proto string, name string) (string, []*net.SRV, error) {
	return "", nil, nil
}

// A configuration update builds the new backend states from a copy that it
// takes before its lookups. A retry that succeeds in the meantime must not be
// undone when the update puts the new states in place.
func TestProxyPassiveHealthRetrySurvivesConcurrentUpdate(t *testing.T) {
	for name, settings := range map[string]string{
		"passive only":    ``,
		"circuit breaker": `"circuit_breaker_enabled": true,`,
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				lookup := &gatedProxyDNSLookup{entered: make(chan struct{}), release: make(chan struct{})}
				withFakeProxyDNSLookup(t, lookup)
				cfg := mustValidateProxyRulesRaw(t, `{
  "passive_health_enabled": true,
  "passive_failure_threshold": 1,
  `+settings+`
  "upstreams": [
    { "name": "app", "enabled": true, "weight": 1,
      "discovery": { "type": "dns", "hostname": "app.example.test", "scheme": "http", "port": 8080,
        "record_types": ["A"], "refresh_interval_sec": 3600, "timeout_ms": 1000, "max_targets": 32 } }
  ],
  "default_route": { "name": "all", "action": { "upstream": "app" } }
}`)
				tracker := newUpstreamHealthMonitorForTest(t, cfg)
				backends := tracker.Snapshot().Backends
				if len(backends) != 1 {
					t.Fatalf("backends=%d want 1", len(backends))
				}
				key := backends[0].Key
				tracker.RecordPassiveFailure(key, http.StatusBadGateway, nil)
				time.Sleep(30 * time.Second)
				if retry, ok := tracker.AcquireTarget(key); !retry || !ok {
					t.Fatalf("request after the wait: retry=%v ok=%v", retry, ok)
				}

				lookup.gated.Store(true)
				updated := make(chan error)
				go func() { updated <- tracker.Update(cfg) }()
				<-lookup.entered
				tracker.RecordPassiveSuccess(key, http.StatusOK)
				tracker.ReleaseTarget(key)
				tracker.EndPassiveRetry(key)
				close(lookup.release)
				if err := <-updated; err != nil {
					t.Fatalf("Update: %v", err)
				}

				status, ok := tracker.BackendStatusByKey(key)
				if !ok || !status.Healthy || status.InFlight != 0 || !status.EffectiveSelectable {
					t.Fatalf("status after the update=%+v ok=%v", status, ok)
				}
				if retry, ok := tracker.AcquireTarget(key); retry || !ok {
					t.Fatalf("request after the update: retry=%v ok=%v", retry, ok)
				}
			})
		})
	}
}

// A refresh of the discovered targets ends after a new configuration was applied.
// The new configuration stays, with its own backends.
func TestProxyDiscoveryRefreshKeepsANewerConfiguration(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lookup := &gatedProxyDNSLookup{entered: make(chan struct{}), release: make(chan struct{})}
		withFakeProxyDNSLookup(t, lookup)
		tracker := newUpstreamHealthMonitorForTest(t, mustValidateProxyRulesRaw(t, `{
  "load_balancing_strategy": "round_robin",
  "upstreams": [
    { "name": "app", "enabled": true, "weight": 1,
      "discovery": { "type": "dns", "hostname": "app.example.test", "scheme": "http", "port": 8080,
        "record_types": ["A"], "refresh_interval_sec": 3600, "timeout_ms": 1000, "max_targets": 32 } }
  ],
  "default_route": { "name": "all", "action": { "upstream": "app" } }
}`))

		lookup.gated.Store(true)
		refreshed := make(chan struct{})
		go func() {
			defer close(refreshed)
			tracker.refreshDiscoveryIfDue(true)
		}()
		<-lookup.entered
		if err := tracker.Update(mustValidateProxyRulesRaw(t, `{
  "load_balancing_strategy": "least_conn",
  "upstreams": [ { "name": "next", "url": "http://127.0.0.1:9090", "enabled": true, "weight": 1 } ],
  "default_route": { "name": "all", "action": { "upstream": "next" } }
}`)); err != nil {
			t.Fatalf("Update: %v", err)
		}
		close(lookup.release)
		<-refreshed

		if got := tracker.currentConfig().LoadBalancingStrategy; got != "least_conn" {
			t.Errorf("strategy=%q, want the one of the new configuration", got)
		}
		snapshot := tracker.Snapshot()
		if len(snapshot.Backends) != 1 || snapshot.Backends[0].Name != "next" || snapshot.Strategy != "least_conn" {
			t.Errorf("status=%+v, want the backend of the new configuration", snapshot)
		}
	})
}

// The wait is circuit_breaker_open_sec, with the circuit breaker on or off.
func TestProxyPassiveHealthRetryWait(t *testing.T) {
	for _, tc := range []struct {
		name     string
		settings string
		wait     time.Duration
	}{
		{"configured", `"circuit_breaker_open_sec": 5,`, 5 * time.Second},
		{"with the circuit breaker", `"circuit_breaker_enabled": true, "circuit_breaker_open_sec": 5,`, 5 * time.Second},
		{"circuit breaker default", `"circuit_breaker_enabled": true,`, 30 * time.Second},
		{"above the limit", `"circuit_breaker_open_sec": 10000000000,`, time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := newPassiveRetryProxyForTest(t, tc.settings)
				p.eject(t)
				p.expectWait(t, "wait", tc.wait)
				p.upstream.down.Store(false)
				if err := p.send(); err != nil {
					t.Fatalf("retry: %v", err)
				}
				status, ok := p.tracker.BackendStatusByKey(p.key)
				if !ok || !status.Healthy || status.CircuitState != "" {
					t.Fatalf("recovered status=%+v ok=%v", status, ok)
				}
			})
		})
	}
}

// With an active health check, only the check brings an ejected backend back.
func TestProxyPassiveHealthRetryLeavesActiveHealthChecks(t *testing.T) {
	backend := &proxyBackendState{Enabled: true, AdminState: upstreamAdminStateEnabled}
	now := time.Now().UTC()
	cfg := ProxyRulesConfig{PassiveHealthEnabled: true}
	if !proxyBackendSelectableLocked(cfg, backend, now) {
		t.Fatal("ejected backend without an active health check is not retried")
	}
	cfg.HealthCheckPath = "/healthz"
	if proxyBackendSelectableLocked(cfg, backend, now) {
		t.Fatal("ejected backend with an active health check was selected")
	}
}

// A broken body ejects the backend also while other requests to it still wait
// for their headers.
func TestProxyPassiveBodyFailureOutlivesEarlierRequests(t *testing.T) {
	for _, settings := range []string{`"circuit_breaker_enabled":true,`, ``} {
		synctest.Test(t, func(t *testing.T) {
			p := newPassiveRetryProxyForTest(t, settings)
			release := make(chan struct{})
			p.transport.transports["test"] = testRoundTripperFunc(func(r *http.Request) (*http.Response, error) {
				if r.Header.Get("Slow") != "" {
					<-release
					return &http.Response{Request: r, StatusCode: 200, Body: io.NopCloser(strings.NewReader("ok"))}, nil
				}
				return &http.Response{Request: r, StatusCode: 200, Body: io.NopCloser(iotest.ErrReader(io.ErrUnexpectedEOF))}, nil
			})
			send := func(slow bool) error {
				req, err := p.route(context.Background())
				if err != nil {
					return err
				}
				if slow {
					req.Header.Set("Slow", "1")
				}
				res, err := p.transport.RoundTrip(req)
				if err != nil {
					return err
				}
				_, err = io.ReadAll(res.Body)
				_ = res.Body.Close()
				return err
			}
			slow := make(chan error, 1)
			go func() { slow <- send(true) }()
			synctest.Wait()
			if err := send(false); !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("broken body: %v", err)
			}
			close(release)
			if err := <-slow; err != nil {
				t.Fatalf("slow request: %v", err)
			}
			status, _ := p.tracker.BackendStatusByKey(p.key)
			if status.Healthy || status.PassiveFailures != 0 || (settings != "") != (status.CircuitState == "open") {
				t.Fatalf("%s after the slow request: status=%+v", settings, status)
			}
			time.Sleep(proxyCircuitOpenDuration(p.cfg))
			release = make(chan struct{})
			close(release)
			if err := send(true); err != nil {
				t.Fatalf("trial: %v", err)
			}
			if status, _ := p.tracker.BackendStatusByKey(p.key); !status.Healthy || status.CircuitState != "" {
				t.Fatalf("%s after the trial: status=%+v", settings, status)
			}
		})
	}
}

func TestProxyPassiveBodyFailuresSurviveReload(t *testing.T) {
	for _, fast := range []bool{false, true} {
		t.Run(fmt.Sprintf("fast=%t", fast), func(t *testing.T) {
			p := newPassiveRetryProxyForTest(t, `"circuit_breaker_enabled":true,`)
			p.prepared = fast
			p.cfg.PassiveFailureThreshold = 2
			if err := p.tracker.Update(p.cfg); err != nil {
				t.Fatal(err)
			}
			var bodyErr error
			p.transport.transports["test"] = testRoundTripperFunc(func(r *http.Request) (*http.Response, error) {
				var body io.Reader = strings.NewReader("ok")
				if bodyErr != nil {
					body = io.MultiReader(body, iotest.ErrReader(bodyErr))
				}
				return &http.Response{Request: r, StatusCode: 200, Body: io.NopCloser(body)}, nil
			})
			for i, outcome := range []error{io.ErrUnexpectedEOF, nil, io.ErrUnexpectedEOF, nativeHTTP2StreamError{StreamID: 1, Code: http2.ErrCodeInternal}} {
				bodyErr = outcome
				req, err := p.route(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				res, err := p.transport.RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = io.ReadAll(res.Body); !errors.Is(err, outcome) {
					t.Fatalf("read=%v want %v", err, outcome)
				}
				_, _ = res.Body.Read(make([]byte, 1))
				_ = res.Body.Close()
				if i == 2 {
					if err := p.tracker.Update(p.cfg); err != nil {
						t.Fatal(err)
					}
				}
				b := p.tracker.backendsSnapshot()[0]
				if b.Healthy != (i < 3) || (b.CircuitState == "open") != (i == 3) || b.PassiveFailures != 0 || b.InFlight != 0 {
					t.Fatalf("step=%d healthy=%t circuit=%q header failures=%d in flight=%d", i, b.Healthy, b.CircuitState, b.PassiveFailures, b.InFlight)
				}
			}
			if got := p.tracker.metrics.Snapshot().Upstreams[0].PassiveFailuresTransportTotal; got != 3 {
				t.Fatalf("transport failures=%d", got)
			}
		})
	}
}

func TestProxyPassiveBodyIgnoresCancellation(t *testing.T) {
	for _, cause := range []string{"client", "attempt deadline", "canceled read", "closed", "upgrade"} {
		t.Run(cause, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p := newPassiveRetryProxyForTest(t, `"retry_attempts":1,"retry_per_try_timeout_ms":100,`)
				p.transport.transports["test"] = testRoundTripperFunc(func(r *http.Request) (*http.Response, error) {
					code := 200
					var err error = io.ErrUnexpectedEOF
					if cause == "canceled read" {
						err = context.Canceled
					}
					if cause == "upgrade" {
						code = 101
					}
					return &http.Response{Request: r, StatusCode: code, Body: io.NopCloser(iotest.ErrReader(err))}, nil
				})
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				req, err := p.route(ctx)
				if err != nil {
					t.Fatal(err)
				}
				res, err := p.transport.RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
				switch cause {
				case "client":
					cancel()
				case "closed":
					_ = res.Body.Close()
				case "attempt deadline":
					time.Sleep(101 * time.Millisecond)
					if !errors.Is(res.Request.Context().Err(), context.DeadlineExceeded) || ctx.Err() != nil {
						t.Fatal("attempt deadline not reached")
					}
				}
				_, _ = io.ReadAll(res.Body)
				_ = res.Body.Close()
				if b := p.tracker.backendsSnapshot()[0]; !b.Healthy || b.InFlight != 0 || b.LastError != "" {
					t.Fatalf("unexpected backend state %+v", b)
				}
			})
		})
	}
}
