package handler

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"tukuyomi/internal/config"
)

const testSettingsRemoteSSHCenterSigningPublicKey = "ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

func TestGetSettingsListenerAdmin(t *testing.T) {
	gin.SetMode(gin.TestMode)

	cfgPath := writeSettingsConfigFixture(t)
	restore := saveConfigFilePathForTest(t, cfgPath)
	defer restore()
	initSettingsDBStoreForTest(t)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/tukuyomi-api/settings/listener-admin", nil)
	c, _ := gin.CreateTestContext(rec)
	c.Request = req

	GetSettingsListenerAdmin(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}

	var out struct {
		ETag    string                            `json:"etag"`
		Config  settingsListenerAdminConfig       `json:"config"`
		Secrets settingsListenerAdminSecretStatus `json:"secrets"`
		Runtime struct {
			WAFEngineModes []struct {
				Mode      string `json:"mode"`
				Available bool   `json:"available"`
			} `json:"waf_engine_modes"`
		} `json:"runtime"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if out.ETag == "" {
		t.Fatal("expected etag to be present")
	}
	if out.Config.Server.ListenAddr != ":18090" {
		t.Fatalf("listen_addr=%q want=:18090", out.Config.Server.ListenAddr)
	}
	if out.Config.Admin.APIBasePath != "/tukuyomi-api" {
		t.Fatalf("api_base_path=%q want=/tukuyomi-api", out.Config.Admin.APIBasePath)
	}
	if out.Config.Admin.ListenAddr != ":19090" {
		t.Fatalf("admin.listen_addr=%q want=:19090", out.Config.Admin.ListenAddr)
	}
	if out.Config.Edge.Enabled {
		t.Fatal("edge.enabled must default to false")
	}
	if !out.Config.Edge.DeviceAuth.Enabled {
		t.Fatal("edge.device_auth.enabled must default to true")
	}
	if out.Config.RemoteSSH == nil {
		t.Fatal("expected remote_ssh config to be present")
	}
	if out.Config.RemoteSSH.Gateway.Enabled || out.Config.RemoteSSH.Gateway.EmbeddedServer.Enabled {
		t.Fatal("remote ssh gateway must default to disabled")
	}
	if out.Config.RemoteSSH.Center.MaxTTLSec != config.DefaultRemoteSSHMaxTTLSec {
		t.Fatalf("remote ssh max ttl=%d want=%d", out.Config.RemoteSSH.Center.MaxTTLSec, config.DefaultRemoteSSHMaxTTLSec)
	}
	if !out.Secrets.AdminSessionSecretConfigured {
		t.Fatal("expected session secret configured metadata")
	}
	if len(out.Runtime.WAFEngineModes) != 2 {
		t.Fatalf("waf_engine_modes len=%d want=2", len(out.Runtime.WAFEngineModes))
	}
	if out.Runtime.WAFEngineModes[0].Mode != config.WAFEngineModeCoraza || !out.Runtime.WAFEngineModes[0].Available {
		t.Fatalf("unexpected coraza capability: %+v", out.Runtime.WAFEngineModes[0])
	}
	if out.Runtime.WAFEngineModes[1].Mode != "mod_security" || out.Runtime.WAFEngineModes[1].Available {
		t.Fatalf("unexpected mod_security capability: %+v", out.Runtime.WAFEngineModes[1])
	}
	if bytes.Contains(rec.Body.Bytes(), []byte("very-strong-random-session-secret-12345")) {
		t.Fatal("response must not expose raw session secret")
	}
	if bytes.Contains(rec.Body.Bytes(), []byte("fixture-db-dsn-secret")) {
		t.Fatal("response must not expose raw DB DSN")
	}
}

func TestValidateSettingsListenerAdminRejectsInvalid(t *testing.T) {
	gin.SetMode(gin.TestMode)

	cfgPath := writeSettingsConfigFixture(t)
	restore := saveConfigFilePathForTest(t, cfgPath)
	defer restore()
	initSettingsDBStoreForTest(t)

	body := settingsListenerAdminPutBody{
		Config: settingsListenerAdminConfig{
			Server: createEmptySettingsTestConfig().Server,
			Admin: settingsListenerAdminAdminConfig{
				APIBasePath:        "/",
				UIBasePath:         "/tukuyomi-ui",
				ExternalMode:       "api_only_external",
				TrustedCIDRs:       []string{"127.0.0.1/32"},
				RateLimit:          settingsListenerAdminRateLimitConfig{StatusCode: 429},
				CORSAllowedOrigins: []string{},
			},
		},
	}
	raw, _ := json.Marshal(body)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/tukuyomi-api/settings/listener-admin/validate", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	c, _ := gin.CreateTestContext(rec)
	c.Request = req

	ValidateSettingsListenerAdmin(c)

	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestPutSettingsListenerAdminSavesSubsetAndPreservesSecrets(t *testing.T) {
	gin.SetMode(gin.TestMode)

	cfgPath := writeSettingsConfigFixture(t)
	restore := saveConfigFilePathForTest(t, cfgPath)
	defer restore()
	initSettingsDBStoreForTest(t)

	currentRaw, etag, _, err := loadSettingsAppConfig()
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	if etag == "" || currentRaw == "" {
		t.Fatalf("settings seed missing etag/raw")
	}

	next := createEmptySettingsTestConfig()
	next.Server.ListenAddr = ":443"
	next.Server.PublicListeners = []settingsListenerAdminPublicListenerConfig{
		{Name: "setup", ListenAddr: ":9090", Protocol: config.PublicListenerProtocolHTTP, HTTPBehavior: config.PublicListenerHTTPBehaviorServe, Enabled: true},
	}
	next.Server.ReadTimeoutSec = 45
	next.Server.GracefulShutdownTimeoutSec = 60
	next.Server.MaxHeaderBytes = 2097152
	next.Server.MaxHeaderCount = 250
	next.Server.MaxCookieBytes = 32768
	next.Server.MaxCookiePairs = 300
	next.Server.SendTimeoutSec = 90
	next.Server.ForwardRequestTrailers = true
	next.Observability.RequestLog.QueryValues = true
	next.Observability.RequestLog.MatchedValues = false
	next.Runtime.GOMAXPROCS = 4
	next.Runtime.MemoryLimitMB = 512
	next.RequestMeta.Country.Mode = "mmdb"
	next.Admin.ExternalMode = "deny_external"
	next.Admin.ListenAddr = ":19091"
	next.Admin.TrustedCIDRs = []string{"127.0.0.1/32", "192.168.0.0/16"}
	next.Admin.TrustForwardedFor = true
	next.Storage.Backend = "db"
	next.Storage.DBDriver = "mysql"
	next.Storage.DBPath = "db/custom.db"
	next.Storage.HotLogRetentionDays = 90
	next.Storage.DBSyncIntervalSec = 30
	next.Storage.FileRotateBytes = 1024
	next.Storage.FileMaxBytes = 4096
	next.Storage.FileRetentionDays = 21
	next.Persistent.Backend = config.PersistentStorageBackendLocal
	next.Persistent.Local.BaseDir = "data/shared-persistent"
	next.Persistent.S3.Bucket = "runtime-bucket"
	next.Persistent.S3.Region = "ap-northeast-1"
	next.Persistent.S3.Prefix = "prod/"
	next.Persistent.AzureBlob.AccountName = "tukuyomitest"
	next.Persistent.AzureBlob.Container = "runtime"
	next.Persistent.AzureBlob.Prefix = "/prod"
	next.Persistent.GCS.Bucket = "runtime-gcs"
	next.Persistent.GCS.Prefix = "prod"
	next.Paths.ScheduledTaskConfigFile = "conf/tasks.custom.json"
	next.Proxy.RollbackHistorySize = 12
	next.Proxy.Engine.Mode = config.ProxyEngineModeTukuyomiProxy
	next.WAF.Engine.Mode = config.WAFEngineModeCoraza
	next.Edge.Enabled = true
	next.Edge.DeviceAuth.Enabled = false
	next.RemoteSSH.Gateway.Enabled = true
	next.RemoteSSH.Gateway.CenterSigningPublicKey = testSettingsRemoteSSHCenterSigningPublicKey
	next.RemoteSSH.Gateway.CenterTLSCABundleFile = "conf/center-ca.pem"
	next.RemoteSSH.Gateway.CenterTLSServerName = "center.example.local"
	next.RemoteSSH.Gateway.EmbeddedServer.Enabled = true
	next.RemoteSSH.Gateway.EmbeddedServer.Shell = "/bin/sh"
	next.RemoteSSH.Gateway.EmbeddedServer.WorkingDir = "/"
	next.RemoteSSH.Gateway.EmbeddedServer.RunAsUser = "tukuyomi"
	next.CRS.Enable = false
	next.FPTuner.Endpoint = "https://fp.example.test/api"
	next.FPTuner.Model = "gpt-test"
	next.FPTuner.TimeoutSec = 20
	next.FPTuner.RequireApproval = false
	next.FPTuner.ApprovalTTLSec = 1200
	next.FPTuner.AuditFile = "audit/fp-custom.ndjson"
	next.Observability.Tracing.Enabled = true
	next.Observability.Tracing.ServiceName = "tukuyomi-test"
	next.Observability.Tracing.OTLPEndpoint = "http://otel-collector:4318"
	next.Observability.Tracing.Insecure = true
	next.Observability.Tracing.SampleRatio = 0.5

	body := settingsListenerAdminPutBody{Config: next}
	raw, _ := json.Marshal(body)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/tukuyomi-api/settings/listener-admin", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("If-Match", etag)
	c, _ := gin.CreateTestContext(rec)
	c.Request = req

	PutSettingsListenerAdmin(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}

	saved, err := loadSettingsAppConfigOnly()
	if err != nil {
		t.Fatalf("reload saved config: %v", err)
	}
	if saved.Server.ListenAddr != ":443" {
		t.Fatalf("saved listen_addr=%q want=:443", saved.Server.ListenAddr)
	}
	if len(saved.Server.PublicListeners) != 1 || saved.Server.PublicListeners[0].Name != "setup" || saved.Server.PublicListeners[0].ListenAddr != ":9090" {
		t.Fatalf("saved public_listeners=%#v", saved.Server.PublicListeners)
	}
	if saved.Server.ReadTimeoutSec != 45 {
		t.Fatalf("saved read_timeout_sec=%d want=45", saved.Server.ReadTimeoutSec)
	}
	if saved.Server.GracefulShutdownTimeoutSec != 60 {
		t.Fatalf("saved graceful_shutdown_timeout_sec=%d want=60", saved.Server.GracefulShutdownTimeoutSec)
	}
	if saved.Server.MaxHeaderBytes != 2097152 {
		t.Fatalf("saved max_header_bytes=%d want=2097152", saved.Server.MaxHeaderBytes)
	}
	if saved.Server.MaxHeaderCount != 250 {
		t.Fatalf("saved max_header_count=%d want=250", saved.Server.MaxHeaderCount)
	}
	if saved.Server.SendTimeoutSec != 90 || !saved.Server.ForwardRequestTrailers ||
		!saved.Observability.RequestLog.QueryValues || saved.Observability.RequestLog.MatchedValues {
		t.Fatalf("saved send_timeout_sec=%d forward_request_trailers=%v request_log=%+v", saved.Server.SendTimeoutSec, saved.Server.ForwardRequestTrailers, saved.Observability.RequestLog)
	}
	if saved.Server.MaxCookieBytes != 32768 || saved.Server.MaxCookiePairs != 300 {
		t.Fatalf("saved max_cookie_bytes=%d max_cookie_pairs=%d want=32768 300", saved.Server.MaxCookieBytes, saved.Server.MaxCookiePairs)
	}
	if saved.Runtime.GOMAXPROCS != 4 {
		t.Fatalf("saved gomaxprocs=%d want=4", saved.Runtime.GOMAXPROCS)
	}
	if saved.Runtime.MemoryLimitMB != 512 {
		t.Fatalf("saved memory_limit_mb=%d want=512", saved.Runtime.MemoryLimitMB)
	}
	if got, want := saved.RequestMeta.Country.Mode, "header"; got != want {
		t.Fatalf("saved request country mode=%q want=%q", got, want)
	}
	if saved.Admin.ExternalMode != "deny_external" {
		t.Fatalf("saved external_mode=%q want=deny_external", saved.Admin.ExternalMode)
	}
	if saved.Admin.ListenAddr != ":19091" {
		t.Fatalf("saved admin.listen_addr=%q want=:19091", saved.Admin.ListenAddr)
	}
	if !saved.Admin.TrustForwardedFor {
		t.Fatal("expected trust_forwarded_for to be saved")
	}
	if saved.Storage.Backend != "" || saved.Storage.DBDriver != "sqlite" {
		t.Fatalf("saved deprecated backend/driver=%q/%q want empty/sqlite bootstrap", saved.Storage.Backend, saved.Storage.DBDriver)
	}
	if saved.Storage.DBPath != "db/tukuyomi.db" {
		t.Fatalf("saved db_path=%q want bootstrap default", saved.Storage.DBPath)
	}
	if saved.Storage.DBDSN != "fixture-db-dsn-secret" {
		t.Fatalf("db_dsn should be preserved, got %q", saved.Storage.DBDSN)
	}
	if saved.Persistent.Backend != config.PersistentStorageBackendLocal {
		t.Fatalf("persistent_storage.backend=%q want local", saved.Persistent.Backend)
	}
	if saved.Persistent.Local.BaseDir != "data/shared-persistent" {
		t.Fatalf("persistent_storage.local.base_dir=%q want data/shared-persistent", saved.Persistent.Local.BaseDir)
	}
	if saved.Persistent.S3.Bucket != "runtime-bucket" || saved.Persistent.S3.Prefix != "prod" {
		t.Fatalf("persistent_storage.s3=%+v want bucket/runtime prefix prod", saved.Persistent.S3)
	}
	if !saved.Observability.Tracing.Enabled {
		t.Fatal("expected tracing enabled after save")
	}
	if saved.Observability.Tracing.SampleRatio != 0.5 {
		t.Fatalf("saved tracing sample_ratio=%v want=0.5", saved.Observability.Tracing.SampleRatio)
	}
	if saved.Paths.ScheduledTaskConfigFile != "conf/tasks.custom.json" {
		t.Fatalf("saved scheduled_task_config_file=%q want custom path", saved.Paths.ScheduledTaskConfigFile)
	}
	if saved.Proxy.RollbackHistorySize != 12 {
		t.Fatalf("saved rollback_history_size=%d want=12", saved.Proxy.RollbackHistorySize)
	}
	if saved.Proxy.Engine.Mode != config.ProxyEngineModeTukuyomiProxy {
		t.Fatalf("saved proxy.engine.mode=%q want=%q", saved.Proxy.Engine.Mode, config.ProxyEngineModeTukuyomiProxy)
	}
	if saved.WAF.Engine.Mode != config.WAFEngineModeCoraza {
		t.Fatalf("saved waf.engine.mode=%q want=%q", saved.WAF.Engine.Mode, config.WAFEngineModeCoraza)
	}
	if saved.WAF.RequestBody.Mode != config.DefaultWAFRequestBodyMode || saved.WAF.RequestBody.InspectLimitBytes != config.DefaultWAFRequestBodyInspectLimit || saved.WAF.RequestBody.OversizeAction != config.DefaultWAFRequestBodyOversizeAction {
		t.Fatalf("omitted waf.request_body changed: %+v", saved.WAF.RequestBody)
	}
	if !saved.Edge.Enabled {
		t.Fatal("expected edge.enabled=true after save")
	}
	if saved.Edge.DeviceAuth.Enabled {
		t.Fatal("expected edge.device_auth.enabled=false after save")
	}
	if !saved.RemoteSSH.Gateway.Enabled || !saved.RemoteSSH.Gateway.EmbeddedServer.Enabled {
		t.Fatal("expected remote ssh gateway embedded server enabled after save")
	}
	if saved.RemoteSSH.Gateway.CenterSigningPublicKey != testSettingsRemoteSSHCenterSigningPublicKey {
		t.Fatalf("saved remote ssh center signing key=%q", saved.RemoteSSH.Gateway.CenterSigningPublicKey)
	}
	if saved.RemoteSSH.Gateway.CenterTLSCABundleFile != "conf/center-ca.pem" || saved.RemoteSSH.Gateway.CenterTLSServerName != "center.example.local" {
		t.Fatalf("saved remote ssh tls settings=%+v", saved.RemoteSSH.Gateway)
	}
	if saved.RemoteSSH.Gateway.EmbeddedServer.RunAsUser != "tukuyomi" {
		t.Fatalf("saved remote ssh run_as_user=%q want tukuyomi", saved.RemoteSSH.Gateway.EmbeddedServer.RunAsUser)
	}
	if saved.CRS.Enable {
		t.Fatal("expected crs.enable=false after save")
	}
	if saved.FPTuner.Endpoint != "https://fp.example.test/api" {
		t.Fatalf("saved fp_tuner.endpoint=%q want custom endpoint", saved.FPTuner.Endpoint)
	}
	if saved.FPTuner.Mode != "" {
		t.Fatalf("saved fp_tuner.mode=%q want empty", saved.FPTuner.Mode)
	}
	if saved.FPTuner.MockResponseFile != "" {
		t.Fatalf("saved fp_tuner.mock_response_file=%q want empty", saved.FPTuner.MockResponseFile)
	}
	if saved.FPTuner.APIKey != "fp-secret-token" {
		t.Fatalf("fp_tuner api key should be preserved, got %q", saved.FPTuner.APIKey)
	}
	if saved.Admin.SessionSecret != "very-strong-random-session-secret-12345" {
		t.Fatalf("session secret should be preserved, got %q", saved.Admin.SessionSecret)
	}
}

func TestSettingsListenerAdminFPTunerProvider(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restore := saveConfigFilePathForTest(t, writeSettingsConfigFixture(t))
	defer restore()
	initSettingsDBStoreForTest(t)

	type response struct {
		ETag   string         `json:"etag"`
		Config map[string]any `json:"config"`
	}
	call := func(handler gin.HandlerFunc, method, etag string, body any) (int, response, string) {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(method, "/", bytes.NewReader(raw))
		c.Request.Header.Set("If-Match", etag)
		handler(c)
		var out response
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("response %q: %v", rec.Body.String(), err)
		}
		return rec.Code, out, rec.Body.String()
	}
	fpTuner := func(r response) map[string]any { return r.Config["fp_tuner"].(map[string]any) }

	_, current, raw := call(GetSettingsListenerAdmin, http.MethodGet, "", nil)
	if got := fpTuner(current); got["provider"] != "http" || got["center_enabled"] != false || got["api_key"] != "[redacted]" || strings.Contains(raw, "fp-secret-token") {
		t.Fatalf("fp_tuner=%v", got)
	}

	for _, step := range []struct {
		name    string
		set     map[string]any
		unset   string
		wantKey string
	}{
		{"redacted key is kept", map[string]any{"effort": "High", "center_enabled": true}, "", "fp-secret-token"},
		{"redacted key with spaces is kept", map[string]any{"api_key": " [redacted] "}, "", "fp-secret-token"},
		{"missing key is kept", map[string]any{"model": "m"}, "api_key", "fp-secret-token"},
		{"new key", map[string]any{"provider": "openai", "api_key": " new-secret-key "}, "", "new-secret-key"},
		{"empty key is removed", map[string]any{"api_key": ""}, "", ""},
	} {
		values := fpTuner(current)
		for key, value := range step.set {
			values[key] = value
		}
		delete(values, step.unset)
		code, saved, raw := call(PutSettingsListenerAdmin, http.MethodPut, current.ETag, map[string]any{"config": current.Config})
		if code != http.StatusOK {
			t.Fatalf("%s: status=%d body=%s", step.name, code, raw)
		}
		stored, err := loadSettingsAppConfigOnly()
		if err != nil {
			t.Fatal(err)
		}
		if stored.FPTuner.APIKey != step.wantKey {
			t.Fatalf("%s: api_key=%q want=%q", step.name, stored.FPTuner.APIKey, step.wantKey)
		}
		if step.wantKey != "" && strings.Contains(raw, step.wantKey) {
			t.Fatalf("%s: the response holds the key", step.name)
		}
		if stored.FPTuner.Provider != values["provider"] || stored.FPTuner.Effort != "high" || !stored.FPTuner.CenterEnabled || fpTuner(saved)["center_enabled"] != true {
			t.Fatalf("%s: stored=%+v", step.name, stored.FPTuner)
		}
		current = saved
	}

	_, fresh, _ := call(GetSettingsListenerAdmin, http.MethodGet, "", nil)
	fpTuner(fresh)["api_key"] = "openai-key"
	if code, _, raw := call(PutSettingsListenerAdmin, http.MethodPut, fresh.ETag, map[string]any{"config": fresh.Config}); code != http.StatusOK {
		t.Fatalf("status=%d body=%s", code, raw)
	}
	for _, tc := range []struct{ field, value, want string }{
		{"provider", "gemini", "fp_tuner.api_key belongs to"},
		{"provider", "claude", "fp_tuner.api_key belongs to"}, // the key of OpenAI would go to Claude
		{"effort", "very high", "fp_tuner.effort"},
		{"endpoint", "llm.example/v1", "fp_tuner.endpoint"},
		{"api_key", "[redacted]sk-typed-behind-it", "fp_tuner.api_key"},
		{"api_key", "two\nlines", "fp_tuner.api_key"},
	} {
		for _, handler := range []gin.HandlerFunc{ValidateSettingsListenerAdmin, PutSettingsListenerAdmin} {
			_, fresh, _ := call(GetSettingsListenerAdmin, http.MethodGet, "", nil)
			fpTuner(fresh)[tc.field] = tc.value
			code, _, raw := call(handler, http.MethodPut, fresh.ETag, map[string]any{"config": fresh.Config})
			if code != http.StatusUnprocessableEntity || !strings.Contains(raw, tc.want) {
				t.Fatalf("%s=%q: status=%d body=%s", tc.field, tc.value, code, raw)
			}
		}
	}
	_, fresh, _ = call(GetSettingsListenerAdmin, http.MethodGet, "", nil)
	fpTuner(fresh)["provider"], fpTuner(fresh)["api_key"] = "gemini", "k"
	if code, _, raw := call(PutSettingsListenerAdmin, http.MethodPut, fresh.ETag, map[string]any{"config": fresh.Config}); code != http.StatusUnprocessableEntity || !strings.Contains(raw, "fp_tuner.provider") {
		t.Fatalf("status=%d body=%s", code, raw)
	}
}

func TestLoadSettingsAppConfigUsesNormalizedDBAndPreservesBootstrapDBConnection(t *testing.T) {
	gin.SetMode(gin.TestMode)

	cfgPath := writeSettingsConfigFixture(t)
	restore := saveConfigFilePathForTest(t, cfgPath)
	defer restore()
	initSettingsDBStoreForTest(t)

	dbCfg, err := config.LoadAppConfigFile(cfgPath)
	if err != nil {
		t.Fatalf("LoadAppConfigFile: %v", err)
	}
	dbCfg.Server.ListenAddr = ":28090"
	dbCfg.Storage.DBDriver = "mysql"
	dbCfg.Storage.DBPath = "db/wrong.db"
	dbCfg.Storage.DBDSN = "wrong-db-dsn"
	store := getLogsStatsStore()
	_, bootstrapCfg, err := loadBootstrapAppConfig()
	if err != nil {
		t.Fatalf("load bootstrap: %v", err)
	}
	if _, _, err := store.writeAppConfigVersion("", dbCfg, bootstrapCfg, configVersionSourceApply, "", "test app update", 0); err != nil {
		t.Fatalf("write normalized app_config: %v", err)
	}

	loaded, err := loadSettingsAppConfigOnly()
	if err != nil {
		t.Fatalf("loadSettingsAppConfigOnly: %v", err)
	}
	if loaded.Server.ListenAddr != ":28090" {
		t.Fatalf("listen_addr=%q want normalized DB value", loaded.Server.ListenAddr)
	}
	if loaded.Storage.DBDriver != "sqlite" {
		t.Fatalf("db_driver=%q want bootstrap sqlite", loaded.Storage.DBDriver)
	}
	if loaded.Storage.DBPath != "db/tukuyomi.db" {
		t.Fatalf("db_path=%q want bootstrap default", loaded.Storage.DBPath)
	}
	if loaded.Storage.DBDSN != "fixture-db-dsn-secret" {
		t.Fatalf("db_dsn=%q want bootstrap secret", loaded.Storage.DBDSN)
	}
	_, _, found, err := store.GetConfigBlob(appConfigBlobKey)
	if err != nil || found {
		t.Fatalf("legacy app_config blob found=%v err=%v", found, err)
	}
}

func writeSettingsConfigFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	raw := `{
  "server": {
    "listen_addr": ":18090",
    "tls": {
      "enabled": false,
      "cert_file": "",
      "key_file": "",
      "min_version": "tls1.2",
      "redirect_http": false,
      "http_redirect_addr": ""
    },
    "http3": {
      "enabled": false,
      "alt_svc_max_age_sec": 86400
    }
  },
  "admin": {
    "api_base_path": "/tukuyomi-api",
    "ui_base_path": "/tukuyomi-ui",
    "listen_addr": ":19090",
    "session_secret": "very-strong-random-session-secret-12345",
    "session_ttl_sec": 7200,
    "external_mode": "api_only_external",
    "trusted_cidrs": ["127.0.0.1/32"],
    "trust_forwarded_for": false,
    "read_only": false,
    "rate_limit": {
      "enabled": false,
      "rps": 5,
      "burst": 10,
      "status_code": 429,
      "retry_after_seconds": 1
    }
  },
  "paths": {
    "proxy_config_file": "conf/proxy.json",
    "cache_rules_file": "conf/cache-rules.json",
    "security_audit_file": "audit/security-audit.ndjson",
    "security_audit_blob_dir": "audit/security-audit-blobs",
    "rules_file": "tukuyomi.conf"
  },
  "proxy": {
    "rollback_history_size": 8,
    "engine": {"mode": "tukuyomi_proxy"}
  },
  "security_audit": {
    "enabled": true,
    "capture_mode": "enforced_only",
    "hmac_key": "0123456789abcdef0123456789abcdef",
    "hmac_key_id": "sig-test"
  },
  "fp_tuner": {"api_key": "fp-secret-token", "timeout_sec": 15, "approval_ttl_sec": 600},
  "storage": {"db_driver": "sqlite", "db_dsn": "fixture-db-dsn-secret"}
}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatalf("write fixture config: %v", err)
	}
	return path
}

func saveConfigFilePathForTest(t *testing.T, path string) func() {
	t.Helper()
	prev := config.ConfigFile
	config.ConfigFile = path
	return func() {
		config.ConfigFile = prev
	}
}

func initSettingsDBStoreForTest(t *testing.T) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "settings-store.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	t.Cleanup(func() {
		_ = InitLogsStatsStore(false, "", 0)
	})
	if _, _, _, err := loadAppConfigStorage(true); err != nil {
		t.Fatalf("seed app_config storage: %v", err)
	}
}

func TestPutSettingsListenerAdminSavesRequestBodyPolicy(t *testing.T) {
	gin.SetMode(gin.TestMode)

	cfgPath := writeSettingsConfigFixture(t)
	restore := saveConfigFilePathForTest(t, cfgPath)
	defer restore()
	initSettingsDBStoreForTest(t)

	put := func(requestBody *settingsListenerAdminWAFRequestBodyConfig) *httptest.ResponseRecorder {
		t.Helper()
		_, etag, _, err := loadSettingsAppConfig()
		if err != nil {
			t.Fatalf("read settings: %v", err)
		}
		next := createEmptySettingsTestConfig()
		next.WAF.RequestBody = requestBody
		raw, _ := json.Marshal(settingsListenerAdminPutBody{Config: next})
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPut, "/tukuyomi-api/settings/listener-admin", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("If-Match", etag)
		c, _ := gin.CreateTestContext(rec)
		c.Request = req
		PutSettingsListenerAdmin(c)
		return rec
	}

	rec := put(&settingsListenerAdminWAFRequestBodyConfig{
		Mode:              config.WAFRequestBodyModeDetect,
		InspectLimitBytes: 65536,
		OversizeAction:    config.WAFRequestBodyOversizeReject,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	saved, err := loadSettingsAppConfigOnly()
	if err != nil {
		t.Fatalf("reload saved config: %v", err)
	}
	if saved.WAF.RequestBody.Mode != config.WAFRequestBodyModeDetect || saved.WAF.RequestBody.InspectLimitBytes != 65536 || saved.WAF.RequestBody.OversizeAction != config.WAFRequestBodyOversizeReject {
		t.Fatalf("saved waf.request_body=%+v", saved.WAF.RequestBody)
	}

	rec = put(nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("omitted request_body status=%d body=%s", rec.Code, rec.Body.String())
	}
	saved, err = loadSettingsAppConfigOnly()
	if err != nil {
		t.Fatalf("reload saved config: %v", err)
	}
	if saved.WAF.RequestBody.Mode != config.WAFRequestBodyModeDetect || saved.WAF.RequestBody.InspectLimitBytes != 65536 {
		t.Fatalf("omitted request_body must keep saved values, got %+v", saved.WAF.RequestBody)
	}

	rec = put(&settingsListenerAdminWAFRequestBodyConfig{
		Mode:              config.WAFRequestBodyModeEnforce,
		InspectLimitBytes: config.MaxWAFRequestBodyInspectLimit + 1,
		OversizeAction:    config.WAFRequestBodyOversizeInspectPrefix,
	})
	if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "waf.request_body.inspect_limit_bytes") {
		t.Fatalf("oversized limit status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestPutSettingsListenerAdminSavesForwardedClientIP(t *testing.T) {
	gin.SetMode(gin.TestMode)

	cfgPath := writeSettingsConfigFixture(t)
	restore := saveConfigFilePathForTest(t, cfgPath)
	defer restore()
	initSettingsDBStoreForTest(t)

	put := func(forwarded settingsListenerAdminForwardedIPConfig) *httptest.ResponseRecorder {
		t.Helper()
		_, etag, _, err := loadSettingsAppConfig()
		if err != nil {
			t.Fatalf("read settings: %v", err)
		}
		next := createEmptySettingsTestConfig()
		next.Server.ForwardedClientIP = forwarded
		raw, _ := json.Marshal(settingsListenerAdminPutBody{Config: next})
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPut, "/tukuyomi-api/settings/listener-admin", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("If-Match", etag)
		c, _ := gin.CreateTestContext(rec)
		c.Request = req
		PutSettingsListenerAdmin(c)
		return rec
	}

	rec := put(settingsListenerAdminForwardedIPConfig{Enabled: true, Header: "x-real-ip", TrustedCIDRs: []string{" 10.0.0.0/16 "}})
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	saved, err := loadSettingsAppConfigOnly()
	if err != nil {
		t.Fatalf("reload saved config: %v", err)
	}
	got := saved.Server.ForwardedClientIP
	if !got.Enabled || got.Header != "X-Real-IP" || len(got.TrustedCIDRs) != 1 || got.TrustedCIDRs[0] != "10.0.0.0/16" {
		t.Fatalf("saved server.forwarded_client_ip=%+v", got)
	}
	if view := buildSettingsListenerAdminConfig(saved).Server.ForwardedClientIP; !view.Enabled || view.Header != "X-Real-IP" || len(view.TrustedCIDRs) != 1 {
		t.Fatalf("settings view forwarded_client_ip=%+v", view)
	}

	rec = put(settingsListenerAdminForwardedIPConfig{Enabled: true, Header: "X-Forwarded-For"})
	if rec.Code != http.StatusUnprocessableEntity || !strings.Contains(rec.Body.String(), "server.forwarded_client_ip.trusted_cidrs is required") {
		t.Fatalf("enabled without CIDRs status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func createEmptySettingsTestConfig() settingsListenerAdminConfig {
	return settingsListenerAdminConfig{
		Server: settingsListenerAdminServerConfig{
			ListenAddr:                  ":18090",
			ReadTimeoutSec:              30,
			ReadHeaderTimeoutSec:        5,
			WriteTimeoutSec:             0,
			IdleTimeoutSec:              120,
			GracefulShutdownTimeoutSec:  30,
			MaxHeaderBytes:              1048576,
			MaxHeaderCount:              100,
			MaxCookieBytes:              16384,
			MaxCookiePairs:              200,
			MaxConcurrentRequests:       0,
			MaxQueuedRequests:           0,
			QueuedRequestTimeoutMS:      0,
			MaxConcurrentProxyRequests:  0,
			MaxQueuedProxyRequests:      32,
			QueuedProxyRequestTimeoutMS: 100,
			TLS: settingsListenerAdminServerTLSConfig{
				Enabled:          false,
				CertFile:         "",
				KeyFile:          "",
				MinVersion:       "tls1.2",
				RedirectHTTP:     false,
				HTTPRedirectAddr: "",
				ACME: settingsListenerAdminServerTLSACMEConfig{
					CacheDir: "",
				},
			},
			HTTP3: settingsListenerAdminServerHTTP3Config{
				Enabled:         false,
				AltSvcMaxAgeSec: 86400,
			},
		},
		Runtime: settingsListenerAdminRuntimeConfig{
			GOMAXPROCS:    0,
			MemoryLimitMB: 0,
		},
		Admin: settingsListenerAdminAdminConfig{
			APIBasePath:        "/tukuyomi-api",
			UIBasePath:         "/tukuyomi-ui",
			ListenAddr:         "",
			ExternalMode:       "api_only_external",
			TrustedCIDRs:       []string{"127.0.0.1/32"},
			TrustForwardedFor:  false,
			ReadOnly:           false,
			CORSAllowedOrigins: []string{},
			RateLimit: settingsListenerAdminRateLimitConfig{
				Enabled:           false,
				RPS:               5,
				Burst:             10,
				StatusCode:        429,
				RetryAfterSeconds: 1,
			},
		},
		Storage: settingsListenerAdminStorageConfig{
			Backend:             "",
			DBDriver:            "sqlite",
			DBPath:              "db/tukuyomi.db",
			HotLogRetentionDays: 30,
			DBSyncIntervalSec:   0,
			FileRotateBytes:     8 * 1024 * 1024,
			FileMaxBytes:        256 * 1024 * 1024,
			FileRetentionDays:   7,
		},
		Persistent: settingsListenerAdminPersistentStorageConfig{
			Backend: config.PersistentStorageBackendLocal,
			Local: settingsListenerAdminPersistentStorageLocalConfig{
				BaseDir: config.DefaultPersistentStorageLocalDir,
			},
		},
		Paths: settingsListenerAdminPathsConfig{
			ProxyConfigFile:         "conf/proxy.json",
			SiteConfigFile:          "conf/sites.json",
			PHPRuntimeInventoryFile: "data/php-fpm/inventory.json",
			VhostConfigFile:         "data/php-fpm/vhosts.json",
			ScheduledTaskConfigFile: "conf/scheduled-tasks.json",
			SecurityAuditFile:       "audit/security-audit.ndjson",
			SecurityAuditBlobDir:    "audit/security-audit-blobs",
			CacheRulesFile:          "conf/cache-rules.json",
			CacheStoreFile:          "conf/cache-store.json",
			RulesFile:               "tukuyomi.conf",
			BypassFile:              "conf/waf-bypass.json",
			CountryBlockFile:        "conf/country-block.json",
			RateLimitFile:           "conf/rate-limit.json",
			BotDefenseFile:          "conf/bot-defense.json",
			SemanticFile:            "conf/semantic.json",
			NotificationFile:        "conf/notifications.json",
			IPReputationFile:        "conf/ip-reputation.json",
			LogFile:                 "",
			CRSSetupFile:            "rules/crs/crs-setup.conf",
			CRSRulesDir:             "rules/crs/rules",
			CRSDisabledFile:         "conf/crs-disabled.conf",
		},
		Proxy: settingsListenerAdminProxyConfig{
			RollbackHistorySize: 8,
			Engine: settingsListenerAdminProxyEngineConfig{
				Mode: config.ProxyEngineModeTukuyomiProxy,
			},
		},
		WAF: settingsListenerAdminWAFConfig{
			Engine: settingsListenerAdminWAFEngineConfig{
				Mode: config.WAFEngineModeCoraza,
			},
		},
		Edge: settingsListenerAdminEdgeConfig{
			Enabled: false,
			DeviceAuth: settingsListenerAdminEdgeDeviceAuthConfig{
				Enabled: true,
			},
		},
		RemoteSSH: &settingsListenerAdminRemoteSSHConfig{
			Center: settingsListenerAdminRemoteSSHCenterConfig{
				Enabled:              false,
				MaxTTLSec:            config.DefaultRemoteSSHMaxTTLSec,
				IdleTimeoutSec:       config.DefaultRemoteSSHIdleTimeoutSec,
				MaxSessionsTotal:     config.DefaultRemoteSSHMaxSessionsTotal,
				MaxSessionsPerDevice: config.DefaultRemoteSSHMaxSessionsPerDevice,
			},
			Gateway: settingsListenerAdminRemoteSSHGatewayConfig{
				Enabled: false,
				EmbeddedServer: settingsListenerAdminRemoteSSHEmbeddedConfig{
					Enabled:    false,
					Shell:      "/bin/sh",
					WorkingDir: "/",
				},
			},
		},
		CRS: settingsListenerAdminCRSConfig{
			Enable: true,
		},
		FPTuner: settingsListenerAdminFPTunerConfig{
			Endpoint:        "",
			Model:           "",
			TimeoutSec:      15,
			RequireApproval: true,
			ApprovalTTLSec:  600,
			AuditFile:       "audit/fp-tuner-audit.ndjson",
		},
		Observability: settingsListenerAdminObservabilityConfig{
			Tracing: settingsListenerAdminTracingConfig{
				Enabled:      false,
				ServiceName:  "tukuyomi",
				OTLPEndpoint: "",
				Insecure:     false,
				SampleRatio:  1,
			},
		},
	}
}
