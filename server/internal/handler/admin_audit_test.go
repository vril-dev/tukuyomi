package handler

import (
	"bytes"
	"encoding/json"
	"log"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"tukuyomi/internal/config"
)

type testAdminAuditEntry struct {
	TS      string `json:"ts"`
	Service string `json:"service"`
	Event   string `json:"event"`
	Actor   string `json:"actor"`
	IP      string `json:"ip,omitempty"`
	Count   int    `json:"count"`
}

func TestAdminAuditActorIgnoresActorHeader(t *testing.T) {
	gin.SetMode(gin.TestMode)

	for _, tc := range []struct {
		name          string
		authenticated string
		want          string
	}{
		{name: "authenticated name", authenticated: "operator-user", want: "operator-user"},
		{name: "no authenticated name", want: "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			req := httptest.NewRequest(http.MethodPut, "/", nil)
			req.Header.Set("X-Tukuyomi-Actor", "owner")
			c.Request = req
			if tc.authenticated != "" {
				c.Set("tukuyomi.admin_auth_fallback_actor", tc.authenticated)
			}

			if got := adminAuditActor(c); got != tc.want {
				t.Fatalf("actor=%q want=%q", got, tc.want)
			}
		})
	}
}

func TestAdminAuditActorFallsBackToUnknown(t *testing.T) {
	gin.SetMode(gin.TestMode)

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	c.Request = req

	if got := adminAuditActor(c); got != "unknown" {
		t.Fatalf("actor=%q", got)
	}
}

func TestAdminAuditActorFallsBackToSessionMarker(t *testing.T) {
	gin.SetMode(gin.TestMode)

	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	c.Request = req
	c.Set("tukuyomi.admin_auth_fallback_actor", "session:browser")

	if got := adminAuditActor(c); got != "session:browser" {
		t.Fatalf("actor=%q", got)
	}
}

func TestParseAdminAuditLimitDefaultsAndClamps(t *testing.T) {
	for _, tc := range []struct {
		name  string
		raw   string
		limit int
	}{
		{name: "empty defaults", raw: "", limit: 20},
		{name: "invalid defaults", raw: "nope", limit: 20},
		{name: "zero clamps low", raw: "0", limit: 1},
		{name: "negative clamps low", raw: "-5", limit: 1},
		{name: "high clamps max", raw: "200", limit: 100},
		{name: "valid preserved", raw: "17", limit: 17},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := parseAdminAuditLimit(tc.raw); got != tc.limit {
				t.Fatalf("limit=%d want=%d", got, tc.limit)
			}
		})
	}
}

func TestAppendAndReadAdminAuditLatest(t *testing.T) {
	gin.SetMode(gin.TestMode)

	path := filepath.Join(t.TempDir(), "admin-audit.ndjson")
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	c.Set("tukuyomi.admin_auth_fallback_actor", "alice@example.com")
	req.RemoteAddr = "198.51.100.30:4000"
	req.Header.Set("X-Real-IP", "203.0.113.7")
	req.Header.Set("X-Forwarded-For", "203.0.113.8")
	c.Request = req

	for i := 1; i <= 3; i += 1 {
		info := newAdminAuditInfo(c, "test_event")
		appendAdminAudit(path, "test_audit_write_error", testAdminAuditEntry{
			TS:      info.TS,
			Service: info.Service,
			Event:   info.Event,
			Actor:   info.Actor,
			IP:      info.IP,
			Count:   i,
		})
	}

	entries, err := readAdminAuditLatest[testAdminAuditEntry](path, 2, "test")
	if err != nil {
		t.Fatalf("readAdminAuditLatest: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("entries=%d want=2", len(entries))
	}
	if entries[0].Count != 3 || entries[1].Count != 2 {
		t.Fatalf("counts=%v", []int{entries[0].Count, entries[1].Count})
	}
	if entries[0].Actor != "alice@example.com" {
		t.Fatalf("actor=%q", entries[0].Actor)
	}
	if entries[0].IP != "198.51.100.30" {
		t.Fatalf("ip=%q want the peer; forwarded headers from an untrusted peer are ignored", entries[0].IP)
	}
}

func TestAppendAdminAuditLogsWriteFailuresWithoutPanicking(t *testing.T) {
	path := t.TempDir()
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	defer log.SetOutput(prev)

	appendAdminAudit(path, "test_audit_write_error", map[string]any{
		"event": "test_event",
	})

	if !strings.Contains(buf.String(), `"event":"test_audit_write_error"`) {
		t.Fatalf("log output missing warning event: %s", buf.String())
	}
}

func TestReadAdminAuditLatestMissingFileReturnsEmpty(t *testing.T) {
	entries, err := readAdminAuditLatest[testAdminAuditEntry](filepath.Join(t.TempDir(), "missing.ndjson"), 20, "test")
	if err != nil {
		t.Fatalf("readAdminAuditLatest: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("entries=%d want=0", len(entries))
	}
}

func TestReadAdminAuditLatestDecodeErrorIsLabeled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "broken.ndjson")
	if err := os.WriteFile(path, []byte("{broken}\n"), 0o644); err != nil {
		t.Fatalf("write broken audit: %v", err)
	}

	_, err := readAdminAuditLatest[testAdminAuditEntry](path, 20, "proxy")
	if err == nil {
		t.Fatal("expected decode error")
	}
	if !strings.Contains(err.Error(), "decode proxy audit entry") {
		t.Fatalf("err=%v", err)
	}
}

func TestConfigVersionsRecordTheSignedInUser(t *testing.T) {
	gin.SetMode(gin.TestMode)
	restoreSites := setSiteTLSGlobalsForTest(t)
	defer restoreSites()
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()
	t.Chdir(t.TempDir())

	site := func(upstream string) string {
		return `{"sites":[{"name":"a","hosts":["a.example.com"],"default_upstream":"` + upstream + `","tls":{"mode":"legacy"}}]}`
	}
	app := func(port string) string {
		return `{"vhosts":[{"name":"s1","mode":"static","hostname":"127.0.0.1","listen_port":` + port + `,"document_root":"data/runtime-sites/s1/public"}]}`
	}
	task := func(command string) string {
		return `{"tasks":[{"name":"a","enabled":true,"schedule":"* * * * *","timezone":"UTC","command":"` + command + `"}]}`
	}

	siteETag, _, _ := initSiteAndProxyRuntimeForTest(t, site("http://127.0.0.1:8081"))
	inventoryPath := filepath.Join("data", "php-fpm", "inventory.json")
	inventory := importPHPRuntimeInventoryDBForTest(t, defaultPHPRuntimeInventoryRaw, inventoryPath)
	importVhostRuntimeDBForTest(t, app("9401"), inventory)
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}
	if err := InitVhostRuntime(filepath.Join("data", "php-fpm", "vhosts.json"), 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}
	if _, err := getLogsStatsStore().writeScheduledTaskConfigVersion("", ScheduledTaskConfigFile{}, configVersionSourceImport, "", "test scheduled tasks import", 0); err != nil {
		t.Fatalf("writeScheduledTaskConfigVersion: %v", err)
	}
	if err := InitScheduledTaskRuntime(filepath.Join("data", "scheduled-tasks.json"), 2); err != nil {
		t.Fatalf("InitScheduledTaskRuntime: %v", err)
	}
	_, vhostETag, _, _ := VhostConfigSnapshot()
	_, taskETag, _, _, _ := ScheduledTaskConfigSnapshot()

	for _, tc := range []struct {
		domain   string
		put      gin.HandlerFunc
		rollback gin.HandlerFunc
		etag     string
		raw      string
	}{
		{domain: siteConfigDomain, put: PutSites, rollback: RollbackSites, etag: siteETag, raw: site("http://127.0.0.1:8082")},
		{domain: vhostConfigDomain, put: PutRuntimeApps, rollback: RollbackRuntimeApps, etag: vhostETag, raw: app("9402")},
		{domain: scheduledTaskConfigDomain, put: PutScheduledTasks, rollback: RollbackScheduledTasks, etag: taskETag, raw: task("/usr/bin/env true")},
	} {
		for _, step := range []struct {
			handler gin.HandlerFunc
			user    string
		}{{handler: tc.put, user: "alice"}, {handler: tc.rollback, user: "bob"}} {
			rec := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(rec)
			c.Request = httptest.NewRequest(http.MethodPut, "/", strings.NewReader(mustJSON(map[string]string{"raw": tc.raw})))
			c.Request.Header.Set("Content-Type", "application/json")
			c.Request.Header.Set("If-Match", tc.etag)
			c.Set("tukuyomi.admin_auth_fallback_actor", step.user)
			step.handler(c)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s by %s: status=%d body=%s", tc.domain, step.user, rec.Code, rec.Body.String())
			}
			version, found, err := getLogsStatsStore().loadActiveConfigVersion(tc.domain)
			if err != nil || !found {
				t.Fatalf("%s: load version found=%v err=%v", tc.domain, found, err)
			}
			if version.Actor != step.user {
				t.Errorf("%s %s: actor=%q want %q", tc.domain, version.Source, version.Actor, step.user)
			}
		}
	}
}

// adminWriteForTest is one signed-in request that writes a configuration version.
type adminWriteForTest struct {
	domain  string
	user    string
	handler gin.HandlerFunc
	method  string
	target  string
	body    string
	upload  []byte // sent as the form file instead of body
	params  gin.Params
}

// runAdminWriteForTest sends the request with the ETag that the handler wants and
// checks the user in the version that it wrote.
func runAdminWriteForTest(t *testing.T, w adminWriteForTest, ifMatch string) {
	t.Helper()
	body, contentType := []byte(w.body), "application/json"
	if w.upload != nil {
		var form bytes.Buffer
		mw := multipart.NewWriter(&form)
		part, err := mw.CreateFormFile("file", "upload")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = part.Write(w.upload)
		_ = mw.Close()
		body, contentType = form.Bytes(), mw.FormDataContentType()
	}
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(w.method, w.target, bytes.NewReader(body))
	c.Request.Header.Set("Content-Type", contentType)
	if ifMatch != "" {
		c.Request.Header.Set("If-Match", ifMatch)
	}
	c.Params = w.params
	c.Set("tukuyomi.admin_auth_fallback_actor", w.user)
	w.handler(c)
	if rec.Code != http.StatusOK {
		t.Fatalf("%s %s by %s: status=%d body=%s", w.domain, w.method, w.user, rec.Code, rec.Body.String())
	}
	version, found, err := getLogsStatsStore().loadActiveConfigVersion(w.domain)
	if err != nil || !found {
		t.Fatalf("%s: load version found=%v err=%v", w.domain, found, err)
	}
	if version.Actor != w.user {
		t.Errorf("%s %s (%s): actor=%q want %q", w.domain, w.method, version.Reason, version.Actor, w.user)
	}
}

func TestWAFAndPolicyVersionsRecordTheSignedInUser(t *testing.T) {
	gin.SetMode(gin.TestMode)
	defer saveRulesFileConfigForTest()()
	config.RulesFile = config.DefaultBaseRuleAssetPath
	config.CRSEnable = true
	config.CRSSetupFile = "rules/crs/crs-setup.conf"
	config.CRSRulesDir = "rules/crs/rules"
	store := initConfigDBStoreForTest(t)
	if _, _, err := store.writeWAFRuleAssetsVersion("", []wafRuleAssetVersion{
		{Path: config.DefaultBaseRuleAssetPath, Kind: wafRuleAssetKindBase, Raw: []byte("SecRuleEngine On\n")},
		{Path: config.CRSSetupFile, Kind: wafRuleAssetKindCRSSetup, Raw: []byte("SecRequestBodyAccess On\n")},
		{Path: "rules/crs/rules/REQUEST-901-INITIALIZATION.conf", Kind: wafRuleAssetKindCRSAsset, Raw: []byte("SecRule REQUEST_URI \"@rx test\" \"id:901000,phase:1,pass\"\n")},
	}, configVersionSourceImport, "", "test waf asset import", 0); err != nil {
		t.Fatalf("write waf rule assets: %v", err)
	}
	if _, err := store.writeCRSDisabledConfigVersion("", nil, configVersionSourceImport, "", "test crs disabled import", 0); err != nil {
		t.Fatalf("write crs disabled: %v", err)
	}

	order := `{"assets":[{"path":"custom.conf","kind":"base"},{"path":"` + config.DefaultBaseRuleAssetPath + `","kind":"base"}]}`
	for _, w := range []adminWriteForTest{
		{domain: wafRuleAssetsConfigDomain, user: "alice", handler: PutRules, method: http.MethodPut, target: "/rules",
			body: `{"path":"custom.conf","kind":"base","raw":"SecRequestBodyAccess On\n"}`},
		{domain: wafRuleAssetsConfigDomain, user: "bob", handler: PutRuleAssetOrder, method: http.MethodPut, target: "/rules/order", body: order},
		{domain: wafRuleAssetsConfigDomain, user: "carol", handler: DeleteRuleAsset, method: http.MethodDelete, target: "/rules?path=custom.conf&kind=base"},
		{domain: wafRuleAssetsConfigDomain, user: "alice", handler: PutManagedOverrideRule, method: http.MethodPut, target: "/override-rules",
			body: `{"name":"orders.conf","raw":"SecRuleEngine On\n"}`},
		{domain: wafRuleAssetsConfigDomain, user: "bob", handler: DeleteManagedOverrideRule, method: http.MethodDelete, target: "/override-rules?name=orders.conf"},
		{domain: crsDisabledConfigDomain, user: "carol", handler: PutCRSRuleSets, method: http.MethodPut, target: "/crs-rule-sets", body: `{"enabled":[]}`},
		{domain: mustPolicyJSONSpec(cacheConfigBlobKey).Domain, user: "alice", handler: PutCacheRules, method: http.MethodPut, target: "/cache-rules",
			body: `{"rawMode":true,"raw":"ALLOW prefix=/static/ methods=GET ttl=60"}`},
	} {
		runAdminWriteForTest(t, w, "")
	}
}

func TestRuntimeAndSettingsVersionsRecordTheSignedInUser(t *testing.T) {
	gin.SetMode(gin.TestMode)

	t.Run("tls bindings", func(t *testing.T) {
		defer setSiteTLSGlobalsForTest(t)()
		config.ServerTLSEnabled = true
		config.ServerPublicListenersConfigured = true
		config.ServerPublicListeners = []config.ServerPublicListener{
			{Name: "https", ListenAddr: ":443", Protocol: config.PublicListenerProtocolHTTPS, HTTPBehavior: config.PublicListenerHTTPBehaviorServe, Enabled: true},
			{Name: "http", ListenAddr: ":80", Protocol: config.PublicListenerProtocolHTTP, HTTPBehavior: config.PublicListenerHTTPBehaviorRedirect, RedirectTo: "https", Enabled: true},
		}
		etag, _ := initTLSBindingRuntimeForTest(t, defaultTLSBindingConfigRaw)
		SetServerTLSReloadHook(func(TLSBindingConfigFile, []TLSBindingRuntimeStatus) error { return nil })
		raw := mustJSON(map[string]string{"raw": `{"bindings":[{"name":"blog","hosts":["blog.example.com"],"mode":"acme","acme":{"environment":"staging"}}]}`})
		runAdminWriteForTest(t, adminWriteForTest{domain: tlsBindingConfigDomain, user: "alice", handler: PutTLSBindings, method: http.MethodPut, target: "/tls-bindings", body: raw}, etag)
		runAdminWriteForTest(t, adminWriteForTest{domain: tlsBindingConfigDomain, user: "bob", handler: RollbackTLSBindings, method: http.MethodPost, target: "/tls-bindings/rollback"}, "")
	})

	t.Run("runtime inventories", func(t *testing.T) {
		defer resetPHPProxyFoundationForTest(t)()
		initConfigDBStoreForTest(t)
		tmp := t.TempDir()
		inventoryPath := filepath.Join(tmp, "inventory.json")
		inventory := importPHPRuntimeInventoryDBForTest(t, defaultPHPRuntimeInventoryRaw, inventoryPath)
		importVhostRuntimeDBForTest(t, defaultVhostConfigRaw, inventory)
		if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
			t.Fatal(err)
		}
		psgiPath := filepath.Join(tmp, "psgi-inventory.json")
		prepared, err := preparePSGIRuntimeInventoryRaw(defaultPSGIRuntimeInventoryRaw, psgiPath)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := getLogsStatsStore().writePSGIRuntimeInventoryPreparedConfigVersion("", prepared, configVersionSourceImport, "", "test psgi runtime inventory import", 0); err != nil {
			t.Fatal(err)
		}
		if err := InitPSGIRuntimeInventoryRuntime(psgiPath, 2); err != nil {
			t.Fatal(err)
		}
		if err := InitVhostRuntime(filepath.Join(tmp, "vhosts.json"), 2); err != nil {
			t.Fatal(err)
		}
		_, phpETag, _, _ := PHPRuntimeInventorySnapshot()
		_, psgiETag, _, _ := PSGIRuntimeInventorySnapshot()
		body := mustJSON(map[string]string{"raw": "{}"})
		runAdminWriteForTest(t, adminWriteForTest{domain: phpRuntimeInventoryConfigDomain, user: "alice", handler: PutPHPRuntimes, method: http.MethodPut, target: "/php-runtimes", body: body}, phpETag)
		runAdminWriteForTest(t, adminWriteForTest{domain: phpRuntimeInventoryConfigDomain, user: "bob", handler: RollbackPHPRuntimes, method: http.MethodPost, target: "/php-runtimes/rollback"}, "")
		runAdminWriteForTest(t, adminWriteForTest{domain: psgiRuntimeInventoryConfigDomain, user: "alice", handler: PutPSGIRuntimes, method: http.MethodPut, target: "/psgi-runtimes", body: body}, psgiETag)
		runAdminWriteForTest(t, adminWriteForTest{domain: psgiRuntimeInventoryConfigDomain, user: "bob", handler: RollbackPSGIRuntimes, method: http.MethodPost, target: "/psgi-runtimes/rollback"}, "")
	})

	t.Run("response cache", func(t *testing.T) {
		dir := initShortBodyResponseCacheForTest(t)
		store := initConfigDBStoreForTest(t)
		if _, _, err := store.writeResponseCacheConfigVersion("", responseCacheConfig{StoreDir: dir}, configVersionSourceImport, "", "test seed", 0); err != nil {
			t.Fatal(err)
		}
		if err := InitResponseCacheRuntime(filepath.Join(t.TempDir(), "cache-store.json")); err != nil {
			t.Fatal(err)
		}
		_, etag, _, _ := ResponseCacheSnapshot()
		body := mustJSON(map[string]any{"enabled": true, "store_dir": dir, "max_bytes": 1048576})
		runAdminWriteForTest(t, adminWriteForTest{domain: responseCacheConfigBlobKey, user: "alice", handler: PutResponseCacheStore, method: http.MethodPut, target: "/cache-store", body: body}, etag)
	})

	t.Run("upstream override", func(t *testing.T) {
		tmp := t.TempDir()
		defer saveUpstreamRuntimeFilePathForTest(t, filepath.Join(tmp, "conf", "upstream-runtime.json"))()
		proxyRaw := `{"upstreams":[{"name":"primary","url":"http://127.0.0.1:8080","weight":1,"enabled":true}]}`
		initConfigDBStoreForTest(t)
		importProxyRuntimeDBForTest(t, proxyRaw)
		if err := InitProxyRuntime(filepath.Join(tmp, "proxy.json"), 2); err != nil {
			t.Fatal(err)
		}
		params := gin.Params{{Key: "backend_key", Value: proxyBackendLookupKey("primary", "http://127.0.0.1:8080")}}
		for _, w := range []adminWriteForTest{
			{user: "alice", handler: PutProxyBackendRuntimeOverride, method: http.MethodPut, body: `{"admin_state":"draining"}`},
			{user: "bob", handler: DeleteProxyBackendRuntimeOverride, method: http.MethodDelete},
		} {
			_, etag, _, err := snapshotUpstreamRuntimeFile(currentProxyConfig())
			if err != nil {
				t.Fatal(err)
			}
			w.domain, w.target, w.params = upstreamRuntimeConfigDomain, "/proxy-backends/x/runtime-override", params
			runAdminWriteForTest(t, w, etag)
		}
	})

	t.Run("settings and country", func(t *testing.T) {
		defer saveConfigFilePathForTest(t, writeSettingsConfigFixture(t))()
		initSettingsDBStoreForTest(t)
		_, etag, cfg, err := loadSettingsAppConfig()
		if err != nil {
			t.Fatal(err)
		}
		next := buildSettingsListenerAdminConfig(cfg)
		next.Server.ReadTimeoutSec++
		runAdminWriteForTest(t, adminWriteForTest{domain: appConfigDomain, user: "alice", handler: PutSettingsListenerAdmin, method: http.MethodPut, target: "/settings/listener-admin", body: mustJSON(settingsListenerAdminPutBody{Config: next})}, etag)

		geoIP := []byte("AccountID 12345\nLicenseKey secret\nEditionIDs GeoLite2-Country\n")
		for _, w := range []adminWriteForTest{
			{domain: requestCountryMMDBConfigDomain, user: "alice", handler: UploadRequestCountryDB, method: http.MethodPost, upload: loadSampleCountryMMDBBytes(t)},
			{domain: requestCountryMMDBConfigDomain, user: "bob", handler: DeleteRequestCountryDB, method: http.MethodDelete},
			{domain: requestCountryGeoIPConfigDomain, user: "alice", handler: UploadRequestCountryUpdateConfig, method: http.MethodPost, upload: geoIP},
			{domain: requestCountryGeoIPConfigDomain, user: "bob", handler: DeleteRequestCountryUpdateConfig, method: http.MethodDelete},
		} {
			w.target = "/request-country"
			runAdminWriteForTest(t, w, "")
		}
	})
}

func TestGetSitesAuditReadsDBApplyAndRollback(t *testing.T) {
	restore := setSiteTLSGlobalsForTest(t)
	defer restore()
	reset := resetPHPProxyFoundationForTest(t)
	defer reset()
	t.Chdir(t.TempDir())
	site := `{"sites":[{"name":"test","hosts":["test.example.com"],"default_upstream":"http://127.0.0.1:8081","tls":{"mode":"legacy"}}]}`
	etag, _, _ := initSiteAndProxyRuntimeForTest(t, site)
	runAdminWriteForTest(t, adminWriteForTest{domain: siteConfigDomain, user: "operator", handler: PutSites, method: http.MethodPut, target: "/sites", body: mustJSON(map[string]string{"raw": strings.Replace(site, "8081", "8082", 1)})}, etag)
	runAdminWriteForTest(t, adminWriteForTest{domain: siteConfigDomain, user: "owner", handler: RollbackSites, method: http.MethodPost, target: "/sites/rollback"}, "")
	for _, tc := range []struct {
		limit string
		want  int
	}{{"20", 2}, {"0", 1}} {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodGet, "/sites/audit?limit="+tc.limit, nil)
		GetSitesAudit(c)
		var body struct {
			Entries []proxyRulesAuditEntry `json:"entries"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || rec.Code != http.StatusOK || len(body.Entries) != tc.want {
			t.Fatalf("audit: %s", rec.Body)
		}
		rollback := body.Entries[0]
		if rollback.Event != "sites_rollback" || rollback.Actor != "owner" || rollback.RestoredFrom == nil || rollback.RestoredFrom.ETag != etag || !strings.Contains(rollback.AfterRaw, "8081") || !strings.Contains(rollback.BeforeRaw, "8082") || strings.Contains(rollback.AfterRaw, "tls") {
			t.Fatalf("rollback: %+v", rollback)
		}
		if tc.want == 2 {
			apply := body.Entries[1]
			if apply.Event != "sites_apply" || apply.Actor != "operator" || apply.PrevETag != etag || apply.NextETag != rollback.PrevETag || apply.AfterRaw != rollback.BeforeRaw {
				t.Fatalf("apply: %+v", apply)
			}
		}
	}
}
