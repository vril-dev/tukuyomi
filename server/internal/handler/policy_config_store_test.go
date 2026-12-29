package handler

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"tukuyomi/internal/bypassconf"

	"github.com/gin-gonic/gin"
)

func TestNormalizedPolicyConfigStoresTypedRowsAndVersions(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "policy.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("InitLogsStatsStoreWithBackend: %v", err)
	}
	t.Cleanup(func() {
		_ = InitLogsStatsStore(false, "", 0)
	})
	store := getLogsStatsStore()
	if store == nil {
		t.Fatal("expected sqlite store")
	}

	cacheRaw, err := normalizeCacheRulesPolicyRaw(`{
  "default": {
    "rules": [
      {
        "kind": "ALLOW",
        "match": {"type": "prefix", "value": "/assets/"},
        "methods": ["GET", "HEAD"],
        "ttl": 120,
        "vary": ["Accept-Encoding"]
      }
    ]
  },
  "hosts": {
    "static.example.com": {
      "rules": [
        {
          "kind": "DENY",
          "match": {"type": "exact", "value": "/private"},
          "ttl": 1
        }
      ]
    }
  }
}`)
	if err != nil {
		t.Fatalf("normalize cache rules: %v", err)
	}
	cacheSpec := mustPolicyJSONSpec(cacheConfigBlobKey)
	rec1, err := store.writePolicyJSONConfigVersion("", cacheSpec, cacheRaw, configVersionSourceImport, "", "test cache import", 0)
	if err != nil {
		t.Fatalf("write cache policy: %v", err)
	}
	loadedCache, loadedRec, found, err := store.loadActivePolicyJSONConfig(cacheSpec)
	if err != nil || !found {
		t.Fatalf("load cache found=%v err=%v", found, err)
	}
	if loadedRec.ETag != rec1.ETag {
		t.Fatalf("cache etag=%q want %q", loadedRec.ETag, rec1.ETag)
	}
	if _, err := normalizeCacheRulesPolicyRaw(string(loadedCache)); err != nil {
		t.Fatalf("loaded cache no longer validates: %v\n%s", err, string(loadedCache))
	}

	cacheRaw2, err := normalizeCacheRulesPolicyRaw(`{"default":{"rules":[]}}`)
	if err != nil {
		t.Fatalf("normalize cache rules 2: %v", err)
	}
	rec2, err := store.writePolicyJSONConfigVersion(rec1.ETag, cacheSpec, cacheRaw2, configVersionSourceApply, "", "test cache apply", 0)
	if err != nil {
		t.Fatalf("write cache policy 2: %v", err)
	}
	if _, err := store.writePolicyJSONConfigVersion(rec1.ETag, cacheSpec, cacheRaw, configVersionSourceApply, "", "stale cache apply", 0); !errors.Is(err, errConfigVersionConflict) {
		t.Fatalf("stale policy write err=%v want conflict", err)
	}
	rec3, err := store.writePolicyJSONConfigVersion(rec2.ETag, cacheSpec, cacheRaw, configVersionSourceRollback, "", "test cache rollback", rec1.VersionID)
	if err != nil {
		t.Fatalf("write cache rollback: %v", err)
	}
	if rec3.Generation != 3 || rec3.RestoredFromVersionID != rec1.VersionID {
		t.Fatalf("rollback rec=%+v want generation=3 restored_from=%d", rec3, rec1.VersionID)
	}

	names := []string{"REQUEST-920-PROTOCOL-ENFORCEMENT.conf", "REQUEST-941-APPLICATION-ATTACK-XSS.conf"}
	if _, err := store.writeCRSDisabledConfigVersion("", names, configVersionSourceImport, "", "test crs import", 0); err != nil {
		t.Fatalf("write crs disabled: %v", err)
	}
	loadedNames, _, found, err := store.loadActiveCRSDisabledConfig()
	if err != nil || !found {
		t.Fatalf("load crs found=%v err=%v", found, err)
	}
	if len(loadedNames) != 2 || loadedNames[0] != names[0] || loadedNames[1] != names[1] {
		t.Fatalf("loaded crs names=%v", loadedNames)
	}

	overrideRec, rules, err := store.writeManagedOverrideRulesVersion("", []managedOverrideRuleVersion{
		{Name: "one.conf", Raw: []byte("SecRule ARGS:test \"@rx one\" \"id:1001,phase:1,pass\"\n")},
		{Name: "two.conf", Raw: []byte("SecRule ARGS:test \"@rx two\" \"id:1002,phase:1,pass\"\n")},
	}, configVersionSourceImport, "", "test override import", 0)
	if err != nil {
		t.Fatalf("write override rules: %v", err)
	}
	loadedRules, loadedOverrideRec, found, err := store.loadActiveManagedOverrideRules()
	if err != nil || !found {
		t.Fatalf("load override found=%v err=%v", found, err)
	}
	if loadedOverrideRec.ETag != overrideRec.ETag || len(loadedRules) != len(rules) {
		t.Fatalf("loaded override rec=%+v rules=%v", loadedOverrideRec, loadedRules)
	}

	db := openPolicySQLiteForTest(t, dbPath)
	defer db.Close()
	for table, wantMin := range map[string]int{
		"cache_rule_scopes":       1,
		"cache_rules":             1,
		"cache_rule_methods":      1,
		"cache_rule_vary_headers": 1,
		"crs_disabled_rules":      2,
		"override_rules":          2,
		"override_rule_versions":  2,
	} {
		if got := countPolicyRowsForTest(t, db, table); got < wantMin {
			t.Fatalf("%s rows=%d want >= %d", table, got, wantMin)
		}
	}
	if got := rec3.Generation; got != 3 {
		t.Fatalf("cache generation=%d want 3", got)
	}
	if got := countPolicyRowsForTest(t, db, "config_rollbacks"); got != 1 {
		t.Fatalf("config_rollbacks rows=%d want 1", got)
	}
	for _, key := range []string{cacheConfigBlobKey, crsDisabledConfigBlobKey, overrideRuleConfigBlobKey("one.conf")} {
		if _, _, found, err := store.GetConfigBlob(key); err != nil || found {
			t.Fatalf("legacy config blob %q found=%v err=%v", key, found, err)
		}
	}
}

func TestPolicyWriteExpectedETagAllowsInitialDBWriteFromFallbackETag(t *testing.T) {
	store := initConfigDBStoreForTest(t)
	spec := mustPolicyJSONSpec(cacheConfigBlobKey)
	raw, err := normalizeCacheRulesPolicyRaw(`{"default":{"rules":[]}}`)
	if err != nil {
		t.Fatalf("normalize cache rules: %v", err)
	}

	fallbackETag := bypassconf.ComputeETag(raw)
	expected := policyWriteExpectedETag(fallbackETag, nil, configVersionRecord{})
	if expected != "" {
		t.Fatalf("initial expected etag=%q want empty", expected)
	}
	rec, err := store.writePolicyJSONConfigVersion(expected, spec, raw, configVersionSourceApply, "", "initial cache rules update", 0)
	if err != nil {
		t.Fatalf("initial policy write should not conflict: %v", err)
	}

	loadedRaw, loadedRec, found, err := store.loadActivePolicyJSONConfig(spec)
	if err != nil || !found {
		t.Fatalf("load active policy found=%v err=%v", found, err)
	}
	if loadedRec.ETag != rec.ETag {
		t.Fatalf("loaded etag=%q want %q", loadedRec.ETag, rec.ETag)
	}
	if translated := policyWriteExpectedETag(fallbackETag, loadedRaw, loadedRec); translated != loadedRec.ETag {
		t.Fatalf("content etag translated to %q want %q", translated, loadedRec.ETag)
	}
}

func TestWritePolicyJSONConfigUpdateReturnsCurrentETagOnConflict(t *testing.T) {
	gin.SetMode(gin.TestMode)
	store := initConfigDBStoreForTest(t)
	spec := mustPolicyJSONSpec(cacheConfigBlobKey)
	raw1, err := normalizeCacheRulesPolicyRaw(`{"default":{"rules":[]}}`)
	if err != nil {
		t.Fatalf("normalize first cache rules: %v", err)
	}
	raw2, err := normalizeCacheRulesPolicyRaw(`{"default":{"rules":[{"kind":"ALLOW","match":{"type":"prefix","value":"/assets/"},"ttl":60}]}}`)
	if err != nil {
		t.Fatalf("normalize second cache rules: %v", err)
	}

	firstRec := httptest.NewRecorder()
	firstCtx, _ := gin.CreateTestContext(firstRec)
	firstCtx.Request = httptest.NewRequest(http.MethodPut, "/cache-rules", nil)
	rec1, ok := writePolicyJSONConfigUpdate(firstCtx, store, policyJSONConfigUpdate{
		Spec:          spec,
		NormalizedRaw: raw1,
		Normalize:     normalizeCacheRulesPolicyRaw,
		ReadReason:    "cache rules",
		UpdateReason:  "test cache rules update",
		DBErrorLabel:  "cache-rules",
	})
	if !ok {
		t.Fatalf("first helper write failed with status=%d body=%s", firstRec.Code, firstRec.Body.String())
	}

	rec2, err := store.writePolicyJSONConfigVersion(rec1.ETag, spec, raw2, configVersionSourceApply, "", "test concurrent cache rules update", 0)
	if err != nil {
		t.Fatalf("write concurrent cache rules: %v", err)
	}

	staleRec := httptest.NewRecorder()
	staleCtx, _ := gin.CreateTestContext(staleRec)
	staleCtx.Request = httptest.NewRequest(http.MethodPut, "/cache-rules", nil)
	staleCtx.Request.Header.Set("If-Match", rec1.ETag)
	if _, ok := writePolicyJSONConfigUpdate(staleCtx, store, policyJSONConfigUpdate{
		Spec:          spec,
		NormalizedRaw: raw1,
		Normalize:     normalizeCacheRulesPolicyRaw,
		ReadReason:    "cache rules",
		UpdateReason:  "test stale cache rules update",
		DBErrorLabel:  "cache-rules",
	}); ok {
		t.Fatal("stale helper write unexpectedly succeeded")
	}
	if staleRec.Code != http.StatusConflict {
		t.Fatalf("status=%d want=%d body=%s", staleRec.Code, http.StatusConflict, staleRec.Body.String())
	}
	var body map[string]string
	if err := json.Unmarshal(staleRec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode conflict body: %v", err)
	}
	if body["currentETag"] != rec2.ETag {
		t.Fatalf("currentETag=%q want %q", body["currentETag"], rec2.ETag)
	}
}

func TestInitPolicyJSONConfigFromDBRequiresNormalizedRows(t *testing.T) {
	initConfigDBStoreForTest(t)
	handled, err := initPolicyJSONConfigFromDB(policyJSONConfigDBInit{
		Spec:        mustPolicyJSONSpec(cacheConfigBlobKey),
		Normalize:   normalizeCacheRulesPolicyRaw,
		ReadReason:  "cache rules",
		ConfigLabel: "cache rules",
		Apply: func([]byte) error {
			t.Fatal("apply should not run when normalized rows are missing")
			return nil
		},
	})
	if !handled {
		t.Fatal("expected db-backed init path to be handled")
	}
	if err == nil {
		t.Fatal("expected missing normalized rows error")
	}
	want := "normalized cache rules config missing in db; run make db-import before removing seed files"
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("err=%q want %q", err.Error(), want)
	}
}

func openPolicySQLiteForTest(t *testing.T, dbPath string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	return db
}

func countPolicyRowsForTest(t *testing.T, db *sql.DB, table string) int {
	t.Helper()
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&count); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return count
}

// Two host keys that normalize to the same name would make the scope in effect
// depend on map iteration order, so every per-host policy rejects them.
func TestPolicyHostScopesRejectDuplicateNormalizedHosts(t *testing.T) {
	parsers := map[string]func(string) error{
		"rate_limit": func(raw string) error {
			_, err := ValidateRateLimitRaw(raw)
			return err
		},
		"country_block": func(raw string) error {
			_, err := ParseCountryBlockRaw(raw)
			return err
		},
		"bot_defense": func(raw string) error {
			_, err := ValidateBotDefenseRaw(raw)
			return err
		},
		"semantic": func(raw string) error {
			_, err := ValidateSemanticRaw(raw)
			return err
		},
		"ip_reputation": func(raw string) error {
			_, err := ValidateIPReputationRaw(raw)
			return err
		},
	}
	for name, parse := range parsers {
		t.Run(name, func(t *testing.T) {
			if err := parse(`{"default":{},"hosts":{"example.com":{},"example.org.":{}}}`); err != nil {
				t.Fatalf("distinct hosts: %v", err)
			}
			for _, other := range []string{"example.com.", "EXAMPLE.com"} {
				err := parse(`{"default":{},"hosts":{"example.com":{},"` + other + `":{}}}`)
				if err == nil || !strings.Contains(err.Error(), `duplicate normalized host scope "example.com"`) {
					t.Fatalf("hosts example.com and %s: error = %v, want duplicate host scope", other, err)
				}
			}
		})
	}
}

// GET hides the secrets of the notification and bot defense policies, and a
// PUT of that answer keeps them.
func TestPolicySecretsAreRedactedAndKept(t *testing.T) {
	gin.SetMode(gin.TestMode)
	store := initConfigDBStoreForTest(t)
	t.Cleanup(func() {
		_ = applyNotificationPolicyRaw([]byte(`{"enabled":false}`))
		_ = applyBotDefensePolicyRaw([]byte(`{"enabled":false}`))
	})
	for _, tc := range []struct {
		name     string
		spec     policyJSONConfigSpec
		get, put gin.HandlerFunc
		stored   string
		secrets  []string
		edit     func(string) string
		edited   string
		unknown  string
	}{
		{
			name: "notifications", spec: notificationPolicyJSONDomain.Spec,
			get: GetNotificationRules, put: PutNotificationRules,
			stored: `{"enabled":true,"cooldown_seconds":60,"sinks":[
				{"name":"chat","type":"webhook","enabled":true,"webhook_url":"https://hooks.example.test/T0/hook-secret","headers":{"X-Key":"header-secret"}},
				{"name":"mail","type":"email","enabled":true,"smtp_address":"mail.example.test:587","smtp_username":"user-secret","smtp_password":"smtp-secret","from":"a@example.test","to":["b@example.test"]}]}`,
			secrets: []string{"hook-secret", "header-secret", "user-secret", "smtp-secret"},
			// The sinks change places, so a secret must follow the name.
			edit: func(raw string) string {
				var cfg notificationConfig
				if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
					t.Fatal(err)
				}
				cfg.CooldownSeconds = 61
				cfg.Sinks[0], cfg.Sinks[1] = cfg.Sinks[1], cfg.Sinks[0]
				return mustJSON(cfg)
			},
			edited:  `"cooldown_seconds": 61`,
			unknown: `{"enabled":true,"sinks":[{"name":"new","type":"webhook","enabled":true,"webhook_url":"[redacted]"}]}`,
		},
		{
			name: "bot defense", spec: botDefensePolicyJSONDomain.Spec,
			get: GetBotDefenseRules, put: PutBotDefenseRules,
			stored:  `{"default":{"enabled":true,"mode":"suspicious","challenge_secret":"default-secret-1234"},"hosts":{"a.example.test":{"enabled":true,"challenge_secret":"host-secret-1234"}}}`,
			secrets: []string{"default-secret-1234", "host-secret-1234"},
			edit:    func(raw string) string { return strings.Replace(raw, `"mode": "suspicious"`, `"mode": "always"`, 1) },
			edited:  `"mode": "always"`,
			unknown: `{"default":{"enabled":true},"hosts":{"new.example.test":{"enabled":true,"challenge_secret":"[redacted]"}}}`,
		},
	} {
		r := gin.New()
		r.GET("/policy", tc.get)
		r.PUT("/policy", tc.put)
		call := func(method, raw, etag string) (int, string) {
			body, _ := json.Marshal(map[string]string{"raw": raw})
			req := httptest.NewRequest(method, "/policy", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("If-Match", etag)
			w := httptest.NewRecorder()
			r.ServeHTTP(w, req)
			return w.Code, w.Body.String()
		}
		get := func() (raw, etag string) {
			code, body := call(http.MethodGet, "", "")
			var out struct{ Raw, ETag string }
			if err := json.Unmarshal([]byte(body), &out); err != nil || code != http.StatusOK {
				t.Fatalf("%s: GET %d %s", tc.name, code, body)
			}
			for _, secret := range tc.secrets {
				if strings.Contains(body, secret) {
					t.Fatalf("%s: GET shows %q: %s", tc.name, secret, body)
				}
			}
			return out.Raw, out.ETag
		}
		_, etag := get()
		if code, body := call(http.MethodPut, tc.stored, etag); code != http.StatusOK {
			t.Fatalf("%s: PUT %d %s", tc.name, code, body)
		}
		raw, etag := get()
		if code, body := call(http.MethodPut, tc.edit(raw), etag); code != http.StatusOK {
			t.Fatalf("%s: PUT of the redacted policy %d %s", tc.name, code, body)
		}
		stored, _, _, err := store.loadActivePolicyJSONConfig(tc.spec)
		if err != nil || !strings.Contains(string(stored), tc.edited) {
			t.Fatalf("%s: err=%v stored=%s", tc.name, err, stored)
		}
		for _, secret := range tc.secrets {
			if strings.Count(string(stored), secret) != 1 {
				t.Fatalf("%s: %q was lost or copied: %s", tc.name, secret, stored)
			}
		}
		_, etag = get()
		if code, body := call(http.MethodPut, tc.unknown, etag); code != http.StatusUnprocessableEntity || !strings.Contains(body, "redacted") {
			t.Fatalf("%s: PUT of a marker without a stored value %d %s", tc.name, code, body)
		}
	}
	var sinks notificationConfig
	stored, _, _, _ := store.loadActivePolicyJSONConfig(notificationPolicyJSONDomain.Spec)
	if err := json.Unmarshal(stored, &sinks); err != nil || sinks.Sinks[0].Name != "mail" || sinks.Sinks[0].SMTPPassword != "smtp-secret" || !strings.HasSuffix(sinks.Sinks[1].WebhookURL, "hook-secret") {
		t.Fatalf("the secrets did not follow the sinks: %+v err=%v", sinks.Sinks, err)
	}
}
