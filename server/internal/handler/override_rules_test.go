package handler

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"tukuyomi/internal/bypassconf"
	"tukuyomi/internal/config"
	"tukuyomi/internal/waf"
)

const standaloneOverrideRuleSample = `SecRuleEngine On

SecRule ARGS:q "@rx (?i)(<script|union([[:space:]]+all)?[[:space:]]+select|benchmark\s*\(|sleep\s*\()" \
  "id:100001,phase:2,deny,status:403,log,msg:'suspicious search query'"
`

func TestValidateManagedOverrideRuleAcceptsStandaloneRule(t *testing.T) {
	gin.SetMode(gin.TestMode)

	restore := saveOverrideRulesConfigForTest()
	defer restore()

	tmp := t.TempDir()
	config.OverrideRulesDir = filepath.Join(tmp, "conf", "rules")
	dbPath := filepath.Join(tmp, "tukuyomi.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("init sqlite store: %v", err)
	}
	t.Cleanup(func() {
		_ = InitLogsStatsStore(false, "", 0)
	})

	body := overrideRuleBody{
		Name: "orders-preview.conf",
		Raw:  standaloneOverrideRuleSample,
	}
	payload, _ := json.Marshal(body)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/tukuyomi-api/override-rules:validate", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	c, _ := gin.CreateTestContext(rec)
	c.Request = req

	ValidateManagedOverrideRule(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestPutManagedOverrideRuleRoundTrip(t *testing.T) {
	gin.SetMode(gin.TestMode)

	restore := saveOverrideRulesConfigForTest()
	defer restore()

	tmp := t.TempDir()
	config.OverrideRulesDir = filepath.Join(tmp, "conf", "rules")
	dbPath := filepath.Join(tmp, "tukuyomi.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("init sqlite store: %v", err)
	}
	t.Cleanup(func() {
		_ = InitLogsStatsStore(false, "", 0)
	})

	body := overrideRuleBody{
		Name: "orders-preview.conf",
		Raw: `SecRuleEngine On

SecRule REQUEST_URI "@streq /api/orders/preview" "id:100001,phase:1,pass,nolog,ctl:ruleRemoveById=942100"
`,
	}
	raw, _ := json.Marshal(body)

	store := getLogsStatsStore()
	if store == nil {
		t.Fatal("expected sqlite store")
	}
	seedBaseWAFRuleAssetsForTest(t, store)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/tukuyomi-api/override-rules", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	c, _ := gin.CreateTestContext(rec)
	c.Request = req

	PutManagedOverrideRule(c)

	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}

	target := filepath.Join(config.OverrideRulesDir, body.Name)
	if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("override file should not be written, stat err=%v", err)
	}

	assets, _, found, err := store.loadActiveWAFRuleAssets()
	if err != nil || !found {
		t.Fatalf("load waf rule assets from db found=%v err=%v", found, err)
	}
	gotRule, ok := wafRuleAssetMap(assets)[filepath.ToSlash(target)]
	if !ok {
		t.Fatalf("%s not found in DB rule assets: %v", body.Name, assets)
	}
	if strings.TrimSpace(string(gotRule.Raw)) != strings.TrimSpace(body.Raw) {
		t.Fatalf("saved override mismatch:\n got=%s\nwant=%s", string(gotRule.Raw), body.Raw)
	}
}

func TestPutManagedOverrideRuleRequiresDBStore(t *testing.T) {
	gin.SetMode(gin.TestMode)

	restore := saveOverrideRulesConfigForTest()
	defer restore()
	if err := InitLogsStatsStore(false, "", 0); err != nil {
		t.Fatalf("disable store: %v", err)
	}
	t.Cleanup(func() {
		_ = InitLogsStatsStore(false, "", 0)
	})

	tmp := t.TempDir()
	config.OverrideRulesDir = filepath.Join(tmp, "conf", "rules")

	body := overrideRuleBody{
		Name: "orders-preview.conf",
		Raw: `SecRuleEngine On

SecRule REQUEST_URI "@streq /api/orders/preview" "id:100001,phase:1,pass,nolog,ctl:ruleRemoveById=942100"
`,
	}
	raw, _ := json.Marshal(body)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/tukuyomi-api/override-rules", bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	c, _ := gin.CreateTestContext(rec)
	c.Request = req

	PutManagedOverrideRule(c)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	target := filepath.Join(config.OverrideRulesDir, body.Name)
	if _, err := os.Stat(target); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("override file should not be written without DB store, stat err=%v", err)
	}
}

func TestDeleteManagedOverrideRuleRejectsInUse(t *testing.T) {
	gin.SetMode(gin.TestMode)

	restore := saveOverrideRulesConfigForTest()
	defer restore()

	tmp := t.TempDir()
	config.OverrideRulesDir = filepath.Join(tmp, "conf", "rules")
	target := filepath.Join(config.OverrideRulesDir, "orders-preview.conf")
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatalf("mkdir override dir: %v", err)
	}
	if err := os.WriteFile(target, []byte("SecRuleEngine On\n"), 0o644); err != nil {
		t.Fatalf("write override file: %v", err)
	}

	bypassPath := filepath.Join(tmp, "conf", "waf-bypass.json")
	bypassRaw := `{"entries":[{"path":"/api/orders/preview","extra_rule":"` + target + `"}]}`
	if err := os.MkdirAll(filepath.Dir(bypassPath), 0o755); err != nil {
		t.Fatalf("mkdir bypass dir: %v", err)
	}
	if err := os.WriteFile(bypassPath, []byte(bypassRaw), 0o644); err != nil {
		t.Fatalf("write bypass file: %v", err)
	}
	if err := bypassconf.Init(bypassPath, ""); err != nil {
		t.Fatalf("init bypass loader: %v", err)
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodDelete, "/tukuyomi-api/override-rules?name=orders-preview.conf", nil)
	c, _ := gin.CreateTestContext(rec)
	c.Request = req

	DeleteManagedOverrideRule(c)

	if rec.Code != http.StatusConflict {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestImportManagedOverrideRulesStorageIgnoresFileSeed(t *testing.T) {
	restore := saveOverrideRulesConfigForTest()
	defer restore()

	tmp := t.TempDir()
	config.OverrideRulesDir = filepath.Join(tmp, "conf", "rules")
	target := filepath.Join(config.OverrideRulesDir, "orders-preview.conf")
	fileRaw := []byte(`SecRuleEngine On

SecRule REQUEST_URI "@streq /api/orders/preview" "id:100001,phase:1,pass,nolog"
`)
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatalf("mkdir override dir: %v", err)
	}
	if err := os.WriteFile(target, fileRaw, 0o644); err != nil {
		t.Fatalf("write override file: %v", err)
	}

	dbPath := filepath.Join(tmp, "tukuyomi.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("init sqlite store: %v", err)
	}
	t.Cleanup(func() {
		_ = InitLogsStatsStore(false, "", 0)
	})

	if err := importManagedOverrideRulesStorage(); err != nil {
		t.Fatalf("import override storage: %v", err)
	}

	store := getLogsStatsStore()
	if store == nil {
		t.Fatal("expected sqlite store")
	}
	if rules, _, found, err := store.loadActiveManagedOverrideRules(); err != nil || found || len(rules) != 0 {
		t.Fatalf("filesystem override seed should not be imported found=%v rules=%v err=%v", found, rules, err)
	}
	if _, _, found, err := store.GetConfigBlob(overrideRuleConfigBlobKey("orders-preview.conf")); err != nil || found {
		t.Fatalf("legacy override blob found=%v err=%v", found, err)
	}
}

func TestSyncManagedOverrideRulesStorageImportsLegacyBlobWithoutRestoringFile(t *testing.T) {
	restore := saveOverrideRulesConfigForTest()
	defer restore()

	tmp := t.TempDir()
	config.OverrideRulesDir = filepath.Join(tmp, "conf", "rules")
	target := filepath.Join(config.OverrideRulesDir, "orders-preview.conf")
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		t.Fatalf("mkdir override dir: %v", err)
	}
	if err := os.WriteFile(target, []byte("SecRuleEngine On\n"), 0o644); err != nil {
		t.Fatalf("write override file: %v", err)
	}

	dbPath := filepath.Join(tmp, "tukuyomi.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("init sqlite store: %v", err)
	}
	t.Cleanup(func() {
		_ = InitLogsStatsStore(false, "", 0)
	})

	store := getLogsStatsStore()
	if store == nil {
		t.Fatal("expected sqlite store")
	}
	seedBaseWAFRuleAssetsForTest(t, store)
	dbRaw := []byte(`SecRuleEngine On

SecRule REQUEST_URI "@streq /api/orders/preview" "id:100001,phase:1,pass,nolog,ctl:ruleRemoveById=942100"
`)
	if err := store.UpsertConfigBlob(
		overrideRuleConfigBlobKey("orders-preview.conf"),
		dbRaw,
		bypassconf.ComputeETag(dbRaw),
		time.Now().UTC(),
	); err != nil {
		t.Fatalf("upsert config blob: %v", err)
	}

	if err := SyncManagedOverrideRulesStorage(); err != nil {
		t.Fatalf("sync override storage: %v", err)
	}

	if got, err := os.ReadFile(target); err != nil || strings.TrimSpace(string(got)) != "SecRuleEngine On" {
		t.Fatalf("existing file should not be restored from db blob got=%q err=%v", string(got), err)
	}
	// The legacy domain is closed once its rules are in waf_rule_assets.
	rules, _, found, err := store.loadActiveManagedOverrideRules()
	if err != nil || !found || len(rules) != 0 {
		t.Fatalf("legacy override rules after migration: rules=%v found=%v err=%v, want a closed empty version", rules, found, err)
	}
	if _, _, found, err := store.GetConfigBlob(overrideRuleConfigBlobKey("orders-preview.conf")); err != nil || found {
		t.Fatalf("legacy override blob found=%v err=%v", found, err)
	}
	assets, _, found, err := store.loadActiveWAFRuleAssets()
	if err != nil || !found {
		t.Fatalf("load active waf rule assets found=%v err=%v", found, err)
	}
	gotAsset, ok := wafRuleAssetMap(assets)[filepath.ToSlash(target)]
	if !ok || gotAsset.Kind != wafRuleAssetKindBypassExtra || strings.TrimSpace(string(gotAsset.Raw)) != strings.TrimSpace(string(dbRaw)) {
		t.Fatalf("migrated bypass extra rule asset not found or changed: %v", assets)
	}
}

func setupLegacyOverrideRulesStoreForTest(t *testing.T) *wafEventStore {
	t.Helper()
	restore := saveOverrideRulesConfigForTest()
	t.Cleanup(restore)
	tmp := t.TempDir()
	config.OverrideRulesDir = filepath.Join(tmp, "conf", "rules")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", filepath.Join(tmp, "tukuyomi.db"), "", 30); err != nil {
		t.Fatalf("init sqlite store: %v", err)
	}
	t.Cleanup(func() { _ = InitLogsStatsStore(false, "", 0) })
	store := getLogsStatsStore()
	seedBaseWAFRuleAssetsForTest(t, store)
	return store
}

func legacySnippetPathForTest(name string) string {
	return filepath.ToSlash(filepath.Join(config.OverrideRulesDir, name))
}

// replaceWAFRuleAssetsForTest stands for an operator edit or an import of
// the WAF rule assets: it keeps every asset except the snippets and sets the
// snippets given.
func replaceWAFRuleAssetsForTest(t *testing.T, store *wafEventStore, snippets map[string]string) {
	t.Helper()
	assets, rec, found, err := store.loadActiveWAFRuleAssets()
	if err != nil || !found {
		t.Fatalf("load waf rule assets found=%v err=%v", found, err)
	}
	var next []wafRuleAssetVersion
	for _, asset := range assets {
		if asset.Kind != wafRuleAssetKindBypassExtra {
			next = append(next, asset)
		}
	}
	for name, raw := range snippets {
		next = append(next, wafRuleAssetVersion{Path: legacySnippetPathForTest(name), Kind: wafRuleAssetKindBypassExtra, Raw: []byte(raw), ETag: bypassconf.ComputeETag([]byte(raw))})
	}
	if _, _, err := store.writeWAFRuleAssetsVersion(rec.ETag, next, configVersionSourceApply, "", "test", 0); err != nil {
		t.Fatalf("write waf rule assets: %v", err)
	}
}

func snippetsForTest(t *testing.T, store *wafEventStore) map[string]string {
	t.Helper()
	assets, _, found, err := store.loadActiveWAFRuleAssets()
	if err != nil || !found {
		t.Fatalf("load waf rule assets found=%v err=%v", found, err)
	}
	out := map[string]string{}
	for _, asset := range assets {
		if asset.Kind == wafRuleAssetKindBypassExtra {
			out[filepath.Base(asset.Path)] = string(asset.Raw)
		}
	}
	return out
}

// After the migration, edits, deletions and imports of the snippets stay:
// later starts, imports and syncs do not copy the legacy text again.
func TestLegacyOverrideRulesAreMigratedOnce(t *testing.T) {
	store := setupLegacyOverrideRulesStoreForTest(t)
	const legacy = "SecRuleEngine On\n# legacy\n"
	if err := store.UpsertConfigBlob(overrideRuleConfigBlobKey("a.conf"), []byte(legacy), bypassconf.ComputeETag([]byte(legacy)), time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := SyncManagedOverrideRulesStorage(); err != nil {
		t.Fatalf("first sync: %v", err)
	}
	if got := snippetsForTest(t, store); got["a.conf"] != legacy {
		t.Fatalf("after migration: %v", got)
	}

	const edited = "SecRuleEngine On\n# edited\n"
	replaceWAFRuleAssetsForTest(t, store, map[string]string{"a.conf": edited})
	for _, sync := range []func() error{SyncManagedOverrideRulesStorage, importManagedOverrideRulesStorage} {
		if err := sync(); err != nil {
			t.Fatalf("sync after edit: %v", err)
		}
	}
	if got := snippetsForTest(t, store); got["a.conf"] != edited {
		t.Fatalf("edit undone: %v", got)
	}

	replaceWAFRuleAssetsForTest(t, store, nil) // an import without the snippet
	if err := SyncManagedOverrideRulesStorage(); err != nil {
		t.Fatalf("sync after import: %v", err)
	}
	if got := snippetsForTest(t, store); len(got) != 0 {
		t.Fatalf("snippet restored after an import removed it: %v", got)
	}
}

// A database that was upgraded before this fix still has active legacy rows.
// Its first run only adds names missing from waf_rule_assets, keeps the
// operator's current text, and closes the legacy domain.
func TestLegacyOverrideRulesFirstRunKeepsCurrentSnippets(t *testing.T) {
	store := setupLegacyOverrideRulesStoreForTest(t)
	const old = "SecRuleEngine On\n# legacy\n"
	const current = "SecRuleEngine On\n# current\n"
	if _, _, err := store.writeManagedOverrideRulesVersion("", []managedOverrideRuleVersion{
		{Name: "a.conf", Raw: []byte(old), ETag: bypassconf.ComputeETag([]byte(old))},
		{Name: "b.conf", Raw: []byte(old), ETag: bypassconf.ComputeETag([]byte(old))},
	}, configVersionSourceImport, "", "legacy override rules import", 0); err != nil {
		t.Fatal(err)
	}
	replaceWAFRuleAssetsForTest(t, store, map[string]string{"a.conf": current})

	if err := SyncManagedOverrideRulesStorage(); err != nil {
		t.Fatalf("first run: %v", err)
	}
	got := snippetsForTest(t, store)
	if got["a.conf"] != current || got["b.conf"] != old || len(got) != 2 {
		t.Fatalf("after the first run: %v, want a.conf kept and b.conf added", got)
	}
	rules, _, found, err := store.loadActiveManagedOverrideRules()
	if err != nil || !found || len(rules) != 0 {
		t.Fatalf("legacy domain: rules=%v found=%v err=%v, want closed", rules, found, err)
	}

	replaceWAFRuleAssetsForTest(t, store, map[string]string{"a.conf": current})
	if err := SyncManagedOverrideRulesStorage(); err != nil {
		t.Fatalf("second run: %v", err)
	}
	if got := snippetsForTest(t, store); len(got) != 1 || got["a.conf"] != current {
		t.Fatalf("after the second run: %v, want b.conf to stay removed", got)
	}
}

func TestGetEngineForExtraRuleLoadsManagedOverrideFromDBWithoutFile(t *testing.T) {
	restore := saveOverrideRulesConfigForTest()
	defer restore()

	tmp := t.TempDir()
	config.OverrideRulesDir = filepath.Join(tmp, "conf", "rules")
	target := filepath.Join(config.OverrideRulesDir, "orders-preview.conf")

	dbPath := filepath.Join(tmp, "tukuyomi.db")
	if err := InitLogsStatsStoreWithBackend("db", "sqlite", dbPath, "", 30); err != nil {
		t.Fatalf("init sqlite store: %v", err)
	}
	t.Cleanup(func() {
		_ = InitLogsStatsStore(false, "", 0)
		waf.InvalidateOverrideWAF(target)
	})

	store := getLogsStatsStore()
	dbRaw := []byte(`SecRuleEngine On

SecRule REQUEST_URI "@streq /api/orders/preview" "id:100001,phase:1,pass,nolog"
`)
	if _, _, err := store.writeWAFRuleAssetsVersion("", []wafRuleAssetVersion{
		{Path: config.DefaultBaseRuleAssetPath, Kind: wafRuleAssetKindBase, Raw: []byte("SecRuleEngine On\n")},
		{Path: target, Kind: wafRuleAssetKindBypassExtra, Raw: dbRaw},
	}, configVersionSourceImport, "", "test waf rule assets import", 0); err != nil {
		t.Fatalf("write waf rule assets: %v", err)
	}

	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("override file should not exist before WAF load, stat err=%v", err)
	}
	if _, err := waf.GetEngineForExtraRule(target); err != nil {
		t.Fatalf("load extra rule from DB: %v", err)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("override file should not be materialized by WAF load, stat err=%v", err)
	}
}

func saveOverrideRulesConfigForTest() func() {
	oldOverrideRulesDir := config.OverrideRulesDir
	oldBypassFile := config.BypassFile
	oldStrict := config.StrictOverride

	return func() {
		config.OverrideRulesDir = oldOverrideRulesDir
		config.BypassFile = oldBypassFile
		config.StrictOverride = oldStrict
	}
}

func seedBaseWAFRuleAssetsForTest(t *testing.T, store *wafEventStore) {
	t.Helper()
	if _, _, err := store.writeWAFRuleAssetsVersion("", []wafRuleAssetVersion{{
		Path: config.DefaultBaseRuleAssetPath,
		Kind: wafRuleAssetKindBase,
		Raw:  []byte("SecRuleEngine On\n"),
	}}, configVersionSourceImport, "", "test base waf asset import", 0); err != nil {
		t.Fatalf("write base waf rule asset: %v", err)
	}
}
