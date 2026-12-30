package handler

import (
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"tukuyomi/internal/config"
)

func TestNormalizedRuntimeConfigStoresVersionedTypedRows(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "store.db")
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

	bootstrapCfg, err := config.LoadAppConfigRaw([]byte(`{
  "admin": {
    "allow_insecure_defaults": true
  },
  "storage": {
    "db_driver": "sqlite",
    "db_path": "bootstrap-only.db"
  }
}`))
	if err != nil {
		t.Fatalf("load bootstrap app config: %v", err)
	}
	candidateCfg, err := config.LoadAppConfigRaw([]byte(`{
  "server": {
    "listen_addr": ":19090"
  },
  "storage": {
    "db_driver": "mysql",
    "db_path": "must-not-be-authoritative.db",
    "db_dsn": "must-not-be-authoritative"
  },
  "admin": {
    "allow_insecure_defaults": false
  },
  "paths": {
    "proxy_config_file": "conf/proxy-from-db.json"
  }
}`))
	if err != nil {
		t.Fatalf("load candidate app config: %v", err)
	}
	appRec, appCfg, err := store.writeAppConfigVersion("", candidateCfg, bootstrapCfg, configVersionSourceImport, "", "test app import", 0)
	if err != nil {
		t.Fatalf("write app config: %v", err)
	}
	loadedApp, loadedAppRec, found, err := store.loadActiveAppConfig(bootstrapCfg)
	if err != nil || !found {
		t.Fatalf("load active app config found=%v err=%v", found, err)
	}
	if loadedAppRec.ETag != appRec.ETag {
		t.Fatalf("app etag=%q want %q", loadedAppRec.ETag, appRec.ETag)
	}
	if loadedApp.Server.ListenAddr != ":19090" || loadedApp.Paths.ProxyConfigFile != "conf/proxy-from-db.json" {
		t.Fatalf("loaded app config mismatch: %+v", loadedApp)
	}
	if loadedApp.Storage.DBDriver != bootstrapCfg.Storage.DBDriver || loadedApp.Storage.DBPath != bootstrapCfg.Storage.DBPath || loadedApp.Storage.DBDSN != bootstrapCfg.Storage.DBDSN {
		t.Fatalf("bootstrap DB connection was not preserved: loaded=%+v bootstrap=%+v candidate=%+v", loadedApp.Storage, bootstrapCfg.Storage, appCfg.Storage)
	}
	if !loadedApp.Admin.AllowInsecureDefaults {
		t.Fatal("bootstrap admin.allow_insecure_defaults was not preserved")
	}

	siteA := SiteConfigFile{Sites: []SiteConfig{{
		Name:            "disabled-site",
		Enabled:         runtimeConfigBoolPtr(false),
		Hosts:           []string{"app.example.com"},
		DefaultUpstream: "http://127.0.0.1:8080",
		TLS:             SiteTLSConfig{Mode: "legacy"},
	}}}
	siteB := SiteConfigFile{Sites: []SiteConfig{{
		Name:            "disabled-site",
		Enabled:         runtimeConfigBoolPtr(false),
		Hosts:           []string{"app.example.com"},
		DefaultUpstream: "http://127.0.0.1:8081",
		TLS:             SiteTLSConfig{Mode: "acme", ACME: SiteTLSACMEConfig{Environment: "staging", Email: "ops@example.com"}},
	}}}
	rec1, err := store.writeSiteConfigVersion("", siteA, configVersionSourceImport, "", "test import", 0)
	if err != nil {
		t.Fatalf("write site import: %v", err)
	}
	rec2, err := store.writeSiteConfigVersion(rec1.ETag, siteB, configVersionSourceApply, "", "test apply", 0)
	if err != nil {
		t.Fatalf("write site apply: %v", err)
	}
	rec3, err := store.writeSiteConfigVersion(rec2.ETag, siteA, configVersionSourceRollback, "", "test rollback", rec1.VersionID)
	if err != nil {
		t.Fatalf("write site rollback: %v", err)
	}
	if rec1.Generation != 1 || rec2.Generation != 2 || rec3.Generation != 3 {
		t.Fatalf("site generations=%d,%d,%d want 1,2,3", rec1.Generation, rec2.Generation, rec3.Generation)
	}
	if rec3.RestoredFromVersionID != rec1.VersionID {
		t.Fatalf("restored_from=%d want %d", rec3.RestoredFromVersionID, rec1.VersionID)
	}
	loadedSite, loadedSiteRec, found, err := store.loadActiveSiteConfig()
	if err != nil || !found {
		t.Fatalf("load active site found=%v err=%v", found, err)
	}
	if loadedSiteRec.ETag != rec3.ETag || loadedSite.Sites[0].DefaultUpstream != "http://127.0.0.1:8080" {
		t.Fatalf("loaded site rec=%+v cfg=%+v", loadedSiteRec, loadedSite)
	}
	loadedSiteB, err := store.loadSiteConfigVersion(rec2.VersionID)
	if err != nil {
		t.Fatalf("load site version 2: %v", err)
	}
	if got := loadedSiteB.Sites[0].TLS.ACME.Environment; got != "staging" {
		t.Fatalf("loaded site acme environment=%q", got)
	}
	if got := loadedSiteB.Sites[0].TLS.ACME.Email; got != "ops@example.com" {
		t.Fatalf("loaded site acme email=%q", got)
	}

	vhostCfg := VhostConfigFile{Vhosts: []VhostConfig{{
		Name:            "static-app",
		Mode:            "static",
		Hostname:        "127.0.0.1",
		ListenPort:      9401,
		DocumentRoot:    "data/runtime-sites/app/public",
		GeneratedTarget: "static-app",
		TryFiles:        []string{"$uri", "/index.html"},
		RewriteRules:    []VhostRewriteRule{{Pattern: "^/old$", Replacement: "/new", Flag: "last"}},
		AccessRules:     []VhostAccessRule{{PathPattern: "/admin/*", Action: "deny", CIDRs: []string{"127.0.0.1/32"}}},
		PHPValues:       map[string]string{"memory_limit": "128M"},
	}}}
	if _, err := store.writeVhostConfigVersion("", vhostCfg, configVersionSourceImport, "", "test import", 0); err != nil {
		t.Fatalf("write vhost: %v", err)
	}
	loadedVhost, _, found, err := store.loadActiveVhostConfig()
	if err != nil || !found {
		t.Fatalf("load active vhost found=%v err=%v", found, err)
	}
	if got := loadedVhost.Vhosts[0].OverrideFileName; got != "" {
		t.Fatalf("override_file_name persisted=%q want empty", got)
	}
	if got := loadedVhost.Vhosts[0].TryFiles[1]; got != "/index.html" {
		t.Fatalf("try_files[1]=%q", got)
	}
	phpVhostCfg := VhostConfigFile{Vhosts: []VhostConfig{{
		Name:            "php-app",
		Mode:            "php-fpm",
		Hostname:        "127.0.0.1",
		ListenPort:      9402,
		DocumentRoot:    "data/runtime-sites/php-app/public",
		RuntimeID:       "php83",
		GeneratedTarget: "php-app",
		PHPPoolSettings: "pm.max_children = 8\nrequest_slowlog_timeout = 2s\nrequest_slowlog_trace_depth = 30",
	}}}
	if _, err := store.writeVhostConfigVersion("", phpVhostCfg, configVersionSourceImport, "", "php pool settings import", 0); err != nil {
		t.Fatalf("write php pool settings vhost: %v", err)
	}
	loadedPHPVhost, _, found, err := store.loadActiveVhostConfig()
	if err != nil || !found {
		t.Fatalf("load active php vhost found=%v err=%v", found, err)
	}
	if got := loadedPHPVhost.Vhosts[0].PHPPoolSettings; got != phpVhostCfg.Vhosts[0].PHPPoolSettings {
		t.Fatalf("loaded php_fpm_pool_settings=%q want %q", got, phpVhostCfg.Vhosts[0].PHPPoolSettings)
	}
	daemonCfg := VhostConfigFile{Vhosts: []VhostConfig{{
		Name:            "mqtt-broker",
		Mode:            "daemon",
		Enabled:         true,
		GeneratedTarget: "mqtt-broker",
		AppRoot:         "data/runtime-sites/mqtt-broker/app",
		Command:         "bin/server",
		Args:            []string{"--config", "config/broker.yml"},
		WorkingDir:      ".",
		RunUser:         "tukuyomi",
		RestartPolicy:   "on-failure",
		GracefulStopSec: 5,
		PersistentPaths: []string{"data", "state"},
		Env:             map[string]string{"BROKER_MODE": "sample"},
	}}}
	if _, err := store.writeVhostConfigVersion("", daemonCfg, configVersionSourceImport, "", "daemon import", 0); err != nil {
		t.Fatalf("write daemon vhost: %v", err)
	}
	loadedDaemon, _, found, err := store.loadActiveVhostConfig()
	if err != nil || !found {
		t.Fatalf("load active daemon vhost found=%v err=%v", found, err)
	}
	daemon := loadedDaemon.Vhosts[0]
	if daemon.Mode != "daemon" || !daemon.Enabled || daemon.RuntimeID != "" || daemon.LinkedUpstreamName != "" {
		t.Fatalf("loaded daemon basics=%+v", daemon)
	}
	if got := strings.Join(daemon.Args, " "); got != "--config config/broker.yml" {
		t.Fatalf("daemon args=%q", got)
	}
	if got := strings.Join(daemon.PersistentPaths, ","); got != "data,state" {
		t.Fatalf("daemon persistent paths=%q", got)
	}
	if got := daemon.Env["BROKER_MODE"]; got != "sample" {
		t.Fatalf("daemon env BROKER_MODE=%q", got)
	}

	taskCfg := ScheduledTaskConfigFile{Tasks: []ScheduledTaskRecord{{
		Name:       "cleanup",
		Enabled:    true,
		Schedule:   "*/5 * * * *",
		Command:    "php artisan queue:work",
		Env:        map[string]string{"APP_ENV": "prod"},
		TimeoutSec: 60,
	}}}
	if _, err := store.writeScheduledTaskConfigVersion("", taskCfg, configVersionSourceImport, "", "test import", 0); err != nil {
		t.Fatalf("write scheduled task: %v", err)
	}
	loadedTasks, _, found, err := store.loadActiveScheduledTaskConfig()
	if err != nil || !found {
		t.Fatalf("load active scheduled tasks found=%v err=%v", found, err)
	}
	if got := loadedTasks.Tasks[0].Env["APP_ENV"]; got != "prod" {
		t.Fatalf("scheduled env APP_ENV=%q", got)
	}

	key := proxyBackendLookupKey("primary", "http://127.0.0.1:8080")
	state := upstreamAdminStateDraining
	weight := 7
	runtimeFile := upstreamRuntimeFile{
		Version: upstreamRuntimeVersion,
		Backends: map[string]upstreamRuntimeOverride{
			key: {AdminState: &state, WeightOverride: &weight},
		},
	}
	if _, _, err := store.writeUpstreamRuntimeConfigVersion("", runtimeFile, nil, configVersionSourceImport, "", "test import", 0); err != nil {
		t.Fatalf("write upstream runtime: %v", err)
	}
	loadedRuntime, _, found, err := store.loadActiveUpstreamRuntimeConfig(nil)
	if err != nil || !found {
		t.Fatalf("load active upstream runtime found=%v err=%v", found, err)
	}
	if got := *loadedRuntime.Backends[key].WeightOverride; got != 7 {
		t.Fatalf("weight_override=%d want 7", got)
	}

	db := openSQLiteForRuntimeConfigTest(t, dbPath)
	defer db.Close()
	for table, want := range map[string]int{
		"sites":                      3,
		"site_hosts":                 3,
		"vhosts":                     3,
		"vhost_try_files":            2,
		"scheduled_tasks":            1,
		"scheduled_task_env":         1,
		"upstream_runtime_overrides": 1,
		"config_rollbacks":           1,
	} {
		if got := countRowsForRuntimeConfigTest(t, db, table); got != want {
			t.Fatalf("%s rows=%d want %d", table, got, want)
		}
	}
	if got := countRowsForRuntimeConfigTest(t, db, "app_config_values"); got == 0 {
		t.Fatal("app_config_values should contain typed scalar rows")
	}
	if got := countRowsForRuntimeConfigPathTest(t, db, "app_config_values", "admin.allow_insecure_defaults"); got != 0 {
		t.Fatalf("admin.allow_insecure_defaults rows=%d want 0", got)
	}
	if got := countRowsForRuntimeConfigTest(t, db, "app_config_lists"); got == 0 {
		t.Fatal("app_config_lists should contain typed list rows")
	}
	for _, key := range []string{appConfigBlobKey, siteConfigBlobKey, scheduledTaskConfigBlobKey, upstreamRuntimeConfigBlobKey} {
		if _, _, found, err := store.GetConfigBlob(key); err != nil || found {
			t.Fatalf("legacy config blob %q found=%v err=%v", key, found, err)
		}
	}
}

func runtimeConfigBoolPtr(v bool) *bool {
	return &v
}

func openSQLiteForRuntimeConfigTest(t *testing.T, dbPath string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	return db
}

func countRowsForRuntimeConfigTest(t *testing.T, db *sql.DB, table string) int {
	t.Helper()
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM ` + table).Scan(&count); err != nil {
		t.Fatalf("count %s: %v", table, err)
	}
	return count
}

func countRowsForRuntimeConfigPathTest(t *testing.T, db *sql.DB, table string, path string) int {
	t.Helper()
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM `+table+` WHERE path = ?`, path).Scan(&count); err != nil {
		t.Fatalf("count %s path %s: %v", table, path, err)
	}
	return count
}

// The process of a PSGI or daemon app is named after the app in lower case, so
// of two names that differ only in case one app would run.
func TestSaveRejectsRuntimeAppNamesThatDifferOnlyInCase(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()
	t.Chdir(t.TempDir())

	inventoryPath := filepath.Join("data", "php-fpm", "inventory.json")
	psgiInventoryPath := filepath.Join("data", "psgi", "inventory.json")
	initConfigDBStoreForTest(t)
	inventoryCfg := importPHPRuntimeInventoryDBForTest(t, defaultPHPRuntimeInventoryRaw, inventoryPath)
	daemon := func(name, target string) string {
		return `{"name":"` + name + `","mode":"daemon","app_root":"data/apps/` + target + `","command":"bin/server","generated_target":"` + target + `"}`
	}
	daemons := `{"vhosts":[` + daemon("App", "one") + `,` + daemon("app", "two") + `]}`
	// Loading a stored configuration must still work even when a save would fail.
	importVhostRuntimeDBForTest(t, daemons, inventoryCfg)
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}
	writeTestPSGIRuntimeArtifact(t, psgiInventoryPath, "perl538")
	psgiInventory, err := preparePSGIRuntimeInventoryRaw(defaultPSGIRuntimeInventoryRaw, psgiInventoryPath)
	if err != nil {
		t.Fatalf("prepare psgi runtime inventory: %v", err)
	}
	if _, err := getLogsStatsStore().writePSGIRuntimeInventoryPreparedConfigVersion("", psgiInventory, configVersionSourceImport, "", "test psgi runtime inventory import", 0); err != nil {
		t.Fatalf("write psgi runtime inventory: %v", err)
	}
	if err := InitPSGIRuntimeInventoryRuntime(psgiInventoryPath, 2); err != nil {
		t.Fatalf("InitPSGIRuntimeInventoryRuntime: %v", err)
	}
	if err := InitVhostRuntime(filepath.Join("data", "php-fpm", "vhosts.json"), 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}

	validate := func(raw string) (int, string) {
		rec := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(rec)
		c.Request = httptest.NewRequest(http.MethodPost, "/runtime-apps/validate", strings.NewReader(mustJSON(vhostConfigPutBody{Raw: raw})))
		c.Request.Header.Set("Content-Type", "application/json")
		ValidateRuntimeApps(c)
		return rec.Code, rec.Body.String()
	}
	psgi := func(name, target string, port int) string {
		root := filepath.ToSlash(filepath.Join("data", "apps", target))
		if err := os.MkdirAll(filepath.Join(root, "public"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "app.psgi"), []byte("sub { }\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf(`{"name":%q,"mode":"psgi","hostname":"127.0.0.1","listen_port":%d,"runtime_id":"perl538","app_root":%q,"document_root":%q,"psgi_file":"app.psgi","generated_target":%q}`,
			name, port, root, root+"/public", target)
	}
	psgis := `{"vhosts":[` + psgi("Site", "three", 9501) + `,` + psgi("site", "four", 9502) + `]}`

	_, etag, _, _ := VhostConfigSnapshot()
	for what, raw := range map[string]string{"daemon": daemons, "psgi": psgis} {
		if code, body := validate(raw); code != http.StatusUnprocessableEntity || !strings.Contains(body, "name differs only in case") {
			t.Errorf("validate %s: status=%d body=%s", what, code, body)
		}
		if _, _, err := ApplyVhostConfigRaw(etag, raw); err == nil || !strings.Contains(err.Error(), "name differs only in case") {
			t.Errorf("apply %s: err=%v", what, err)
			_, etag, _, _ = VhostConfigSnapshot()
		}
	}
	// The same name in another mode runs beside it.
	mixed := `{"vhosts":[` + daemon("Site", "one") + `,` + psgi("site", "four", 9502) + `]}`
	if code, body := validate(mixed); code != http.StatusOK {
		t.Errorf("validate names in different modes: status=%d body=%s", code, body)
	}
}

func TestVhostConfigKeepsSeveralDaemonApps(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()
	t.Chdir(t.TempDir())

	tmp := t.TempDir()
	inventoryPath := filepath.Join(tmp, "inventory.json")
	vhostPath := filepath.Join(tmp, "vhosts.json")
	store := initConfigDBStoreForTest(t)
	inventoryCfg := importPHPRuntimeInventoryDBForTest(t, defaultPHPRuntimeInventoryRaw, inventoryPath)
	importVhostRuntimeDBForTest(t, defaultVhostConfigRaw, inventoryCfg)
	if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
		t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
	}
	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime: %v", err)
	}

	// A static app between the daemon apps has a listen target of its own.
	daemon := func(name string) string {
		return `{"name":"` + name + `","mode":"daemon","app_root":"data/runtime-sites/` + name + `/app","command":"bin/server"}`
	}
	static := `{"name":"s1","mode":"static","hostname":"127.0.0.1","listen_port":9401,"document_root":"data/runtime-sites/s1/public"}`
	apply := func(what string, apps ...string) string {
		t.Helper()
		_, etag, _, _ := VhostConfigSnapshot()
		next, _, err := ApplyVhostConfigRaw(etag, `{"vhosts":[`+strings.Join(apps, ",")+`]}`)
		if err != nil {
			t.Fatalf("apply %s: %v", what, err)
		}
		return next
	}
	check := func(what string, cfg VhostConfigFile, want string) {
		t.Helper()
		var names []string
		for _, vhost := range cfg.Vhosts {
			names = append(names, vhost.Name)
			if vhost.Mode == "daemon" && (vhost.Hostname != "" || vhost.ListenPort != 0) {
				t.Fatalf("%s: daemon app %q has listen target %q:%d", what, vhost.Name, vhost.Hostname, vhost.ListenPort)
			}
			if vhost.Mode == "static" && (vhost.Hostname != "127.0.0.1" || vhost.ListenPort != 9401) {
				t.Fatalf("%s: static app %q has listen target %q:%d", what, vhost.Name, vhost.Hostname, vhost.ListenPort)
			}
		}
		if got := strings.Join(names, ","); got != want {
			t.Fatalf("%s: apps=%q want %q", what, got, want)
		}
	}

	apply("two daemon apps", daemon("d1"), daemon("d2"))
	apply("three daemon apps", daemon("d1"), static, daemon("d2"), daemon("d3"))
	stored, _, found, err := store.loadActiveVhostConfig()
	if err != nil || !found {
		t.Fatalf("load active vhost found=%v err=%v", found, err)
	}
	check("stored", stored, "d1,s1,d2,d3")

	etag, rolledBack, _, err := RollbackVhostConfig()
	if err != nil {
		t.Fatalf("rollback: %v", err)
	}
	check("rolled back", rolledBack, "d1,d2")

	if err := InitVhostRuntime(vhostPath, 2); err != nil {
		t.Fatalf("InitVhostRuntime again: %v", err)
	}
	_, reloadedETag, reloaded, _ := VhostConfigSnapshot()
	check("reloaded", reloaded, "d1,d2")
	if reloadedETag != etag {
		t.Fatalf("etag after reload=%q want %q", reloadedETag, etag)
	}
}

// A deploy from Center points the app at its managed paths and saves the
// Runtime Apps configuration after it has switched the files. When that save
// would refuse the names of a configuration saved by an earlier version, the
// deploy is refused before anything is switched.
func TestEdgeAppDeployChecksRuntimeAppNamesBeforeSwitch(t *testing.T) {
	restore := resetPHPProxyFoundationForTest(t)
	defer restore()
	t.Chdir(t.TempDir())

	inventoryPath := filepath.Join("data", "php-fpm", "inventory.json")
	initConfigDBStoreForTest(t)
	inventoryCfg := importPHPRuntimeInventoryDBForTest(t, defaultPHPRuntimeInventoryRaw, inventoryPath)
	daemon := func(name, target string) string {
		return `{"name":"` + name + `","mode":"daemon","app_root":"data/apps/` + target + `","command":"bin/server","generated_target":"` + target + `"}`
	}
	binding := edgeAppDeployBinding{AppID: "App", Roots: []edgeAppDeployBoundRoot{{Root: edgeAppDeployRoot{RootID: "app_root", RuntimeField: "app_root"}}}}
	for name, tc := range map[string]struct {
		stored  string
		refused bool
	}{
		"names that differ only in case": {`{"vhosts":[` + daemon("App", "one") + `,` + daemon("app", "two") + `]}`, true},
		"distinct names":                 {`{"vhosts":[` + daemon("App", "one") + `,` + daemon("other", "two") + `]}`, false},
	} {
		t.Run(name, func(t *testing.T) {
			importVhostRuntimeDBForTest(t, tc.stored, inventoryCfg)
			if err := InitPHPRuntimeInventoryRuntime(inventoryPath, 2); err != nil {
				t.Fatalf("InitPHPRuntimeInventoryRuntime: %v", err)
			}
			if err := InitVhostRuntime(filepath.Join("data", "php-fpm", "vhosts.json"), 2); err != nil {
				t.Fatalf("InitVhostRuntime: %v", err)
			}
			_, before, _, _ := VhostConfigSnapshot()
			err := checkEdgeAppDeployRuntimeBinding(binding)
			if refused := err != nil; refused != tc.refused {
				t.Fatalf("check err=%v, want refused=%v", err, tc.refused)
			}
			if tc.refused && !strings.Contains(err.Error(), "differs only in case") {
				t.Fatalf("check err=%v", err)
			}
			if _, after, _, _ := VhostConfigSnapshot(); after != before {
				t.Fatal("the check changed the configuration")
			}
		})
	}
}

const duplicateDaemonNamesRaw = `{"vhosts":[
	{"name":"Worker","mode":"daemon","app_root":"data/w","command":"run","generated_target":"w1"},
	{"name":"worker","mode":"daemon","app_root":"data/w","command":"run","generated_target":"w2"}
]}`

func TestVhostImportRejectsNamesThatDifferOnlyInCase(t *testing.T) {
	defer resetPHPProxyFoundationForTest(t)()
	t.Chdir(t.TempDir())
	store := initConfigDBStoreForTest(t)
	previous := config.VhostConfigFile
	t.Cleanup(func() { config.VhostConfigFile = previous })
	config.VhostConfigFile = filepath.Join(t.TempDir(), "vhosts.json")
	if err := os.WriteFile(config.VhostConfigFile, []byte(duplicateDaemonNamesRaw), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := importVhostConfigStorage(); err == nil || !strings.Contains(err.Error(), "name differs only in case") {
		t.Errorf("import: %v", err)
	}
	if _, _, found, err := store.loadActiveVhostConfig(); err != nil || found {
		t.Fatalf("found=%t err=%v", found, err)
	}
}

func TestVhostRollbackRejectsNamesThatDifferOnlyInCase(t *testing.T) {
	defer resetPHPProxyFoundationForTest(t)()
	t.Chdir(t.TempDir())
	initConfigDBStoreForTest(t)
	importVhostRuntimeDBForTest(t, defaultVhostConfigRaw, PHPRuntimeInventoryFile{})
	if err := InitVhostRuntime("vhosts.json", 2); err != nil {
		t.Fatal(err)
	}
	rt := vhostRuntimeInstance()
	rt.pushRollbackLocked(proxyRollbackEntry{Raw: duplicateDaemonNamesRaw})
	_, etag, _, _ := VhostConfigSnapshot()
	for range 2 {
		if _, _, _, err := RollbackVhostConfig(); err == nil || !strings.Contains(err.Error(), "name differs only in case") {
			t.Fatalf("rollback: %v", err)
		}
		if _, got, cfg, depth := VhostConfigSnapshot(); got != etag || len(cfg.Vhosts) != 0 || depth != 1 {
			t.Fatalf("rollback changed state: etag=%q cfg=%+v depth=%d", got, cfg, depth)
		}
	}
}

func TestRuntimeConfigStoresDistinctNamesAndEnvKeys(t *testing.T) {
	store := initConfigDBStoreForTest(t)
	env := map[string]string{"PATH": "one", "Path": "two"}
	cfg := VhostConfigFile{Vhosts: []VhostConfig{
		{Name: "Cafe", Mode: "php-fpm", Hostname: "localhost", ListenPort: 9001, PHPValues: env, PHPAdminValues: env},
		{Name: "Café", Mode: "static", Hostname: "localhost", ListenPort: 9002},
		{Name: "cafe", Mode: "daemon", Env: env, AppRoot: "app", Command: "run"},
	}}
	if _, err := store.writeVhostConfigVersion("", cfg, configVersionSourceImport, "", "test", 0); err != nil {
		t.Fatal(err)
	}
	got, _, found, err := store.loadActiveVhostConfig()
	if err != nil || !found || len(got.Vhosts) != 3 {
		t.Fatalf("vhosts=%+v err=%v", got, err)
	}
	for i, v := range got.Vhosts {
		if v.Name != cfg.Vhosts[i].Name {
			t.Errorf("vhost %d name=%q", i, v.Name)
		}
	}
	tasks := ScheduledTaskConfigFile{Tasks: []ScheduledTaskRecord{{Name: "report", Command: "echo done", Env: env}}}
	if _, err := store.writeScheduledTaskConfigVersion("", tasks, configVersionSourceImport, "", "test", 0); err != nil {
		t.Fatal(err)
	}
	loaded, _, found, err := store.loadActiveScheduledTaskConfig()
	if err != nil || !found || len(loaded.Tasks) != 1 {
		t.Fatalf("tasks=%+v err=%v", loaded, err)
	}
	for _, values := range []map[string]string{got.Vhosts[0].PHPValues, got.Vhosts[0].PHPAdminValues, got.Vhosts[2].Env, loaded.Tasks[0].Env} {
		if values["PATH"] != "one" || values["Path"] != "two" {
			t.Errorf("values=%v", values)
		}
	}
}
