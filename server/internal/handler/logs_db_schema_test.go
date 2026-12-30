package handler

import (
	"database/sql"
	"net"
	"path"
	"path/filepath"
	"strings"
	"testing"

	gomysql "github.com/go-sql-driver/mysql"
	migrate "github.com/golang-migrate/migrate/v4"
	sourceiofs "github.com/golang-migrate/migrate/v4/source/iofs"

	"tukuyomi/internal/pgtest"
)

const latestSchemaMigrationVersionForTest = 47

func TestMigrateLogsStatsStoreWithBackendSQLiteCreatesSchemaAndRecordsMigrations(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "tukuyomi.db")

	if err := MigrateLogsStatsStoreWithBackend("db", "sqlite", dbPath, ""); err != nil {
		t.Fatalf("migrate sqlite: %v", err)
	}
	if err := MigrateLogsStatsStoreWithBackend("db", "sqlite", dbPath, ""); err != nil {
		t.Fatalf("migrate sqlite second run: %v", err)
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer db.Close()

	for _, table := range []string{
		"waf_events",
		"ingest_state",
		"config_blobs",
		"schema_migrations",
		"config_domains",
		"config_versions",
		"config_rollbacks",
		"proxy_settings",
		"proxy_upstreams",
		"proxy_routes",
		"proxy_route_access_cidrs",
		"sites",
		"vhosts",
		"scheduled_tasks",
		"upstream_runtime_overrides",
		"php_runtime_inventory",
		"php_runtime_inventory_state",
		"php_runtime_modules",
		"php_runtime_default_disabled_modules",
		"app_config_values",
		"app_config_lists",
		"cache_rule_scopes",
		"cache_rules",
		"cache_rule_methods",
		"cache_rule_vary_headers",
		"bypass_scopes",
		"bypass_entries",
		"country_block_scopes",
		"country_block_countries",
		"rate_limit_scopes",
		"rate_limit_rules",
		"rate_limit_rule_methods",
		"bot_defense_scopes",
		"bot_defense_path_policies",
		"semantic_scopes",
		"notification_settings",
		"notification_sinks",
		"ip_reputation_scopes",
		"response_cache_config",
		"crs_disabled_rules",
		"override_rules",
		"override_rule_versions",
		"waf_rule_assets",
		"waf_rule_asset_contents",
		"scheduled_task_runtime_state",
		"request_country_mmdb_assets",
		"request_country_geoip_configs",
		"request_country_geoip_config_editions",
		"request_country_update_state",
		"admin_users",
		"admin_api_tokens",
		"admin_sessions",
		"admin_auth_audit",
		"center_devices",
		"center_device_enrollments",
		"center_enrollment_tokens",
		"center_device_config_snapshots",
		"center_device_runtime_summaries",
		"center_runtime_artifacts",
		"center_runtime_artifact_files",
		"center_device_runtime_assignments",
		"center_device_runtime_apply_status",
		"center_rule_artifact_bundles",
		"center_rule_artifact_files",
		"center_proxy_rule_bundles",
		"center_device_proxy_rule_assignments",
		"center_device_proxy_rule_apply_status",
		"center_device_proxy_rule_apply_history",
		"center_device_waf_rule_assignments",
		"center_device_waf_rule_apply_status",
		"center_device_waf_rule_apply_history",
		"center_openapi_rule_sets",
		"center_openapi_rule_set_revisions",
		"center_openapi_rule_set_deployments",
		"edge_device_identities",
		"center_remote_ssh_sessions",
		"center_remote_ssh_events",
		"center_device_remote_ssh_policy",
		"remote_ssh_host_keys",
		"remote_ssh_accepted_nonces",
		"center_app_deploy_profiles",
		"center_app_deploy_profile_roots",
		"center_app_deploy_packages",
		"center_app_deploy_package_files",
		"center_device_app_deploy_candidates",
		"center_device_app_deploy_requests",
		"center_device_app_deploy_apply_status",
		"center_device_app_deploy_history",
		"center_daemon_log_archives",
		"log_archives",
	} {
		var name string
		err := db.QueryRow(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&name)
		if err != nil {
			t.Fatalf("table %s missing: %v", table, err)
		}
	}

	var version int
	var dirty int
	if err := db.QueryRow(`SELECT version, CASE WHEN dirty THEN 1 ELSE 0 END FROM schema_migrations`).Scan(&version, &dirty); err != nil {
		t.Fatalf("query migration version: %v", err)
	}
	if version != latestSchemaMigrationVersionForTest || dirty != 0 {
		t.Fatalf("migration version=%d dirty=%d want version=%d dirty=0", version, dirty, latestSchemaMigrationVersionForTest)
	}
	var wafRuleAssetEnabledColumns int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('waf_rule_assets') WHERE name = 'enabled'`).Scan(&wafRuleAssetEnabledColumns); err != nil {
		t.Fatalf("query waf_rule_assets enabled column: %v", err)
	}
	if wafRuleAssetEnabledColumns != 1 {
		t.Fatalf("waf_rule_assets enabled column count=%d want 1", wafRuleAssetEnabledColumns)
	}
	var ruleArtifactSourceColumns int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('center_rule_artifact_bundles') WHERE name = 'source'`).Scan(&ruleArtifactSourceColumns); err != nil {
		t.Fatalf("query center_rule_artifact_bundles source column: %v", err)
	}
	if ruleArtifactSourceColumns != 1 {
		t.Fatalf("center_rule_artifact_bundles source column count=%d want 1", ruleArtifactSourceColumns)
	}
	var remoteSSHOperatorModeColumns int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('center_remote_ssh_sessions') WHERE name = 'operator_mode'`).Scan(&remoteSSHOperatorModeColumns); err != nil {
		t.Fatalf("query center_remote_ssh_sessions operator_mode column: %v", err)
	}
	if remoteSSHOperatorModeColumns != 1 {
		t.Fatalf("center_remote_ssh_sessions operator_mode column count=%d want 1", remoteSSHOperatorModeColumns)
	}
	for _, column := range []string{
		"enabled",
		"command",
		"args_json",
		"working_dir",
		"run_user",
		"run_group",
		"restart_policy",
		"graceful_stop_sec",
		"persistent_paths_json",
		"php_fpm_pool_settings",
	} {
		var daemonAppColumns int
		if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('vhosts') WHERE name = ?`, column).Scan(&daemonAppColumns); err != nil {
			t.Fatalf("query vhosts %s column: %v", column, err)
		}
		if daemonAppColumns != 1 {
			t.Fatalf("vhosts %s column count=%d want 1", column, daemonAppColumns)
		}
	}
	for _, column := range []string{"acme_environment", "acme_email"} {
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('site_tls') WHERE name = ?`, column).Scan(&count); err != nil {
			t.Fatalf("query site_tls column %s: %v", column, err)
		}
		if count != 1 {
			t.Fatalf("site_tls column %s count=%d want 1", column, count)
		}
	}
	for _, column := range []string{"username_normalized", "password_hash", "session_version"} {
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('admin_users') WHERE name = ?`, column).Scan(&count); err != nil {
			t.Fatalf("query admin_users column %s: %v", column, err)
		}
		if count != 1 {
			t.Fatalf("admin_users column %s count=%d want 1", column, count)
		}
	}
	for _, indexName := range []string{"uq_admin_users_username_normalized", "uq_admin_api_tokens_token_hash", "uq_admin_sessions_session_token_hash"} {
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?`, indexName).Scan(&count); err != nil {
			t.Fatalf("query index %s: %v", indexName, err)
		}
		if count != 1 {
			t.Fatalf("index %s count=%d want 1", indexName, count)
		}
	}
	for _, tc := range []struct {
		table  string
		column string
	}{
		{table: "center_devices", column: "product_id"},
		{table: "center_devices", column: "revoked_at_unix"},
		{table: "center_devices", column: "revoked_by"},
		{table: "center_devices", column: "archived_at_unix"},
		{table: "center_devices", column: "archived_by"},
		{table: "center_devices", column: "config_snapshot_revision"},
		{table: "center_devices", column: "config_snapshot_at_unix"},
		{table: "center_devices", column: "config_snapshot_bytes"},
		{table: "center_devices", column: "os"},
		{table: "center_devices", column: "arch"},
		{table: "center_devices", column: "kernel_version"},
		{table: "center_devices", column: "distro_id"},
		{table: "center_devices", column: "distro_id_like"},
		{table: "center_devices", column: "distro_version"},
		{table: "center_devices", column: "runtime_deployment_supported"},
		{table: "center_device_runtime_summaries", column: "runtime_family"},
		{table: "center_device_runtime_summaries", column: "runtime_id"},
		{table: "center_device_runtime_summaries", column: "available"},
		{table: "center_device_runtime_summaries", column: "module_count"},
		{table: "center_device_runtime_summaries", column: "usage_reported"},
		{table: "center_device_runtime_summaries", column: "app_count"},
		{table: "center_device_runtime_summaries", column: "generated_targets_json"},
		{table: "center_device_runtime_summaries", column: "process_running"},
		{table: "center_device_runtime_summaries", column: "artifact_revision"},
		{table: "center_device_runtime_summaries", column: "apply_state"},
		{table: "center_runtime_artifacts", column: "artifact_revision"},
		{table: "center_runtime_artifacts", column: "artifact_hash"},
		{table: "center_runtime_artifacts", column: "runtime_family"},
		{table: "center_runtime_artifacts", column: "runtime_id"},
		{table: "center_runtime_artifacts", column: "target_os"},
		{table: "center_runtime_artifacts", column: "target_arch"},
		{table: "center_runtime_artifacts", column: "target_distro_id"},
		{table: "center_runtime_artifacts", column: "target_distro_version"},
		{table: "center_runtime_artifacts", column: "storage_state"},
		{table: "center_runtime_artifact_files", column: "archive_path"},
		{table: "center_runtime_artifact_files", column: "sha256"},
		{table: "center_device_runtime_assignments", column: "desired_artifact_revision"},
		{table: "center_device_runtime_assignments", column: "desired_state"},
		{table: "center_device_runtime_assignments", column: "dispatched_at_unix"},
		{table: "center_device_runtime_apply_status", column: "local_artifact_revision"},
		{table: "center_device_runtime_apply_status", column: "apply_state"},
		{table: "center_proxy_rule_bundles", column: "bundle_revision"},
		{table: "center_proxy_rule_bundles", column: "payload_etag"},
		{table: "center_proxy_rule_bundles", column: "payload_hash"},
		{table: "center_device_proxy_rule_assignments", column: "bundle_revision"},
		{table: "center_device_proxy_rule_assignments", column: "dispatched_at_unix"},
		{table: "center_device_proxy_rule_apply_status", column: "local_proxy_etag"},
		{table: "center_device_proxy_rule_apply_status", column: "apply_state"},
		{table: "center_device_proxy_rule_apply_history", column: "bundle_revision"},
		{table: "center_device_proxy_rule_apply_history", column: "applied_at_unix"},
		{table: "center_device_waf_rule_assignments", column: "bundle_revision"},
		{table: "center_device_waf_rule_assignments", column: "base_bundle_revision"},
		{table: "center_device_waf_rule_assignments", column: "dispatched_at_unix"},
		{table: "center_device_waf_rule_apply_status", column: "local_bundle_revision"},
		{table: "center_device_waf_rule_apply_status", column: "apply_state"},
		{table: "center_device_waf_rule_apply_history", column: "bundle_revision"},
		{table: "center_device_waf_rule_apply_history", column: "applied_at_unix"},
		{table: "edge_device_identities", column: "center_product_id"},
		{table: "edge_device_identities", column: "center_status_checked_at_unix"},
		{table: "edge_device_identities", column: "center_status_error"},
		{table: "edge_device_identities", column: "config_snapshot_revision"},
		{table: "edge_device_identities", column: "config_snapshot_pushed_at_unix"},
		{table: "edge_device_identities", column: "config_snapshot_error"},
		{table: "edge_device_identities", column: "rule_artifact_revision"},
		{table: "edge_device_identities", column: "rule_artifact_pushed_at_unix"},
		{table: "edge_device_identities", column: "rule_artifact_error"},
		{table: "center_remote_ssh_sessions", column: "session_id"},
		{table: "center_remote_ssh_sessions", column: "attach_token_hash"},
		{table: "center_remote_ssh_sessions", column: "gateway_host_key_fingerprint_sha256"},
		{table: "center_remote_ssh_sessions", column: "gateway_host_public_key"},
		{table: "center_remote_ssh_events", column: "event_type"},
		{table: "center_device_remote_ssh_policy", column: "enabled"},
		{table: "remote_ssh_host_keys", column: "private_key_pem"},
		{table: "remote_ssh_accepted_nonces", column: "nonce_hash"},
		{table: "center_app_deploy_profiles", column: "profile_revision"},
		{table: "center_app_deploy_profiles", column: "roots_json"},
		{table: "center_app_deploy_profile_roots", column: "package_prefix"},
		{table: "center_device_app_deploy_candidates", column: "roots_json"},
		{table: "center_app_deploy_packages", column: "profile_revision"},
		{table: "center_app_deploy_packages", column: "roots_json"},
		{table: "center_device_app_deploy_requests", column: "base_package_revision"},
		{table: "center_device_app_deploy_requests", column: "profile_revision"},
		{table: "center_device_app_deploy_requests", column: "roots_json"},
		{table: "center_device_app_deploy_history", column: "base_package_revision"},
		{table: "center_device_app_deploy_history", column: "profile_revision"},
	} {
		var count int
		if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('`+tc.table+`') WHERE name = ?`, tc.column).Scan(&count); err != nil {
			t.Fatalf("query %s.%s column: %v", tc.table, tc.column, err)
		}
		if count != 1 {
			t.Fatalf("%s.%s column count=%d want 1", tc.table, tc.column, count)
		}
	}
}

func TestMigrateLogsStatsStoreWithBackendSQLiteRepairsRemoteSSHHostPublicKeyColumn(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "tukuyomi.db")

	if err := MigrateLogsStatsStoreWithBackend("db", "sqlite", dbPath, ""); err != nil {
		t.Fatalf("initial migrate sqlite: %v", err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if _, err := db.Exec(`ALTER TABLE center_remote_ssh_sessions DROP COLUMN gateway_host_public_key`); err != nil {
		_ = db.Close()
		t.Fatalf("simulate old remote ssh schema: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close old-schema sqlite: %v", err)
	}

	if err := MigrateLogsStatsStoreWithBackend("db", "sqlite", dbPath, ""); err != nil {
		t.Fatalf("migrate sqlite: %v", err)
	}
	db, err = sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("reopen sqlite: %v", err)
	}
	defer db.Close()
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('center_remote_ssh_sessions') WHERE name = 'gateway_host_public_key'`).Scan(&count); err != nil {
		t.Fatalf("query repaired column: %v", err)
	}
	if count != 1 {
		t.Fatalf("gateway_host_public_key column count=%d want 1", count)
	}
}

func TestMigrateLogsStatsStoreWithBackendSQLiteRepairsAppDeployPackageFileRootIDColumn(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "tukuyomi.db")

	if err := MigrateLogsStatsStoreWithBackend("db", "sqlite", dbPath, ""); err != nil {
		t.Fatalf("initial migrate sqlite: %v", err)
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if _, err := db.Exec(`ALTER TABLE center_app_deploy_package_files DROP COLUMN root_id`); err != nil {
		_ = db.Close()
		t.Fatalf("simulate old app deploy schema: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close old-schema sqlite: %v", err)
	}

	if err := MigrateLogsStatsStoreWithBackend("db", "sqlite", dbPath, ""); err != nil {
		t.Fatalf("migrate sqlite: %v", err)
	}
	db, err = sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("reopen sqlite: %v", err)
	}
	defer db.Close()
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('center_app_deploy_package_files') WHERE name = 'root_id'`).Scan(&count); err != nil {
		t.Fatalf("query repaired column: %v", err)
	}
	if count != 1 {
		t.Fatalf("root_id column count=%d want 1", count)
	}
}

// Migration 000028 leaves the foreign key behind on PostgreSQL, so a migrated
// database has it until the repair drops it.
func TestMigrateLogsStatsStoreWithBackendPostgresRepairsRuntimeAssignmentForeignKey(t *testing.T) {
	driver, dsn := pgtest.Store(t)
	if driver != logStatsDBDriverPostgres {
		t.Skip(pgtest.DSNEnv + " is not set")
	}
	if err := MigrateLogsStatsStoreWithBackend("db", driver, "", dsn); err != nil {
		t.Fatalf("initial migrate postgres: %v", err)
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	defer db.Close()
	foreignKeys := func() int {
		t.Helper()
		var count int
		if err := db.QueryRow(`
SELECT COUNT(*)
  FROM pg_constraint c
  JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = ANY (c.conkey)
 WHERE c.contype = 'f'
   AND c.conrelid = 'center_device_runtime_assignments'::regclass
   AND a.attname = 'desired_artifact_revision'`).Scan(&count); err != nil {
			t.Fatalf("count foreign keys: %v", err)
		}
		return count
	}
	if got := foreignKeys(); got != 0 {
		t.Fatalf("foreign keys after the first migration=%d want 0", got)
	}

	// PostgreSQL shortens the name it gives this key the way it did in 000026.
	if _, err := db.Exec(`
ALTER TABLE center_device_runtime_assignments
  ADD FOREIGN KEY (desired_artifact_revision) REFERENCES center_runtime_artifacts(artifact_revision)`); err != nil {
		t.Fatalf("restore the key of v1.7.0: %v", err)
	}
	if got := foreignKeys(); got != 1 {
		t.Fatalf("restored foreign keys=%d want 1", got)
	}
	if err := MigrateLogsStatsStoreWithBackend("db", driver, "", dsn); err != nil {
		t.Fatalf("migrate postgres again: %v", err)
	}
	if got := foreignKeys(); got != 0 {
		t.Fatalf("foreign keys after the repair=%d want 0", got)
	}
	var version int
	if err := db.QueryRow(`SELECT version FROM schema_migrations`).Scan(&version); err != nil {
		t.Fatalf("read version: %v", err)
	}
	if version != latestSchemaMigrationVersionForTest {
		t.Fatalf("migration version=%d want %d", version, latestSchemaMigrationVersionForTest)
	}
}

func TestMigrateLogsStatsStoreWithBackendSQLiteReplacesLegacyMigrationTable(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "tukuyomi.db")

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if _, err := db.Exec(`
		CREATE TABLE schema_migrations (
			migration_name TEXT PRIMARY KEY,
			applied_at_unix INTEGER NOT NULL,
			applied_at TEXT NOT NULL
		);
		INSERT INTO schema_migrations (migration_name, applied_at_unix, applied_at)
		VALUES ('001_init.sql', 1, 'legacy');
	`); err != nil {
		_ = db.Close()
		t.Fatalf("seed legacy schema_migrations: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("close sqlite: %v", err)
	}

	if err := MigrateLogsStatsStoreWithBackend("db", "sqlite", dbPath, ""); err != nil {
		t.Fatalf("migrate sqlite: %v", err)
	}

	db, err = sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("reopen sqlite: %v", err)
	}
	defer db.Close()

	var version int
	var dirty int
	if err := db.QueryRow(`SELECT version, CASE WHEN dirty THEN 1 ELSE 0 END FROM schema_migrations`).Scan(&version, &dirty); err != nil {
		t.Fatalf("query migration version: %v", err)
	}
	if version != latestSchemaMigrationVersionForTest || dirty != 0 {
		t.Fatalf("migration version=%d dirty=%d want version=%d dirty=0", version, dirty, latestSchemaMigrationVersionForTest)
	}

	var legacyColumns int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('schema_migrations') WHERE name = 'migration_name'`).Scan(&legacyColumns); err != nil {
		t.Fatalf("query legacy columns: %v", err)
	}
	if legacyColumns != 0 {
		t.Fatalf("legacy migration_name column still exists")
	}
}

func TestMySQLStoreDSNAddsFoundRowsAndMultiStatements(t *testing.T) {
	for _, dsn := range []string{
		"user:secret@tcp(db.example:3306)/tukuyomi?parseTime=true",
		"user:secret@tcp(db.example:3306)/tukuyomi?parseTime=true&clientFoundRows=false&multiStatements=false",
	} {
		got, err := mysqlStoreDSN(dsn)
		if err != nil {
			t.Fatalf("mysqlStoreDSN(%q): %v", dsn, err)
		}
		cfg, err := gomysql.ParseDSN(got)
		if err != nil {
			t.Fatalf("parse %q: %v", got, err)
		}
		if !cfg.ClientFoundRows || !cfg.MultiStatements || !cfg.ParseTime || cfg.DBName != "tukuyomi" || cfg.User != "user" {
			t.Fatalf("mysqlStoreDSN(%q) = %q: found_rows=%v multi_statements=%v parse_time=%v db=%q user=%q",
				dsn, got, cfg.ClientFoundRows, cfg.MultiStatements, cfg.ParseTime, cfg.DBName, cfg.User)
		}
	}
	if _, err := mysqlStoreDSN("  "); err == nil {
		t.Fatal("an empty DSN was accepted")
	}
}

// The error for a MySQL server that cannot be reached has to name the cause.
func TestOpenMySQLStoreReportsWhyItCannotConnect(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	store, err := openWAFEventStoreMySQL("user:secret@tcp("+address+")/tukuyomi", 0)
	if err == nil {
		_ = store.Close()
		t.Fatal("a store was opened without a server")
	}
	if !strings.Contains(err.Error(), "connection refused") {
		t.Fatalf("error=%q, want the reason the connection failed", err)
	}
}

// MySQL reports only the rows an UPDATE changed unless the connection asks for
// the rows it found, which is what SQLite and PostgreSQL report.
func TestMySQLStoreCountsRowsAnUpdateFinds(t *testing.T) {
	driver, dsn := pgtest.Store(t)
	if driver != logStatsDBDriverMySQL {
		t.Skip(pgtest.MySQLDSNEnv + " is not set")
	}
	if err := InitLogsStatsStoreWithBackend("db", driver, "", dsn, 30); err != nil {
		t.Fatalf("init mysql store: %v", err)
	}
	t.Cleanup(func() { _ = InitLogsStatsStore(false, "", 0) })
	store := getLogsStatsStore()
	if store == nil {
		t.Fatal("expected mysql store")
	}
	if _, err := store.db.Exec(`INSERT INTO config_blobs (config_key, raw_text, etag, updated_at_unix, updated_at) VALUES ('rows-test', 'a', 'e', 1, 'x')`); err != nil {
		t.Fatalf("insert: %v", err)
	}
	res, err := store.db.Exec(`UPDATE config_blobs SET raw_text = 'a' WHERE config_key = 'rows-test'`)
	if err != nil {
		t.Fatalf("update: %v", err)
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		t.Fatalf("an update that writes the same values reports %d rows (err %v), want 1", n, err)
	}
}

// A MySQL database that is at the last version of v1.7.3 gets the tables that
// were missing, and ends with the schema of a new database.
func TestMigrateLogsStatsStoreWithBackendMySQLUpgradeMatchesNewDatabase(t *testing.T) {
	driver, upgradedDSN := pgtest.Store(t)
	if driver != logStatsDBDriverMySQL {
		t.Skip(pgtest.MySQLDSNEnv + " is not set")
	}
	_, freshDSN := pgtest.Store(t)

	const lastVersionOfV173 = 46
	migrateMySQLToVersionForTest(t, upgradedDSN, lastVersionOfV173)
	upgraded := openMySQLForTest(t, upgradedDSN)
	missing := []string{
		"center_proxy_rule_bundles",
		"center_device_proxy_rule_assignments",
		"center_device_proxy_rule_apply_status",
		"center_device_proxy_rule_apply_history",
		"center_device_waf_rule_assignments",
		"center_device_waf_rule_apply_status",
		"center_device_waf_rule_apply_history",
		"center_openapi_rule_sets",
		"center_openapi_rule_set_revisions",
		"center_openapi_rule_set_deployments",
	}
	for _, table := range missing {
		if mysqlTableExistsForTest(t, upgraded, table) {
			t.Fatalf("table %s exists at version %d", table, lastVersionOfV173)
		}
	}

	if err := MigrateLogsStatsStoreWithBackend("db", driver, "", upgradedDSN); err != nil {
		t.Fatalf("upgrade mysql: %v", err)
	}
	if err := MigrateLogsStatsStoreWithBackend("db", driver, "", upgradedDSN); err != nil {
		t.Fatalf("upgrade mysql second run: %v", err)
	}
	if err := MigrateLogsStatsStoreWithBackend("db", driver, "", freshDSN); err != nil {
		t.Fatalf("migrate new mysql: %v", err)
	}
	fresh := openMySQLForTest(t, freshDSN)

	for name, db := range map[string]*sql.DB{"upgraded": upgraded, "new": fresh} {
		for _, table := range missing {
			if !mysqlTableExistsForTest(t, db, table) {
				t.Fatalf("%s database has no table %s", name, table)
			}
		}
		var version, dirty int
		if err := db.QueryRow(`SELECT version, dirty FROM schema_migrations`).Scan(&version, &dirty); err != nil {
			t.Fatalf("%s database: read version: %v", name, err)
		}
		if version != latestSchemaMigrationVersionForTest || dirty != 0 {
			t.Fatalf("%s database: version=%d dirty=%d want version=%d dirty=0", name, version, dirty, latestSchemaMigrationVersionForTest)
		}
	}
	want := mysqlSchemaForTest(t, fresh)
	got := mysqlSchemaForTest(t, upgraded)
	if len(want) == 0 {
		t.Fatal("the schema of the new database is empty")
	}
	for i := 0; i < len(want) || i < len(got); i++ {
		var w, g string
		if i < len(want) {
			w = want[i]
		}
		if i < len(got) {
			g = got[i]
		}
		if w != g {
			t.Fatalf("schema differs at entry %d: new=%q upgraded=%q", i, w, g)
		}
	}
}

func openMySQLForTest(t *testing.T, dsn string) *sql.DB {
	t.Helper()
	storeDSN, err := mysqlStoreDSN(dsn)
	if err != nil {
		t.Fatalf("mysql dsn: %v", err)
	}
	db, err := sql.Open("mysql", storeDSN)
	if err != nil {
		t.Fatalf("open mysql: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// migrateMySQLToVersionForTest leaves a database as an older release did, with
// only the embedded migrations up to version applied.
func migrateMySQLToVersionForTest(t *testing.T, dsn string, version uint) {
	t.Helper()
	db := openMySQLForTest(t, dsn)
	sourceDriver, err := sourceiofs.New(embeddedDBSchemaFS, path.Join("dbschema", logStatsDBDriverMySQL))
	if err != nil {
		t.Fatalf("open migrations: %v", err)
	}
	databaseDriver, closeDatabaseDriver, err := embeddedMigrationDatabaseDriver(db, logStatsDBDriverMySQL)
	if err != nil {
		t.Fatalf("migration driver: %v", err)
	}
	migrator, err := migrate.NewWithInstance("iofs", sourceDriver, migrationDatabaseName(logStatsDBDriverMySQL), databaseDriver)
	if err != nil {
		t.Fatalf("migrator: %v", err)
	}
	if err := migrator.Migrate(version); err != nil {
		t.Fatalf("migrate to %d: %v", version, err)
	}
	if closeDatabaseDriver {
		if sourceErr, databaseErr := migrator.Close(); sourceErr != nil || databaseErr != nil {
			t.Fatalf("close migrator: %v %v", sourceErr, databaseErr)
		}
	}
}

func mysqlTableExistsForTest(t *testing.T, db *sql.DB, table string) bool {
	t.Helper()
	var count int
	if err := db.QueryRow(`SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE() AND table_name = ?`, table).Scan(&count); err != nil {
		t.Fatalf("look up table %s: %v", table, err)
	}
	return count > 0
}

// mysqlSchemaForTest lists every column and index of the current database.
func mysqlSchemaForTest(t *testing.T, db *sql.DB) []string {
	t.Helper()
	var out []string
	for _, query := range []string{
		`SELECT CONCAT_WS('|', 'column', table_name, column_name, column_type, is_nullable, IFNULL(column_default, 'NULL'), IFNULL(collation_name, ''), extra)
		   FROM information_schema.columns WHERE table_schema = DATABASE() ORDER BY table_name, column_name`,
		`SELECT CONCAT_WS('|', 'index', table_name, index_name, seq_in_index, column_name, non_unique)
		   FROM information_schema.statistics WHERE table_schema = DATABASE() ORDER BY table_name, index_name, seq_in_index`,
	} {
		rows, err := db.Query(query)
		if err != nil {
			t.Fatalf("read schema: %v", err)
		}
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				rows.Close()
				t.Fatalf("scan schema: %v", err)
			}
			out = append(out, line)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			t.Fatalf("read schema: %v", err)
		}
		rows.Close()
	}
	return out
}

func TestMigrateLogsStatsStoreWithBackendMySQLRepairsRuntimeNameCollations(t *testing.T) {
	driver, dsn := pgtest.Store(t)
	if driver != logStatsDBDriverMySQL {
		t.Skip(pgtest.MySQLDSNEnv + " is not set")
	}
	const version = 47
	migrateMySQLToVersionForTest(t, dsn, version)
	db := openMySQLForTest(t, dsn)
	tables := []string{"sites", "vhosts", "vhost_php_values", "vhost_php_admin_values", "scheduled_tasks", "scheduled_task_env", "vhost_psgi_env"}
	for _, table := range tables {
		if _, err := db.Exec("ALTER TABLE " + table + " MODIFY COLUMN name VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci NOT NULL"); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if err := MigrateLogsStatsStoreWithBackend("db", driver, "", dsn); err != nil {
			t.Fatal(err)
		}
		for _, table := range tables {
			var collation string
			if err := db.QueryRow(`SELECT collation_name FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = ? AND column_name = 'name'`, table).Scan(&collation); err != nil {
				t.Fatal(err)
			}
			if collation != "utf8mb4_bin" {
				t.Errorf("%s.name collation=%q", table, collation)
			}
		}
	}
	var got, dirty int
	if err := db.QueryRow(`SELECT version, dirty FROM schema_migrations`).Scan(&got, &dirty); err != nil || got != version || dirty != 0 {
		t.Fatalf("version=%d dirty=%d err=%v", got, dirty, err)
	}
	// A binary with migrations through version 47 must still find the database current.
	source, err := sourceiofs.New(embeddedDBSchemaFS, path.Join("dbschema", driver))
	if err != nil {
		t.Fatal(err)
	}
	database, _, err := embeddedMigrationDatabaseDriver(db, driver)
	if err != nil {
		t.Fatal(err)
	}
	migrator, err := migrate.NewWithInstance("iofs", source, migrationDatabaseName(driver), database)
	if err != nil {
		t.Fatal(err)
	}
	defer migrator.Close()
	if err := migrator.Up(); err != migrate.ErrNoChange {
		t.Fatalf("migration at version %d: %v", version, err)
	}
}
