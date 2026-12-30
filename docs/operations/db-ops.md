[English](db-ops.md) | [日本語](db-ops.ja.md)

# DB Operations (SQLite / MySQL / PostgreSQL)

Runtime storage is DB-only. tukuyomi starts a database store on boot, bootstraps
the schema, and fails startup if the configured database is unavailable or
invalid. There is no file-storage runtime fallback.

Run schema migrations explicitly before starting a deployed runtime.
The repository does not ship `admin.session_secret` in `data/conf/config.json`.
`make db-migrate` and `make db-import` run without it, but the server does not
start until you set it to a random string of 16 characters or more
(`make install` generates the value for you).

```bash
make db-migrate
```

The target builds the local binary, loads the same `config.json` used by normal
startup, applies embedded SQL migrations for the configured driver through
golang-migrate, records the current schema version and dirty flag in
`schema_migrations`, and exits without starting listeners or runtime sync loops.

MySQL distinguishes case and accents in the names below. For example,
you can save `PATH` and `Path` as separate environment variables.
At startup and during `make db-migrate`, tukuyomi checks the columns for
site, Runtime App and scheduled task names, PHP setting names and environment
variable names. It sets their collation to `utf8mb4_bin` where needed.
The change requires permission to run `ALTER TABLE`. The schema version
stays at 47. The Gateway converts task names to lower case. Two PSGI
apps or two daemons cannot have names differing only in case.

Install or refresh CRS after migrations so WAF rule assets can be imported into
the DB:

```bash
make crs-install
```

`make crs-install` runs after `db-migrate`, downloads CRS (the default
version), stages it with the base rule seed under `tmp/waf-rule-assets` in the
workdir (`data` by default), imports base WAF plus CRS `.conf` / `.data`
assets into DB `waf_rule_assets`, and then removes `tmp/waf-rule-assets`.
`make crs-ensure` does the same. Every import replaces all WAF rule assets in
the DB, including rules edited in the UI and bypass snippets; see
[Updating the OWASP CRS](../build/binary-deployment.md#updating-the-owasp-crs)
before importing into a DB that is already in use.

`make crs-install` always stages the default version. To import another
version, stage it with `scripts/stage_waf_rule_assets.sh <stage-root>
<crs-version>` and import the staged files:

```bash
./scripts/stage_waf_rule_assets.sh data/tmp/waf-rule-assets <crs-version> &&
WAF_RULE_ASSET_FS_ROOT=tmp/waf-rule-assets make db-import-waf-rule-assets &&
rm -rf data/tmp/waf-rule-assets
```

`make db-import-waf-rule-assets` does not download CRS. It imports the files
staged under `WAF_RULE_ASSET_FS_ROOT` (relative to the workdir); without that
variable it looks for them in the workdir itself and fails.

Import the current bootstrap/export files after migrations when preparing a DB
from file material:

```bash
make db-import
```

`make db-import` runs `db-migrate` first, then imports seed/export material into
versioned normalized DB tables. `config.json` is loaded as the `app_config` seed
after built-in defaults are applied; bundled configs intentionally keep only the
`storage` bootstrap block. Configured runtime files such as `conf/proxy.json`
win when present; otherwise `seeds/conf/config-bundle.json` supplies the bundled
production seed before compatibility defaults are used. Runtime domains such as
`sites`, `vhosts`, `scheduled_tasks`, `upstream_runtime`, and PHP-FPM/PSGI
runtime inventory are imported into their own feature tables. After import,
those DB rows are authoritative.

Check `vhosts` before importing. Set `mode` wherever you set `runtime_id`.
If two PSGI apps or two daemons have names differing only in case, rename
one of them. If validation of `vhosts` fails, settings already imported
remain in the DB.

If the import command runs outside the bundle root, set
`WAF_DB_IMPORT_SEED_BUNDLE_FILE` to the config bundle path.

The Gateway Status `Download config` action produces this same seed/restore
bundle format. That export is intentionally separate from the Center config
snapshot sent during signed status polling; the Center snapshot is a fleet
status payload, not an import seed.

In that file, secrets are `[redacted]`: the values listed in
[Notifications](operator-reference.md#notifications), the bot
defense `challenge_secret`, credentials in proxy and site URLs, headers and query
rewrites, credentials in IP reputation feed URLs, the `env` values of Runtime
Apps and scheduled tasks, and the secrets of the app config. Commands, arguments,
PHP values and Basic authentication hashes stay, because a restore needs them, so
treat the file as confidential. Before you import it, replace every `[redacted]`:
`make db-import` refuses a file that still holds one and lists the places.

## Driver Selection

The DB connection bootstrap is configured in `data/conf/config.json` under
`storage`:

- `db_driver`: `sqlite`, `mysql`, or `pgsql`
- `db_path`: SQLite database path
- `db_dsn`: MySQL or PostgreSQL DSN
- `hot_log_retention_days`: hot WAF event retention in DB
- `db_sync_interval_sec`: optional periodic DB-to-runtime reconcile loop

`hot_log_retention_days` replaces the old `db_retention_days` name. Host
`make install` rewrites a preserved `config.json` before running the new binary.
For container/cloud manifests and other config-management inputs, update the
key before deployment; current config validation rejects the old key.

`storage.backend` is deprecated. Leave it unset. `storage.backend=file` is
rejected during config validation.

`db_driver`, `db_path`, and `db_dsn` are always read from bootstrap
`config.json` before DB is opened. They are not taken from `app_config`, because
that would let a DB-stored value move the process to a different DB after the
connection has already been chosen.

Default SQLite path:

- `db/tukuyomi.db`

`db_path` is a file path. Driver options can follow a `?`, for example
`db/tukuyomi.db?_pragma=busy_timeout(10000)` (the default busy timeout is
5000 ms). `:memory:`, `file:` URIs, a path with an empty file part, and the
`vfs` option are rejected at startup.

The SQLite DB file and its `-wal` / `-shm` / `-journal` files are owner-only
(`0600`). tukuyomi creates the DB file with this mode and sets existing files to
`0600` on every start. If it cannot (for example, the file belongs to another
user or the filesystem refuses `chmod`), the start fails. Run backups,
monitoring and other DB reads as the runtime user.

Treat the DB and its backups as secrets, also with MySQL and PostgreSQL. The DB
holds these values in a form that can be read back: the device private key of
the Gateway, the Remote SSH signing key of the Center, TOTP secrets, and the
secrets of the settings, such as `admin.session_secret`, SMTP passwords and the
`env` of Runtime Apps. tukuyomi does not encrypt them, because the key would have
to be on the same host. Use disk or volume encryption and encrypted backups.
Passwords, sessions, API tokens and recovery codes are stored only as hashes.

DSN requirements:

- `mysql`: `db_dsn` is required.
- `pgsql`: `db_dsn` is required, for example
  `postgres://user:pass@postgres:5432/tukuyomi?sslmode=disable`.

## What Is Stored

### 1. `waf_events`

WAF, access, and request-security event records used by:

- `/tukuyomi-api/logs/stats`
- `/tukuyomi-api/logs/read?src=waf`
- `/tukuyomi-api/logs/download?src=waf`
- FP tuner latest-event lookup

Current runtime writes these events directly to DB. `waf-events.ndjson` is a
legacy import source only when an operator intentionally ingests old file logs.

Text that the client chooses is bounded when an event is stored: the path,
query, host, method and matched variable of an event are cut to 2048 bytes and
`req_id` to 128 bytes, on a character boundary, and NUL is stored as U+FFFD.
Searching by `req_id` uses the same bound.

### 2. Versioned runtime config tables

Operator-owned runtime config uses immutable versions:

- `config_domains`
- `config_versions`
- `config_rollbacks`

Feature-owned rows carry `version_id`. Current normalized domains include:

- `app_config_values`, `app_config_lists`, `app_config_list_values`
- `proxy_*`
- `sites`, `site_hosts`, `site_tls`
- `vhosts`, `vhost_*`
- `scheduled_tasks`, `scheduled_task_env`, `scheduled_task_args`
- `upstream_runtime_overrides`
- `cache_rule_scopes`, `cache_rules`, `cache_rule_methods`,
  `cache_rule_vary_headers`
- `bypass_scopes`, `bypass_entries`
- `country_block_scopes`, `country_block_countries`
- `rate_limit_scopes`, `rate_limit_scope_values`, `rate_limit_rules`,
  `rate_limit_rule_methods`
- `bot_defense_scopes`, `bot_defense_scope_values`,
  `bot_defense_path_policies`, `bot_defense_path_policy_prefixes`
- `semantic_scopes`, `semantic_scope_values`
- `notification_settings`, `notification_triggers`,
  `notification_security_sources`, `notification_sinks`,
  `notification_sink_headers`, `notification_sink_recipients`
- `ip_reputation_scopes`, `ip_reputation_scope_values`
- `response_cache_config`
- `crs_disabled_rules`
- `override_rules`, `override_rule_versions` (legacy tables of v1.0.x
  databases: their rules are moved into `waf_rule_assets` once, without
  overwriting snippets that already exist there, and the tables are then closed
  with an empty version; managed bypass `extra_rule` bodies are stored in
  `waf_rule_assets` as kind `bypass_extra_rule`)
- `php_runtime_inventory`, `php_runtime_modules`,
  `php_runtime_default_disabled_modules`
- `psgi_runtime_inventory`, `psgi_runtime_modules`

The DB also has tables for administrator accounts and sessions (`admin_*`),
GeoIP assets, `log_archives` and more.

### 3. `config_blobs`

`config_blobs` is no longer the authority for normalized runtime or policy
config domains. It remains only for legacy import compatibility and for content
artifacts that are not configuration authority.

`config_blobs` now holds only the marker that the default scheduled task was
registered, and Center's settings and signing key. WAF rule assets (base WAF
and CRS rule/data assets, and managed bypass `extra_rule` bodies) are not in
`config_blobs`; they are stored in `waf_rule_assets` and
`waf_rule_asset_contents`.

The only file required by production startup after import is:

- `config.json`: DB connection bootstrap (`storage.db_driver`,
  `storage.db_path`, `storage.db_dsn`) plus storage retention/sync bootstrap
  values

That statement is about configuration authority. Runtime byte artifacts are
separate. When TLS binding ACME uses the local backend, preserve
`persistent_storage.local.base_dir` (default `data/persistent`). When enabled,
`cache_store.store_dir`, security / FP tuner / proxy-rules audit files,
scheduled-task logs, and PHP-FPM runtime logs/sockets are runtime artifacts, not
DB configuration authority.
WAF log archives also live under `persistent_storage` when
`storage.log_archive.enabled=true`.

Other seed/export files may be kept for operator workflows but are not runtime
authority after their normalized DB rows exist. After `make db-migrate`,
`make crs-install`, and `make db-import`, production runtime can remove
`data/conf/*.json` except `data/conf/config.json`, and
`data/php-fpm/inventory.json` and `data/php-fpm/vhosts.json`. Do not remove
`runtime.json` and `modules.json` under `data/php-fpm/binaries/<runtime_id>/`
(or `data/psgi/binaries/<runtime_id>/` for PSGI): without `modules.json` the
runtime cannot be used, and without `runtime.json` its version is not shown.
GeoIP managed assets are also DB-backed after import.

### 4. `schema_migrations`

The golang-migrate schema version table. It stores the current migration
`version` and `dirty` state for `make db-migrate` and startup's defensive schema
check.

A release that changes the schema raises the `version`. An older release cannot
open a database whose version is higher than its own; it stops at start with
`no migration found for version <N>`. Back up the database before an upgrade, and
restore the backup to go back.

Other configured JSON/text files are not a runtime storage backend. They are
initial seed/import/export artifacts:

- `make db-import` (not startup) imports DB rows from the current configured
  seed/export file, or from `seeds/conf/config-bundle.json` when that file is
  absent; every run writes a new version of each domain and replaces the
  existing settings
- if `app_config` exists, startup applies it after the initial DB open while
  preserving DB connection fields from bootstrap `config.json`
- proxy, sites, vhosts, scheduled tasks, upstream runtime, policy domains, WAF
  assets, response cache, and PHP-FPM inventory load DB content directly without
  restoring JSON files first
- if sync, parsing, or reload fails, startup fails instead of falling back

If `db_sync_interval_sec >= 1`, each node also runs periodic DB-to-runtime
reconciliation and triggers reload only when content changed. For DB-native
runtimes this is DB-to-memory/runtime reload, not DB-to-file restoration.

## Retention / Pruning

`hot_log_retention_days` only applies to the hot `waf_events` rows kept in DB.

- `30` (default): keep the last 30 days
- `0`: disable pruning

When `storage.log_archive.enabled=true` (default), expired complete UTC days are
written to gzip NDJSON archives before DB rows are pruned. The default location
is:

```text
data/persistent/log-archives/waf/yyyy=<YYYY>/mm=<MM>/dd=<DD>/part-000001.ndjson.gz
```

The same key layout is used below `persistent_storage.s3.prefix` when
`persistent_storage.backend=s3`. `make install` bootstraps a default Scheduled
Task named `tukuyomi-waf-log-archive` once, scheduled at `03:17 UTC`. If an
operator later disables, changes, or deletes that task, later installs do not
recreate it.

While the archive is enabled, only the `tukuyomi-waf-log-archive` task deletes
expired rows. If you do not run Scheduled Tasks, expired rows are not deleted.

If a `[WAF_EVENT][WARN]` message names `tukuyomi-waf-log-archive`, check the
task's last run and the space available at the archive destination. During
log ingestion or sync, events more than two days past retention trigger a
warning at most once per minute. They stay in the DB until archived.

If `storage.log_archive.enabled=false`, tukuyomi keeps the direct DB pruning
behavior.

`config_blobs` are not pruned by retention.

## Backup

### SQLite

The DB file is the path set in `storage.db_path`. The default `db/tukuyomi.db`
is relative to the runtime working directory: `data/db/tukuyomi.db` in a
development tree, and `db/tukuyomi.db` under the deployment root (`/opt/tukuyomi`
by default) after `make install`.

SQLite runs in WAL mode, so recent writes can still be in `tukuyomi.db-wal`.
Copying only `tukuyomi.db` while the service is running can miss them. Take an
online backup with the `sqlite3` command-line tool, as the runtime user
(`umask 077` keeps the copy private):

```bash
sudo -u tukuyomi sh -c 'umask 077; sqlite3 /opt/tukuyomi/db/tukuyomi.db ".backup /opt/tukuyomi/db/tukuyomi.db.bak.$(date +%Y%m%d%H%M%S)"'
```

Or stop the service and copy the DB file together with its WAL files. In a
development tree:

```bash
cp data/db/tukuyomi.db data/db/tukuyomi.db.bak.$(date +%Y%m%d%H%M%S)
cp data/db/tukuyomi.db-wal data/db/tukuyomi.db-wal.bak.$(date +%Y%m%d%H%M%S) 2>/dev/null || true
cp data/db/tukuyomi.db-shm data/db/tukuyomi.db-shm.bak.$(date +%Y%m%d%H%M%S) 2>/dev/null || true
```

### MySQL

Back up with your normal DB backup flow (for example `mysqldump`).

### PostgreSQL

Back up with your normal DB backup flow (for example `pg_dump`).

## Vacuum / Size Maintenance (SQLite)

After heavy tests, run:

```bash
sqlite3 data/db/tukuyomi.db "PRAGMA wal_checkpoint(TRUNCATE); VACUUM;"
```

## Recovery

### SQLite

If DB is missing or corrupted:

1. Stop stack (`docker compose down`).
2. Restore the DB from backup, or move the broken DB file aside only when the
   configured files are a known-good seed/export. Keep a restored file owned by
   the runtime user: the next start sets it to `0600` and fails if another user
   owns it.
3. If you rebuild the DB instead of restoring a backup, run `make db-migrate`,
   `make crs-install`, and `make db-import` before you start the stack. Starting
   alone imports neither the configuration nor the WAF rule assets, and the
   start fails. Restore rules you edited in the UI from your backup. Then start
   the stack (`docker compose up -d coraza`).
4. Start the service; new WAF/access events are written directly to
   `waf_events`. Only call `/tukuyomi-api/logs/stats` with a configured legacy
   log file if you intentionally need to ingest old `waf-events.ndjson` data.

### MySQL / PostgreSQL

If DB is reset:

1. Ensure the database is reachable with the configured DSN.
2. Restore from DB backup, or prepare known-good config files for initial seed.
3. If you rebuild the DB instead of restoring a backup, run `make db-migrate`,
   `make crs-install`, and `make db-import` before you start the stack. Starting
   alone imports neither the configuration nor the WAF rule assets, and the
   start fails. Restore rules you edited in the UI from your backup. Then
   start/restart coraza.
4. New WAF/access events are written directly to `waf_events`; trigger the logs
   endpoint only when intentionally ingesting a legacy log file.
