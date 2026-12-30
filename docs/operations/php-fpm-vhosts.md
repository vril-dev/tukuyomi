[English](php-fpm-vhosts.md) | [日本語](php-fpm-vhosts.ja.md)

# PHP-FPM Runtime and Runtime App Operations

This document covers the optional PHP-FPM workflow exposed through `/options`, `/runtime-apps`, and `/proxy-rules`.

## Ownership Boundaries

- `/options`
  - built runtime inventory
  - materialization and process visibility
- `/runtime-apps`
  - source of truth for managed Runtime App definitions
  - runtime listen host, FastCGI listen port, docroot, runtime, rewrite, access rules, basic auth, and PHP ini overrides
  - daemon app root, command, arguments, run user, restart policy, and environment for supervised local processes
  - generated backend ownership for web runtime apps
- `/proxy-rules`
  - direct backends, backend pools, and explicit routes for traffic not owned by Runtime Apps
  - PHP-FPM process and pool settings move to `/runtime-apps`
  - configured upstream URLs are never rewritten by `/runtime-apps`
  - add an upstream that points at a Runtime App's listen target (`fcgi://` or `psgi://`) only to publish that app (see [Publishing a Runtime App](#publishing-a-runtime-app))

## Data Layout

PHP-FPM operator-managed data lives under `data/php-fpm/`.

- `inventory.json`
  - local runtime inventory metadata
- `vhosts.json`
  - persisted managed PHP-FPM Runtime App definitions
- `binaries/<runtime_id>/`
  - built runtime bundle, `php-fpm` wrapper, `php` CLI wrapper, `runtime.json`, and `modules.json`
- `runtime/<runtime_id>/`
  - generated `php-fpm.conf`, pool files, pid/log files, and listen artifacts

Runtime App source trees live under `data/runtime-sites/<app-id>/`.

The default path wiring is controlled by effective DB `app_config` defaults:

- `paths.php_runtime_inventory_file`
- `paths.vhost_config_file`

## Runtime Build and Inventory Workflow

PHP runtimes appear in `/options` only after you build them.

Build a runtime bundle:

```bash
make php-fpm-build VER=8.3
```

Stage it into a binary deployment layout:

```bash
sudo make php-fpm-copy RUNTIME=php83
```

Safely remove it from a binary deployment layout:

```bash
sudo make php-fpm-prune RUNTIME=php83
```

Supported versions:

- `8.3`
- `8.4`
- `8.5`

After a successful build:

1. Open `/options`.
2. Confirm the runtime card is present.
3. Review:
   - display name / detected version
   - binary path
   - CLI binary path
   - bundled module list
   - configured run user/group
   - materialized target usage count
   - runtime process state

The runtime list refreshes by itself every few seconds while `/options` is open.
If a runtime bundle is removed from `data/php-fpm/binaries/<runtime_id>/`, it disappears from `/options` within a few seconds.

Notes:

- `php-fpm-copy` defaults to `/opt/tukuyomi`; override with `DEST=/srv/tukuyomi` when needed
- `php-fpm-prune` uses the same default destination. It refuses while a saved Runtime App uses the runtime: the Gateway keeps `data/php-fpm/runtime/<runtime_id>/` for as long as one does. If you removed the last Runtime App while the Gateway was stopped, start it once before you prune
- Docker is required only while building the runtime bundle; runtime execution does not depend on Docker once the bundle is staged. Each build pulls the current official PHP base image (`docker build --pull`), so the build host needs access to the container registry (Docker Hub by default)
- PHP, base image library, and PECL extension security updates are operator-managed, so rebuild and restage the bundle when those updates are needed, then confirm the PHP version in `detected_version` of `data/php-fpm/binaries/<runtime_id>/runtime.json`
- the bundled runtime includes the major DB extensions needed for SQLite, MySQL/MariaDB, and PostgreSQL
  - `sqlite3`, `pdo_sqlite`
  - `mysqli`, `pdo_mysql`, `mysqlnd`
  - `pgsql`, `pdo_pgsql`
- verify the bundled module set from `/options` or with `data/php-fpm/binaries/<runtime_id>/php -m`

## Runtime App Workflow

Use `/runtime-apps` when you need to define managed application ownership.

The `/runtime-apps` entry is always in the sidebar, also when you use only PSGI
or daemon apps.

Each PHP-FPM runtime app requires:

- `name`
- `hostname`
- `listen_port`
- `document_root`
- `runtime_id`
- `mode` (`php-fpm` for PHP-FPM)

Set `mode` whenever you specify `runtime_id`. Without it, validation, save
and import fail, and the Gateway rejects the file at startup. Omitting
both fields selects `static`. A PHP file in the document root can then
be served as source code.

Optional controls:

- `try_files`
- rewrite rules
- access rules
- runtime app-level basic auth
- access-rule-level basic auth
- `php_value`
- `php_admin_value`
- `max_request_body_bytes`
- `php_fpm_pool_settings` for allowlisted PHP-FPM pool tuning

Give the users of a basic auth password hashes of the same bcrypt cost. A user name that is not configured is checked against the costliest hash, so that it takes as long as a known name; a user with a cheaper hash is answered sooner, which shows that the name exists.

If `try_files` is omitted, Tukuyomi does not fall back to `index.php`.
Missing static paths return `404`. Configure `/index.php?$query_string`
explicitly for front-controller applications.

`REQUEST_URI` is the request target as received, with its escapes (an encoded
`?` stays `%3F`), the way nginx and Apache pass it. `SCRIPT_NAME`,
`PATH_INFO` and `DOCUMENT_URI` come from the decoded path, and `QUERY_STRING`
from the query of the resolved request. `try_files` does not change
`REQUEST_URI`; a rewrite rule that changed the path or the query replaces it
with the rewritten target. Before 1.7.3, `REQUEST_URI` held the decoded path.

From 1.7.5, white space at the end of a path is a part of the name:
`/login.php%20` does not run `login.php`. Access rules apply to every spelling
of a path (see How Request Paths Are Matched in the
[operator reference](operator-reference.md)).

Typical flow:

1. Open `/runtime-apps`.
2. Add a runtime app.
3. Fill the required fields.
4. Add rewrite/access/auth/ini settings as needed.
5. Run `Validate`.
6. Run `Apply`.
7. Use `Rollback` only when you need to restore the previous saved snapshot.

Runtime App behavior is centralized and nginx-style. Files in the document root such
as `.htaccess` are not parsed, imported, watched, or re-read at request time.
Legacy `override_file_name` fields in old config files are accepted only for
migration and are normalized away on validate/apply.

Runtime App direct serving also applies the following hardening before PHP-FPM
or PSGI receives a request:

- dot-prefixed path segments are returned as 404, except `.well-known`
- symlink escape outside the resolved document root is returned as 404
- request bodies are capped by `max_request_body_bytes`; omitted or `0`
  uses the 64 MiB default, and the configured upper bound is 2 GiB
- the request header `Proxy` is stripped before Runtime App backend
  delivery, so PHP-FPM never receives it as `HTTP_PROXY`

The Gateway sends static files itself: the files of static Runtime Apps, and
the files that PHP-FPM and PSGI apps serve from their document root through
`try_files`. An answer with the file (200 or 206) carries `ETag`,
`Last-Modified` and `Accept-Ranges: bytes`:

- A matching `If-None-Match` returns 304. Without that header, the Gateway
  returns 304 if the file's modification time is at or before
  `If-Modified-Since`. A file even one second newer counts as modified.
- An `If-Match`, or without it an `If-Unmodified-Since`, that no longer
  describes the file is answered with 412, also for a range request. The `ETag`
  of a static file is a strong tag of its size and modification time, so
  `If-Match` matches it as sent; a tag made weak (`W/"..."`) never matches.
- A request for one byte range (`Range: bytes=0-1023`, `bytes=1024-` or
  `bytes=-500`) is answered with 206 and a `Content-Range` header. A range
  that starts beyond the end of the file is answered with 416 and
  `Content-Range: bytes */<size>`. A last position beyond the end is cut to
  the end of the file.
- `If-Range` is honoured with the `ETag` as sent or with the modification
  time, in the form of `Last-Modified`.
- The whole file is sent, with 200, when the request has several ranges, a
  unit other than `bytes`, an `If-Range` that no longer matches, or when the
  file is empty. HEAD gets the headers of the file itself, also for a page
  into which GET gets a script (see below).
- A partial answer is never compressed and never stored in the response
  cache. A request with `Range` bypasses the cache. The Gateway does not
  compress static files at all: response compression does not apply to them.
- A page into which the Bot Defense device-signal script is injected has no
  `ETag`, no `Last-Modified` and no `Accept-Ranges`, and a request for a range
  of it is answered with the range of the file, without the script.

For PHP-FPM apps, `php_fpm_pool_settings` accepts one allowlisted PHP-FPM pool
directive per line. It is not raw PHP-FPM passthrough: tukuyomi rejects
listener, identity, path, include, and PHP ini override directives that would
break the generated runtime boundary. Example:

```ini
pm.max_children = 8
pm.max_requests = 500
request_slowlog_timeout = 2s
request_slowlog_trace_depth = 30
```

Setting `request_slowlog_timeout` enables PHP-FPM slow request logging without
Xdebug. Tukuyomi generates the `slowlog` path under
`data/php-fpm/runtime/<runtime_id>/slowlogs/`; operators cannot provide that
path. The slowlog captures a PHP stack trace after the threshold. It is not a
profiler timeline and it does not apply to PSGI, static, or daemon Runtime Apps.
Slowlog files can contain local paths and stack frames; protect and rotate them
like other runtime logs. Disabling slow request logging stops emitting the
PHP-FPM slowlog directives, but retained diagnostic files are not deleted
automatically.

## Daemon Runtime Apps

Use `daemon` mode for a long-running local process that should be deployed and
supervised by Gateway, such as an IoT broker process, adapter, or vendor control
daemon.

Daemon Runtime Apps require:

- `name`
- `app_root`
- `command`

Optional daemon controls:

- `args`
- `working_dir`
- `run_user`
- `run_group`
- `restart_policy` (`on-failure`, `always`, or `none`)
- `graceful_stop_sec`
- `env`
- `persistent_paths`

Runtime Apps of every kind start without the variables that belong to the
Gateway: `TUKUYOMI_*`, `WAF_*`, and `AWS_*` when `persistent_storage.backend` is
`s3`. Set a variable that the app needs in `env`.

Daemon mode rejects web runtime fields such as `hostname`, `listen_port`,
`document_root`, rewrites, access rules, and basic auth. It also keeps
`runtime_id` empty. Gateway resolves `command` under `app_root`, executes it
without a shell, and rejects absolute paths or `..` escapes.

Permission to save Runtime Apps is therefore permission to run programs on the
Gateway host:

- Give admin sign-ins and access tokens that can write only to people who may
  also run programs on that host.
- Without `run_user`, a daemon runs as the user of the Gateway. When the Gateway
  runs as root, that is root: set `run_user` to a dedicated user.
- Do not let a less trusted user write to `app_root`, to the directory of the
  command, or to a directory above them. Who can replace the command runs a
  program as the user of the daemon.

Two daemon apps, and likewise two PSGI apps, cannot have names that differ only in case, because their process is named after the app in lower case. Validation, save, rollback and `make db-import` reject such names. A stored configuration that already has them still loads, but you must rename one app before saving it.

Daemon Runtime Apps do not create generated proxy targets or routes. Publish
only explicit HTTP control endpoints through Proxy Rules. Keep MQTT or other
non-HTTP listeners on a dedicated local/VLAN segment unless a protocol-specific
traffic-control layer is configured.

Center Runtime App Deploy maps daemon packages to:

```text
data/app-deployments/<app-id>/current/app
```

`persistent_paths` are directories that survive release replacement. Gateway
creates them under:

```text
data/app-deployments/<app-id>/persistent/<path>
```

and symlinks the path into the new `current/app` release. A package must not
contain the same path, because release contents and persistent state are kept
separate.

See `examples/daemon-mqtt-broker/` for a broker-style daemon package skeleton.
That sample is a supervision/deploy smoke target only. It does not implement
MQTT and does not open a network port; `listen=127.0.0.1:1883` in its log is
only an example setting value.

Daemon supervisor output is written to:

```text
data/daemon-apps/<log-directory>/daemon-supervisor.log
```

Check the log path in `/runtime-apps`. For example, `my app` and `my_app`
use separate directories. For names such as `.`, `..` or names containing
spaces or Japanese characters, the directory name includes a hash.
Existing logs stay in their original locations, so check the paths in
your log collector as well.

Gateway rotates this log before it can grow without bound. Closed archives are
kept locally as compressed `*.log.gz` files; standalone Gateways only keep the
local archive set. When the Gateway is approved by Center, the next signed
status polling cycle uploads rotated archives to the selected device's
`Runtime App Deploy` page. Operators can download those archives for incident
review or delete them from Center after retention requirements are met. The
active `daemon-supervisor.log` is never uploaded while it is still being
written.

## Upstreams to Runtime Apps Boundary

Do not write PHP-FPM process or pool settings in `Proxy Rules > Upstreams`; they belong to `/runtime-apps`. To publish a Runtime App, add an upstream that points at its listen target (see [Publishing a Runtime App](#publishing-a-runtime-app)).

- `Proxy Rules > Upstreams`
  - direct backends such as external HTTP/HTTPS services
  - configured upstream URLs are used exactly as shown and are not rebound to Runtime App targets
- `/runtime-apps`
  - runtime listen host, docroot, runtime, and FastCGI listen port ownership for PHP-FPM/static apps
  - generated backend publication into the effective runtime

## Generated Runtime App Backends

Saving a runtime app publishes a generated backend for its configured listener.
The `hostname` JSON field is the runtime listen host/address, not a virtual host
name or Host-header match.

After a runtime app is saved:

- `/runtime-apps` persists the definition in the DB (`data/php-fpm/vhosts.json` is only the seed that is imported into an empty DB; it is not updated on every save)
- the runtime layer materializes pool/config data under `data/php-fpm/runtime/<runtime_id>/`
- the effective proxy runtime gets an internal generated target named by `generated_target`
- configured upstream URLs in `Proxy Rules > Upstreams` are left unchanged
- operator routes or the default route in `Proxy Rules` select an explicitly configured direct upstream when traffic should reach the Runtime App-backed app

Route order is controlled by `Proxy Rules`:

- explicit `routes[]`
- generated site host fallback routes
- `default_route`

`upstreams[]` entries are target definitions only; they do not expose traffic
without a route/default route selecting them.

Notes:

- `hostname` plus `listen_port` is the address of the PHP-FPM app in the proxy rules
- PHP-FPM listens on a Unix socket that only the user and the group of the
  runtime can open (`sockets/` in the runtime directory), so other users of the
  host cannot call it. `hostname` and `listen_port` only name the app in the
  proxy rules: nothing listens on that port. If the path of the socket would be
  longer than 107 bytes, or the file system has no Unix sockets (an SMB share such
  as Azure Files, some shared folders of a container host), the pool listens on
  `hostname` and `listen_port` instead, and the log shows a warning
- do not treat `http://<hostname>:<listen_port>` as an HTTP upstream
- the server owns `generated_target` as the generated backend alias and pool name; the admin UI does not expose it as operator input
- normal operation routes to a direct upstream that the operator defined explicitly

Keep PHP runtime details in `/runtime-apps`. Keep public traffic selection in
`Proxy Rules`; generated Runtime App targets are not selected directly from
routes.

## Publishing a Runtime App

Saving a Runtime App does not make it reachable. Add an upstream that points at the app's listen target in `Proxy Rules`, and a route that selects that upstream. The generated target name cannot be selected from a route.

1. Save the Runtime App in `/runtime-apps` (`Validate`, then `Apply`) and note its `Listen Host` and `Listen Port`.
2. In `/proxy-rules` > `Upstreams`, press `Add upstream` and set `URL` to `fcgi://<hostname>:<listen_port>` (PHP-FPM, for example `fcgi://127.0.0.1:9400`) or `psgi://<hostname>:<listen_port>` (PSGI). The host and port must match the `hostname` and `listen_port` of the Runtime App. If they do not, requests fail (with `502` by default) and the log shows `no Runtime App metadata found for selected upstream`.
3. Press `Add route` (or `Add default route`), set the conditions such as Host, select that upstream, then `Save`.
4. You can also write the same URL in the `default_upstream` of a Site. Requests that no explicit route matches, and whose host matches the Site's hosts, reach the Runtime App.

Through the API, send `{"raw": "<the JSON as a string>"}` with `PUT /tukuyomi-api/runtime-apps` and `PUT /tukuyomi-api/proxy-rules`, with the etag from the preceding GET in `If-Match`.

Request bodies are read to their end before the app gets the request, and PHP-FPM
responses up to 256 MiB before the client gets them, so a slow client does not
hold a worker of the app. A larger response goes on at the speed of the client.
What exceeds 256 KiB goes to temporary files in `data/tmp`, at most 1 GiB for all
requests together. When these are full, a request with a larger body gets `503`.

## Process Lifecycle

For active `php-fpm` Runtime Apps, tukuyomi supervises one `php-fpm` master per active `runtime_id`.

- adding or changing a `php-fpm` Runtime App can start or restart the owning runtime
- removing the last referencing `php-fpm` Runtime App stops that runtime
- runtime status is visible from `/options`
- if the files of a runtime cannot be written, for example because the user of the runtime put a directory in their place, only that runtime stays down: the Gateway starts, logs a `[RUNTIME_APPS][WARN]` line, and the status shows `materialize_failed`
- generated slowlog paths are visible in runtime state when slow request logging is enabled
- if the `php-fpm` master exits on its own, tukuyomi starts it again after a 2-second pause; after 5 restarts within one minute the runtime state shows `restart_limited`, and the next attempt follows when that minute is over. After you fix the cause, `make php-fpm-up` starts the runtime at once; `make php-fpm-reload` does the same for a runtime that waits for its next start, but does not start one that was stopped with `make php-fpm-down`. The master's own output is in `php-fpm-supervisor.log` in the runtime directory
- each `php-fpm` master runs in its own process group. When the master has exited, tukuyomi kills (`SIGKILL`) the workers that are still running, because a worker that outlives its master keeps the socket and the runtime could not start again. After `make php-fpm-down` or a reload the master has ended its workers itself, so nothing is left to kill. If the Gateway is process 1 of a container, the killed workers stay in the process table as defunct entries until the container stops, because the Gateway does not reap processes it did not start itself; start the container with an init process (`docker run --init`, or `init: true` in Compose)
- if the connection to PHP-FPM closes before PHP-FPM reports the end of a request, for example because the worker died while it was writing the response, the client gets the proxy error response (`502` by default), not the part that had arrived

You can also control a built runtime explicitly:

```bash
make php-fpm-up RUNTIME=php83
make php-fpm-reload RUNTIME=php83
make php-fpm-down RUNTIME=php83
```

These `make` targets sign in to the admin API as `WAF_ADMIN_USERNAME` with `WAF_ADMIN_PASSWORD`. While that administrator still has the initial password they stop and tell you to change it in the admin UI first, then set `WAF_ADMIN_PASSWORD` to the new password. The targets connect to `http://127.0.0.1:9090/tukuyomi-api`; change the port with `CORAZA_PORT`. If the admin listener uses TLS or the API base path was changed, set `PHP_FPM_API_BASE` to the URL to connect to.

To remove a built runtime bundle when it is no longer referenced:

```bash
make php-fpm-remove RUNTIME=php83
```

The runtime is launched under a dedicated non-root user/group when configured. When the Gateway runs as root and switches to that user, the process keeps only the configured group: the supplementary groups of the Gateway process are dropped. The same applies to PSGI and daemon Runtime Apps.

In that case the Gateway also hands the generated runtime directory (`data/.../runtime/<id>`) to that user when it starts the runtime, and reads and writes inside it only through paths that cannot leave it. A symbolic link that the runtime user leaves there is replaced when a generated file is rewritten, and the runtime does not start if its `php-fpm-supervisor.log` or `starman-supervisor.log` links to a file outside the directory. Nothing outside the directory is changed.

The Gateway writes `php-fpm.conf` and each pool file with mode `0600`.
Pool files can contain values from `php_value` and `php_admin_value`.
When the Gateway runs as root and the runtime uses a separate `run_user`,
the Gateway assigns ownership to that user before replacing each file.

If you collect logs under another account, check the group that owns each
log and give the collector read access through that group. The Gateway
creates `php-fpm-supervisor.log`, `starman-supervisor.log` and
`daemon-supervisor.log` with mode `0640`. It also sets existing `0644`
logs to `0640` the next time it opens them for writing. Logs with stricter
permissions, such as `0600` due to the `umask`, retain those permissions.

An automatic restart affects only the PHP-FPM master, PSGI app or daemon
that exited. It leaves other stopped processes alone and preserves their
retry schedules.

Daemon Runtime Apps are supervised per `name`. `Start`, `Restart`, and `Stop`
controls are available from `/runtime-apps`, and App Deploy restart behavior
can reload or restart the daemon after a package switch.

A daemon must stay in the foreground: when the started process exits, the app
counts as stopped. It runs in its own process group. After it has exited or was
stopped, tukuyomi kills (`SIGKILL`) the child processes that are still running in
that group. A stop sends `SIGTERM` to the started process only, so a wrapper
script should start the program with `exec` or pass the signal on; otherwise the
program ends without a graceful stop. Once a stop has been requested, the app
counts as stopped whatever exit status or signal the process ends with.

If a daemon fails, the default `restart_policy=on-failure` restarts it
after 2 seconds. `always` also restarts it after a clean exit.
`none` disables automatic restarts. If the daemon exits again after 5
restarts in one minute, its state shows `restart_limited`. The Gateway
tries again when that minute is over. You do not need to save the
configuration again.

## Tests and Smoke

Focused validation helpers:

```bash
make php-fpm-test
make php-fpm-smoke VER=8.3
```
