# Chapter 10. PHP-FPM runtime and Runtime Apps

Part V begins. From this chapter on, we cover **the application layer
that runs after the edge**. We start with the PHP-FPM runtime and the
Runtime Apps that bundle them.

Tukuyomi's Runtime Apps live across three screens:

- **`/options`**: a screen for managing **built runtimes** (PHP /
  PSGI / etc.).
- **`/runtime-apps`**: a screen for managing **listen / docroot /
  rewrite / access** for web runtimes, and supervised daemon process
  definitions for non-web runtime apps.
- **`/proxy-rules`**: the screen that decides **how routing from the
  edge reaches Runtime Apps**, through the upstreams and routes you add
  (§10.5.1).

This chapter uses PHP-FPM as the worked example to lay out the
relationship between these three screens, where data lives, the
process lifecycle, and the boundary between Upstreams and Runtime
Apps.

![Runtime Apps screen](../../images/ui-samples/18-runtime-apps.png)

## 10.1 Separation of concerns

The three screens, in one line each:

- **`/options`**
  - Lists built runtimes.
  - Confirms materialization state and process state.
- **`/runtime-apps`**
  - Manages **Runtime App definitions**.
  - Handles runtime listen host, FastCGI listen port, docroot, runtime,
    rewrites, access rules, basic auth, and PHP ini overrides for web
    runtime apps.
  - Handles daemon app root, command, arguments, run user, restart
    policy, and environment for long-running local processes.
  - Manages the **generated backends** for web runtime apps.
- **`/proxy-rules`**
  - Manages **direct backends / backend pools / explicit routes** that
    Runtime Apps do not own.
  - PHP-FPM process and pool settings move out of `/proxy-rules` and
    into `/runtime-apps`.
  - The configured upstream URL is **not rewritten** by `/runtime-apps`.
  - Add an upstream that points at a Runtime App's listen target
    (`fcgi://` or `psgi://`) only to publish that app (§10.5.1).

In other words, the listener and vhost configuration for PHP-FPM lives
in **Runtime Apps only**, and Proxy Rules only handles how that surface
is exposed at the edge.

## 10.2 Data layout

PHP-FPM operations data is collected under `data/php-fpm/`:

- `inventory.json`
  - Local metadata for the runtime inventory.
- `vhosts.json`
  - Managed PHP-FPM Runtime App definitions.
- `binaries/<runtime_id>/`
  - Built runtime bundles.
  - `php-fpm` wrapper, `php` CLI wrapper, `runtime.json`,
    `modules.json`.
- `runtime/<runtime_id>/`
  - Generated `php-fpm.conf`, pool files, pid / log, listen artifacts.

Runtime App source trees live under `data/runtime-sites/<app-id>/`.

The default paths come from the effective DB `app_config`:

- `paths.php_runtime_inventory_file`
- `paths.vhost_config_file`

As repeatedly noted in Chapter 3, these JSON files are **seed /
import / export material for an empty DB**. After import, the DB is
the source of truth.

## 10.3 Runtime build and inventory flow

A PHP runtime **only appears in `/options` after it has been built**.
The standard build command:

```bash
make php-fpm-build VER=8.3
```

To stage into a binary deployment layout:

```bash
sudo make php-fpm-copy RUNTIME=php83
```

To safely remove from a binary deployment layout:

```bash
sudo make php-fpm-prune RUNTIME=php83
```

Supported versions:

- `8.3`
- `8.4`
- `8.5`

### 10.3.1 Verification after build

1. Open `/options`.
2. Confirm a runtime card is shown.
3. On the card, confirm:
   - Display name / detected version
   - Binary path
   - CLI binary path
   - Bundled module list
   - Run user / group
   - Number of references from materialized targets
   - Runtime process state

The list refreshes by itself every few seconds while `/options` is open.
If you delete `data/php-fpm/binaries/<runtime_id>/`, the runtime
**disappears from `/options` within a few seconds**.

### 10.3.2 Notes

- The default destination for `php-fpm-copy` is `/opt/tukuyomi`.
  Override with `DEST=/srv/tukuyomi` and the like.
- The default destination for `php-fpm-prune` is also
  `/opt/tukuyomi`. It checks only the Runtime App references in the
  `vhosts.json` at the destination and the running PIDs. It does not
  check the DB, so before deleting, open `/runtime-apps` and confirm
  that no Runtime App uses that runtime.
- **Docker is required only at runtime-bundle build time.** Once the
  bundle is in place, the runtime does not need Docker. Each build
  pulls the current official PHP base image (`docker build --pull`), so
  the build host needs access to the container registry (Docker Hub by
  default).
- Operators rebuild and replace the bundle to pick up security
  updates for PHP / base image library / PECL extensions. After a
  rebuild, confirm the PHP version in `detected_version` of
  `data/php-fpm/binaries/<runtime_id>/runtime.json`.
- The bundled runtime ships with the major DB extensions:
  - `sqlite3`, `pdo_sqlite`
  - `mysqli`, `pdo_mysql`, `mysqlnd`
  - `pgsql`, `pdo_pgsql`
- The bundled module list is visible from `/options` or by running
  `data/php-fpm/binaries/<runtime_id>/php -m`.

## 10.4 Runtime App flow

Managed PHP-FPM application definitions are managed at
`/runtime-apps`. The `/runtime-apps` entry is always in the sidebar, also
when you use only PSGI or daemon apps.

### 10.4.1 Runtime App fields

Required:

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

Optional:

- `max_request_body_bytes`
- `try_files`
- Rewrite rules
- Access rules
- Runtime-App-wide basic auth
- Per-access-rule basic auth
- `php_value`
- `php_admin_value`
- `php_fpm_pool_settings` for allowlisted PHP-FPM pool tuning

Give the users of a basic auth password hashes of the same bcrypt cost. A user
name that is not configured is checked against the costliest hash, so that it
takes as long as a known name; a user with a cheaper hash is answered sooner,
which shows that the name exists.

When `try_files` is empty, tukuyomi only serves the requested path or
directory index. Missing paths return `404`; they do not implicitly fall
through to `index.php`. Add `/index.php?$query_string` explicitly when the
application is a front-controller framework such as Laravel.

For PHP-FPM, `REQUEST_URI` is the request target as received, with its
escapes (an encoded `?` stays `%3F`), the way nginx and Apache pass it.
`SCRIPT_NAME`, `PATH_INFO` and `DOCUMENT_URI` come from the decoded path, and
`QUERY_STRING` from the query of the resolved request. `try_files` does not
change `REQUEST_URI`; a rewrite rule that changed the path or the query
replaces it with the rewritten target. Before 1.7.3, `REQUEST_URI` held the
decoded path.

From 1.7.5, white space at the end of a path is a part of the name:
`/login.php%20` does not run `login.php`. Access rules apply to every
spelling of a path (A.5.14).

### 10.4.2 Basic flow

1. Open `/runtime-apps`.
2. Add a Runtime App.
3. Fill in the required fields.
4. Add rewrite / access / auth / ini as needed.
5. Run **`Validate`**.
6. Run **`Apply`**.
7. Use **`Rollback`** only when you need to revert to the most
   recently saved state.

Runtime App behavior is **centralized configuration like nginx**.
Files like `.htaccess` inside the document root are **not parsed,
imported, watched, or reloaded on request**. The legacy
`override_file_name` field is read only for migration purposes and
disappears from the saved form on validate / apply.

Runtime Apps also enforce a web-server style public-file boundary:

- dot-prefixed path segments such as `.env`, `.git`, and `.htaccess`
  return 404
- `.well-known` remains public for ACME and other standard public
  resources
- symlinks are resolved and requests escaping the document root return 404
- PHP-FPM and PSGI request bodies are capped by
  `max_request_body_bytes` before the runtime receives them. Omitted or
  `0` uses the 64 MiB default; the configured upper bound is 2 GiB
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
  describes the file is answered with 412, also for a range request, so that a
  resumed download does not mix two versions of a file. The `ETag` of a static
  file is a strong tag of its size and modification time, so `If-Match`
  matches it as sent; a tag made weak (`W/"..."`) never matches.
- A request for one byte range (`Range: bytes=0-1023`, `bytes=1024-` or
  `bytes=-500`) is answered with 206 and a `Content-Range` header, so that
  players can seek in audio and video and a download can be resumed. A range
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
  cache. A request with `Range` bypasses the cache and is read from the
  file. The Gateway does not compress static files at all: response
  compression does not apply to them.
- A page into which the Bot Defense device-signal script is injected has no
  `ETag`, no `Last-Modified` and no `Accept-Ranges`, and a request for a range
  of it is answered with the range of the file, without the script.

For PHP-FPM apps, `php_fpm_pool_settings` accepts one allowlisted PHP-FPM pool
directive per line. It is not raw PHP-FPM passthrough: tukuyomi rejects
listener, identity, path, include, and PHP ini override directives that would
break the generated runtime boundary. For example:

```ini
pm.max_children = 8
pm.max_requests = 500
request_slowlog_timeout = 2s
request_slowlog_trace_depth = 30
```

Setting `request_slowlog_timeout` enables the PHP-FPM pool slowlog without
installing Xdebug. tukuyomi still generates the `slowlog` path under
`data/php-fpm/runtime/<runtime_id>/slowlogs/`; operators cannot provide that
path. The slowlog records a PHP stack trace after the threshold is exceeded. It
is not a profiler timeline, and it does not apply to PSGI, static, or daemon
Runtime Apps. Slowlog files can contain local paths and stack frames; protect
and rotate them like other runtime logs. Disabling slow request logging stops
emitting the PHP-FPM slowlog directives, but retained diagnostic files are not
deleted automatically.

The split takes a moment to get used to if you are coming from
`.htaccess` culture, but tukuyomi's Runtime Apps is built on the
premise that **the same vhost configuration is handled with
validate / apply / rollback**. That is the design decision that lets
operators review changes through the UI and trace who changed what.

## 10.5 The boundary between Upstreams and Runtime Apps

**Stop writing PHP-FPM process or pool settings in
`Proxy Rules > Upstreams`**. They move into `/runtime-apps`.
This is the most important takeaway in Part V.

| Screen | What it owns |
|---|---|
| `Proxy Rules > Upstreams` | **Direct backends not owned by Runtime Apps**, such as external HTTP / HTTPS backends. The configured upstream URL is treated as written, and Runtime Apps cannot redirect it elsewhere. |
| `/runtime-apps` | **Runtime listen host, docroot, runtime, FastCGI listen port** for PHP-FPM / static apps. Saving exposes the generated backend to the effective runtime. |

So:

- **Writing PHP-FPM process or pool settings in Upstreams** → stop
  (`/runtime-apps` owns them).
- **Define the app in Runtime Apps, then publish it by adding an upstream
  that points at its listen target and a route in `Proxy Rules`** → this
  is the path forward.

### 10.5.1 Publishing a Runtime App

Saving a Runtime App does not make it reachable. To publish it, add an
upstream that points at the app's listen target in `Proxy Rules`, and a
route that selects that upstream. The generated target name cannot be
selected from a route.

1. Save the Runtime App in `/runtime-apps` (`Validate`, then `Apply`).
   Note its `Listen Host` and `Listen Port`.
2. In `/proxy-rules` > `Upstreams`, press `Add upstream`, give it any
   `Name`, and set `URL` to:
   - PHP-FPM: `fcgi://<hostname>:<listen_port>` (for example
     `fcgi://127.0.0.1:9400`)
   - PSGI: `psgi://<hostname>:<listen_port>`

   The host and port in the `URL` must match the `hostname` and
   `listen_port` of the Runtime App. If they do not, requests fail (with `502`
   by default) and the log shows `no Runtime App metadata found for selected upstream`.
3. Press `Add route` (or `Add default route`), set the conditions such as
   Host and select the upstream from step 2, then `Save`.
4. You can also write the URL from step 2 in the `default_upstream` of a
   Site. Requests that no explicit route matches, and whose host matches
   the Site's hosts, reach the Runtime App.

Through the API, send `{"raw": "<the JSON as a string>"}` with
`PUT /tukuyomi-api/runtime-apps` and `PUT /tukuyomi-api/proxy-rules`, with
the etag from the preceding GET in `If-Match`.

## 10.6 The generated Runtime App backend

When you save a Runtime App, a **generated backend** is exposed for
the configured listener. **Note that the JSON `hostname` is the
listen host / address of the runtime, not a VirtualHost name or a
Host header match.**

What happens after a Runtime App is saved:

1. `/runtime-apps` stores the definition in the DB
   (`data/php-fpm/vhosts.json` is only the seed that is imported into an
   empty DB; it is not updated on every save).
2. The runtime layer generates pool / config under
   `data/php-fpm/runtime/<runtime_id>/`.
3. An internal **generated target named `generated_target`** is added to the
   effective proxy runtime.
4. The configured upstream URL in `Proxy Rules > Upstreams` is **not
   modified**.
5. To send traffic to the Runtime App-backed application, the operator
   routes to an explicitly configured direct upstream from `Proxy Rules >
   Upstreams`. The generated Runtime App target itself is not a route
   selector.

`Proxy Rules` controls the route precedence (Chapter 5):

- Explicit `routes[]`
- The generated site host fallback route
- `default_route`

`upstreams[]` entries are target definitions only; they do not expose traffic
without a route/default route selecting them.

Notes:

- `hostname` and `listen_port` are the **address of the PHP-FPM app in
  the proxy rules**. PHP-FPM itself listens on a Unix socket that only the
  user and the group of the runtime can open, so other users of the host
  cannot call it. If the path of the socket would be longer than 107 bytes,
  or the file system has no Unix sockets (an SMB share, for example), it
  listens on `hostname` and `listen_port`, and the log shows a warning.
- They are **not treated as an HTTP upstream** like
  `http://<hostname>:<listen_port>`.
- `generated_target` is the server-owned name for the generated backend
  alias / pool. **The admin UI does not show it as operator input.**
- In normal operation, `Proxy Rules` routes to a direct upstream that the
  operator defined explicitly.

Keeping generated targets out of route input prevents Runtime Apps from being
published by accident. Publish them only by adding an explicit upstream and
route.

## 10.7 Process lifecycle

When at least one `php-fpm` Runtime App is enabled, tukuyomi
**supervises one `php-fpm` master process per `runtime_id`**.

- Adding or modifying a `php-fpm` Runtime App may **start or restart**
  the runtime.
- Deleting **the last referencing Runtime App** stops the runtime.
- Runtime state is visible at `/options`.
- If the files of a runtime cannot be written, only that runtime stays down: the
  Gateway starts, logs a `[RUNTIME_APPS][WARN]` line, and the state is
  `materialize_failed`.
- Request bodies are read to their end before the app gets them, and PHP-FPM
  responses up to 256 MiB before the client gets them, so a slow client does not
  hold a worker. What exceeds 256 KiB goes to temporary files in `data/tmp`, at
  most 1 GiB in total.
- Generated slowlog paths are visible with runtime state when slow request
  logging is enabled.
- If the `php-fpm` master exits on its own, tukuyomi starts it again after
  a 2-second pause. After 5 restarts within one minute the runtime state
  shows `restart_limited`, and the next attempt follows when that minute is
  over. After you fix the cause, `make php-fpm-up` starts the runtime at
  once. `make php-fpm-reload` does the same for a runtime that waits for its
  next start, but it does not start a runtime that you stopped with
  `make php-fpm-down`. The master's own output is in
  `php-fpm-supervisor.log` in the runtime directory.
- Each `php-fpm` master runs in its own process group. When the master has
  exited, tukuyomi kills (`SIGKILL`) the workers that are still running. A
  worker that outlives its master, for example after the master was killed,
  keeps the socket, and the runtime could not start again. After
  `make php-fpm-down` or a reload the master has ended its workers itself, so
  nothing is left to kill. If the Gateway is process 1 of a container, the
  killed workers stay in the process table as defunct entries until the
  container stops, because the Gateway does not reap processes that it did not
  start itself. Start the container with an init process (`docker run --init`,
  or `init: true` in Compose) to avoid that.
- If the connection to PHP-FPM closes before PHP-FPM reports the end of a
  request, for example because the worker died while it was writing the
  response, the client gets the proxy error response (`502` by default), not
  the part that had arrived.

You can also drive lifecycle explicitly:

```bash
make php-fpm-up     RUNTIME=php83
make php-fpm-reload RUNTIME=php83
make php-fpm-down   RUNTIME=php83
```

These `make` targets sign in to the admin API as `WAF_ADMIN_USERNAME` with `WAF_ADMIN_PASSWORD`. If that administrator still has the initial password, the targets stop and tell you to change it in the admin UI first. Then set `WAF_ADMIN_PASSWORD` to the new password. The targets connect to `http://127.0.0.1:9090/tukuyomi-api`; change the port with `CORAZA_PORT`. If the admin listener uses TLS or the API base path was changed, set `PHP_FPM_API_BASE` to the URL to connect to.

Remove an unreferenced runtime bundle with:

```bash
make php-fpm-remove RUNTIME=php83
```

The runtime starts under a **dedicated, non-root user / group** as
configured. When the Gateway runs as root and switches to that user, the
process keeps only the configured group: the supplementary groups of the
Gateway process are dropped. The same applies to PSGI and daemon Runtime
Apps.

In that case the Gateway also hands the generated runtime directory
(`data/.../runtime/<id>`) to that user when it starts the runtime. The
Gateway reads and writes inside that directory only through paths that
cannot leave it. A symbolic link that the runtime user leaves there is
replaced when the Gateway rewrites a generated file, and the runtime does
not start if its `php-fpm-supervisor.log` or `starman-supervisor.log` is
a link to a file outside the directory. Nothing outside the directory is
changed.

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

## 10.8 Daemon Runtime Apps

`daemon` mode is for long-running local processes that should be
deployed and supervised with the same Runtime Apps / Center flow, but
should **not** be published as an HTTP Runtime App. Typical examples are
an IoT broker process, an adapter, or a vendor control daemon.

Daemon Runtime Apps deliberately have a smaller surface:

- no PHP-FPM or PSGI runtime bundle is required
- `runtime_id` stays empty
- `hostname`, `listen_port`, `document_root`, rewrites, access rules,
  and basic auth are not accepted
- no generated proxy target or route is created

The required daemon fields are:

- `name`
- `app_root`
- `command`

Common optional fields are:

- `args`
- `working_dir`
- `run_user`
- `run_group`
- `restart_policy` (`on-failure`, `always`, or `none`)
- `graceful_stop_sec`
- `env`
- `persistent_paths`

The command is resolved under `app_root` and is executed without a
shell. Absolute commands and `..` escapes are rejected. If `run_user` or
`run_group` is configured, tukuyomi can switch identity only when the
process has the required OS privilege.

Because of this, permission to save Runtime Apps is permission to run
programs on the Gateway host:

- Give admin sign-ins and access tokens that can write only to people who
  may also run programs on that host.
- Without `run_user`, a daemon runs as the user of the Gateway. When the
  Gateway runs as root, that is root: set `run_user` to a dedicated user.
- Do not let a less trusted user write to `app_root`, to the directory of
  the command, or to a directory above them. Who can replace the command
  runs a program as the user of the daemon.

Two daemon apps cannot have names that differ only in case, because their
process is named after the app in lower case. Validation, save, rollback and
`make db-import` reject such names. A stored configuration that already
has them still loads, but you must rename one app before saving it.

The daemon must stay in the foreground: when the started process exits,
the app counts as stopped. It runs in its own process group. After it has
exited or was stopped, tukuyomi kills (`SIGKILL`) the child processes that
are still running in that group. A stop sends `SIGTERM` to the started
process only, so a wrapper script should start the program with `exec` or
pass the signal on; otherwise the program ends without a graceful stop. Once
a stop has been requested, the app counts as stopped whatever exit status or
signal the process ends with.

If a daemon fails, the default `restart_policy=on-failure` restarts it
after 2 seconds. `always` also restarts it after a clean exit.
`none` disables automatic restarts. If the daemon exits again after 5
restarts in one minute, its state shows `restart_limited`. The Gateway
tries again when that minute is over. You do not need to save the
configuration again.

Check the log path in `/runtime-apps`. For example, `my app` and `my_app`
use separate directories. For names such as `.`, `..` or names containing
spaces or Japanese characters, the directory name includes a hash.
Existing logs stay in their original locations, so check the paths in
your log collector as well.

Center Runtime App Deploy maps a daemon app root to:

```text
data/app-deployments/<app-id>/current/app
```

For daemon apps, `persistent_paths` are stable directories outside the
release symlink. During deployment, Gateway creates symlinks from the
new release into:

```text
data/app-deployments/<app-id>/persistent/<path>
```

Packages must not include files or directories at those persistent
paths; state belongs outside immutable releases.

If the daemon exposes an HTTP control endpoint, publish that endpoint
through an explicit upstream and route. If it exposes MQTT or another
non-HTTP listener, keep that listener on a dedicated local / VLAN
segment until a protocol-specific traffic-control layer is introduced.
Daemon mode is process supervision and package delivery, not an
implicit network proxy.

The repository includes a skeleton layout at:

```text
examples/daemon-mqtt-broker/
```

It is a placeholder for a broker-style daemon package and does not
implement MQTT by itself. The sample script also does not open a network
port. Its `listen=127.0.0.1:1883` log field is only an example setting
value, not an active socket.

## 10.9 Tests / smoke

Two dedicated commands are available:

```bash
make php-fpm-test
make php-fpm-smoke VER=8.3
```

After PHP-FPM-related changes, at minimum confirm that these pass
locally before pushing to production.

## 10.10 Recap

- Keep the responsibilities of `/options` / `/runtime-apps` /
  `/proxy-rules` distinct.
- Do not write PHP-FPM process or pool settings in Upstreams. To publish a
  Runtime App, **add an upstream that points at its listen target and a
  route in `Proxy Rules`** (§10.5.1).
- Build runtime bundles with `make php-fpm-build VER=...`, stage them
  with `make php-fpm-copy`.
- The `php-fpm` master process is **supervised per `runtime_id`**.
- Daemon Runtime Apps are supervised local processes. They do not
  publish traffic unless an operator adds an explicit network path.
- The model is validate / apply / rollback on the UI, not
  `.htaccess`.

## 10.11 Bridge to the next chapter

Chapter 11 covers the other runtime — **PSGI (Perl / Starman)
Runtime Apps**. For readers with Movable Type assets, that is the
chapter to decide whether to migrate.
