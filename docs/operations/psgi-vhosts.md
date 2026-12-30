[English](psgi-vhosts.md) | [日本語](psgi-vhosts.ja.md)

# PSGI Runtime And Runtime Apps

PSGI support is intended for Movable Type and other Perl PSGI apps that should be managed by tukuyomi without running a separate reverse proxy stack.

## Runtime Model

- `make psgi-build VER=5.38` builds a bundled Perl/Starman runtime under `data/psgi/binaries/perl538`.
- The runtime inventory is exposed on `/options` and persisted in DB as `psgi_runtime_inventory`.
- A PSGI Runtime App selects one runtime and defines `app_root`, `psgi_file`, static `document_root`, runtime listen `hostname`/`listen_port`, worker count, max requests, optional `extlib`, and environment variables.
- tukuyomi supervises one Starman process per PSGI Runtime App. This is intentionally different from PHP-FPM, where one PHP-FPM master can own multiple pools.
- Because the process is named after the app in lower case, two PSGI apps cannot have names that differ only in case. Validation, save, rollback and `make db-import` reject such names. A stored configuration that already has them still loads, but you must rename one app before saving it.

Set `mode` to `psgi` when specifying the PSGI `runtime_id` in a configuration
file. The Gateway writes `process.json`, which includes the app's environment
variables, in the runtime directory with mode `0600`.

## Movable Type Shape

For Movable Type, use:

- `app_root`: extracted Movable Type application directory
- `psgi_file`: `mt.psgi`
- `document_root`: the public static directory, usually `mt-static`
- `try_files`: `$uri`, `$uri/`, `@psgi`
- `include_extlib`: enabled when the application carries `extlib/`

Static files are served directly from `document_root`; dynamic requests fall through to Starman through the `@psgi` sentinel.
Movable Type application config such as `mt-config.cgi`, `CGIPath`, database DSN, and plugin settings remains application-owned. tukuyomi validates runtime files and paths before saving a PSGI Runtime App, but application-specific config errors are reported by the PSGI process at start time.

In startup errors, the Gateway shortens paths that start with `/app/`.
An `app` directory within a path such as `sites/app/site.psgi` stays
visible.

To publish the app, add an upstream `psgi://<hostname>:<listen_port>` in `Proxy Rules > Upstreams` and select it from a route (see [Publishing a Runtime App](php-fpm-vhosts.md#publishing-a-runtime-app)).
The Runtime App `hostname` field is the Starman listen host/address, not a public
VirtualHost name.

## Process Controls

Once a PSGI Runtime App is saved and materialized:

```sh
make psgi-up RUNTIME_APP=mt-site
make psgi-reload RUNTIME_APP=mt-site
make psgi-down RUNTIME_APP=mt-site
```

The same controls are available from `/options` under PSGI Processes.

Each Starman process runs in its own process group. When the Starman master has exited, tukuyomi kills (`SIGKILL`) the workers that are still running, because a worker that outlives its master keeps the listen port and the process could not start again. Pressing Ctrl-C in a terminal that runs the Gateway in the foreground reaches the Gateway only; the Gateway then stops Starman while it shuts down. If the Gateway is process 1 of a container, the killed workers stay in the process table as defunct entries until the container stops; start the container with an init process (`docker run --init`, or `init: true` in Compose).

If the Starman master exits on its own after it has started to accept connections, tukuyomi starts it again after a 2-second pause; after 5 restarts within one minute the process state shows `restart_limited`, and the next attempt follows when that minute is over. A process that exits before it accepts connections shows `start_failed`, and no restart is scheduled for it. After you fix the cause, `make psgi-up` starts the process at once; `make psgi-reload` does the same for a process that waits for its next start, but does not start one that was stopped with `make psgi-down`. Starman's output is in `starman-supervisor.log` in the runtime directory.

The Gateway creates this log with mode `0640`. When it opens a log for
writing, it tightens `0644` to `0640` and leaves `0600` alone. If a separate
account collects logs, check group ownership and read permissions.

These `make` targets sign in to the admin API as `WAF_ADMIN_USERNAME` with `WAF_ADMIN_PASSWORD`. While that administrator still has the initial password they stop and tell you to change it in the admin UI first, then set `WAF_ADMIN_PASSWORD` to the new password. The targets connect to `http://127.0.0.1:9090/tukuyomi-api`; change the port with `CORAZA_PORT`. They cannot connect if the admin listener uses TLS or the API base path was changed.

## Build

```sh
make psgi-build VER=5.38
# or
make psgi-build RUNTIME=perl538
```

Supported aliases are currently `perl536`, `perl538`, and `perl540`.

The build writes:

- `data/psgi/binaries/<runtime_id>/perl`
- `data/psgi/binaries/<runtime_id>/starman`
- `data/psgi/binaries/<runtime_id>/runtime.json`
- `data/psgi/binaries/<runtime_id>/modules.json`

The bundled runtime includes MT-oriented optional modules for common production
flows: PSGI/Plack, MySQL/SQLite DB drivers, `GD` and `Imager` image drivers,
archive/XML helpers, XML-RPC over Plack, SMTP TLS/SASL support, cache helpers,
OpenID-era compatibility modules, and `IPC::Run`.
Movable Type still owns `mt-config.cgi`; set `ImageDriver GD` or
`ImageDriver Imager` there when image processing is needed.

## Notes

- PSGI listeners are identified by the configured `hostname` and `listen_port` pair.
- Starman workers consume memory per Runtime App. Keep the worker count explicit and small for Movable Type unless traffic requires otherwise.
- Docker is required only while building the runtime bundle. Each build pulls the current official Perl base image (`docker build --pull`), so the build host needs access to the container registry (Docker Hub by default).
