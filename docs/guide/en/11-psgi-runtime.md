# Chapter 11. PSGI runtime (Movable Type, etc.)

Following the PHP-FPM chapter, this chapter covers **Runtime Apps for
PSGI (Perl Web Server Gateway Interface)**. tukuyomi's PSGI support is
designed to put Movable Type and other Perl PSGI applications **under
tukuyomi management without a separate reverse-proxy stack**.

The three-screen framework from Chapter 10 (`/options`,
`/runtime-apps`, `/proxy-rules`) is broadly the same for PSGI; this
chapter focuses on the differences.

## 11.1 Runtime model

The PSGI runtime model is straightforward:

- `make psgi-build VER=5.38` builds a **Perl / Starman runtime bundle**
  under `data/psgi/binaries/perl538`.
- The runtime inventory is shown at `/options` and persisted in DB
  `psgi_runtime_inventory`.
- A PSGI Runtime App **selects one runtime** and defines:
  - `app_root`
  - `psgi_file`
  - **A static `document_root`**
  - The runtime listen `hostname` / `listen_port`
  - **Worker count** and **max requests**
  - **Use of `extlib`**
  - Environment variables
- tukuyomi **supervises one Starman process per PSGI Runtime App**.
  This is **deliberately different** from PHP-FPM, which puts multiple
  pools under one master.

Where PHP-FPM has one master per `runtime_id` with multiple vhost
pools below it, PSGI has a **1:1 correspondence between Runtime App
and Starman process**. This split exists because Perl / Starman tends
to use significant memory and worker tuning is best done at the vhost
level.

Because the process is named after the app in lower case, two PSGI apps
cannot have names that differ only in case. Validation, save, rollback and
`make db-import` reject such names. A stored configuration that already
has them still loads, but you must rename one app before saving it.

Set `mode` to `psgi` when specifying the PSGI `runtime_id` in a configuration
file. The Gateway writes `process.json`, which includes the app's environment
variables, in the runtime directory with mode `0600`.

## 11.2 The Movable Type shape

A typical PSGI Runtime App for Movable Type looks like:

- `app_root`: the unpacked Movable Type application directory.
- `psgi_file`: `mt.psgi`.
- `document_root`: the public static directory, typically
  `mt-static`.
- `try_files`: `$uri`, `$uri/`, `@psgi`.
- `include_extlib`: enable when the application has its own `extlib/`.

`try_files` evaluates static file → `@psgi` sentinel in order.
**Static files are served directly from `document_root`**, while
dynamic requests hit the **`@psgi` sentinel and flow into Starman**.
This keeps static asset serving (images, CSS, etc.) on the edge so
Starman can focus on application processing.

Note that **tukuyomi does not manage the Movable Type application
configuration**:

- `mt-config.cgi`
- `CGIPath`
- Database DSN
- Plugin configuration

These are the application's responsibility; tukuyomi does not
generate them. tukuyomi only:

- Validates runtime files / paths before saving the PSGI Runtime App.
- Surfaces application-specific configuration errors **as PSGI
  process startup errors**.

A Movable Type misconfiguration in `mt-config.cgi` shows up in the
Starman startup log.

In startup errors, the Gateway shortens paths that start with `/app/`.
An `app` directory within a path such as `sites/app/site.psgi` stays
visible.

The public traffic flow is the same as for PHP-FPM. **To publish the
app, add an upstream `psgi://<hostname>:<listen_port>` in
`Proxy Rules > Upstreams` and select it from a route** (Chapter 10
§10.5.1).
The Runtime App's `hostname` is **Starman's listen host / address**,
not a public VirtualHost name.

## 11.3 Process controls

After saving and materializing a PSGI Runtime App, control the process
with:

```bash
make psgi-up     RUNTIME_APP=mt-site
make psgi-reload RUNTIME_APP=mt-site
make psgi-down   RUNTIME_APP=mt-site
```

The same operations are available from **PSGI Processes** in
`/options`.

These `make` targets sign in to the admin API as `WAF_ADMIN_USERNAME` with `WAF_ADMIN_PASSWORD`. If that administrator still has the initial password, the targets stop and tell you to change it in the admin UI first. Then set `WAF_ADMIN_PASSWORD` to the new password. The targets connect to `http://127.0.0.1:9090/tukuyomi-api`; change the port with `CORAZA_PORT`. They cannot connect if the admin listener uses TLS or the API base path was changed.

PHP-FPM controls are at the **runtime (language version) level** with
`make php-fpm-up RUNTIME=php83`, while PSGI controls are at the
**Runtime App level**. With one Starman process per Movable Type
site, when you co-host multiple sites you operate each one with its
own `RUNTIME_APP=...`.

Each Starman process runs in its own process group. When the Starman master
has exited, tukuyomi kills (`SIGKILL`) the workers that are still running,
because a worker that outlives its master keeps the listen port and the
process could not start again. Pressing Ctrl-C in a terminal that runs the
Gateway in the foreground reaches the Gateway only; the Gateway then stops
Starman while it shuts down. For a Gateway that is process 1 of a container,
see the note on defunct entries in section 10.7.

If the Starman master exits on its own after it has started to accept
connections, tukuyomi starts it again after a 2-second pause. After 5
restarts within one minute the process state shows `restart_limited`, and
the next attempt follows when that minute is over. A process that exits
before it accepts connections shows `start_failed`, and no restart is
scheduled for it. After you fix the cause, `make psgi-up` starts the
process at once. `make psgi-reload` does the same for a process that waits
for its next start, but it does not start a process that you stopped with
`make psgi-down`. Starman's output is in `starman-supervisor.log` in the
runtime directory.

The Gateway creates this log with mode `0640`. When it opens a log for
writing, it tightens `0644` to `0640` and leaves `0600` alone. If a separate
account collects logs, check group ownership and read permissions.

## 11.4 Build

The PSGI runtime bundle build commands:

```bash
make psgi-build VER=5.38
# or
make psgi-build RUNTIME=perl538
```

Current aliases:

- `perl536`
- `perl538`
- `perl540`

The build produces these artifacts under
`data/psgi/binaries/<runtime_id>/`:

- `perl`
- `starman`
- `runtime.json`
- `modules.json`

Docker is required only at build time. Each build pulls the current
official Perl base image (`docker build --pull`), so the build host
needs access to the container registry (Docker Hub by default). Rebuild
and replace the bundle to pick up security updates for Perl and the
libraries of the base image.

### 11.4.1 Major modules included in the bundled runtime

The bundled runtime ships with the major optional modules used by
Movable Type:

- **PSGI / Plack** ecosystem
- **MySQL / SQLite DB drivers**
- **Image drivers**: `GD` / `Imager`
- **Archive / XML helpers**
- **XML-RPC over Plack**
- **SMTP TLS / SASL**
- **Cache helpers**
- **OpenID-era compatibility modules**
- **`IPC::Run`**

Reiterating: **`mt-config.cgi` is the application's responsibility**.
For image processing, configure `ImageDriver GD` or `ImageDriver
Imager` on the Movable Type side.

## 11.5 Notes

- A PSGI listener is identified by the **(hostname, listen_port)
  tuple**.
- **Starman workers consume memory per Runtime App.** For Movable
  Type, set worker count **explicitly to a small number** until
  traffic justifies more.
- As with PHP-FPM, `generated_target` is server-owned and is not selected
  directly from `Proxy Rules`. Publish a PSGI Runtime App only through an
  explicitly configured upstream and route.

## 11.6 Recap

- The PSGI runtime is the mechanism for putting Movable Type and
  other Perl PSGI applications under tukuyomi management.
- Build the runtime bundle with `make psgi-build VER=...` (or
  `RUNTIME=perl538`).
- **Runtime App and Starman process are 1:1.** Tune worker count and
  max requests per vhost.
- Static assets come from `document_root`; dynamic requests flow
  through the `@psgi` sentinel to Starman.
- Application configuration like `mt-config.cgi` is **outside
  tukuyomi management**.

## 11.7 Bridge to the next chapter

Chapter 12 covers **scheduled tasks**, which tukuyomi runs next to Runtime
Apps.
The chapter is about running cron-style PHP CLI tasks on tukuyomi in
a structured way and choosing the right deployment pattern for binary
or container deployment.
