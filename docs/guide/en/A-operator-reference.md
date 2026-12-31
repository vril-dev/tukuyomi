# Appendix A. Operator reference

This appendix is a dictionary-style reference to the major blocks of
`data/conf/config.json` and DB `app_config_*`, plus the admin UI / API,
Make targets, policy files, security controls, and logs / cache. Use
it as the place to look up a configuration key directly when reading
the main text.

## A.1 Runtime configuration

`.env` is **only for container / runtime deltas**.
`data/conf/config.json` is the **DB connection bootstrap**, and the
behavior of app / proxy / runtime / policy after the DB is opened is
read from normalized DB tables.

### A.1.1 Docker / local MySQL (optional)

| Variable | Example | Description |
|---|---|---|
| `MYSQL_PORT` | `13306` | Host-side port mapped to `3306` of the local MySQL container under the `mysql` profile. |
| `MYSQL_DATABASE` | `tukuyomi` | Initial DB name created on the local MySQL container. |
| `MYSQL_USER` | `tukuyomi` | Application user created on the local MySQL container. |
| `MYSQL_PASSWORD` | `tukuyomi` | Password for `MYSQL_USER`. |
| `MYSQL_ROOT_PASSWORD` | `tukuyomi-root` | The root password. |
| `MYSQL_TZ` | `UTC` | Container time zone. |

### A.1.2 `data/conf/config.json` / DB `app_config`

`data/conf/config.json` carries `storage.db_driver`, `storage.db_path`,
and `storage.db_dsn` that are needed before opening the DB. Other
product-wide configuration is stored under DB `app_config` after
bootstrap / import.

Major blocks:

| Block | Purpose |
|---|---|
| `server` | Listeners, timeouts, backpressure, TLS, HTTP/3, public/admin split |
| `runtime` | Go runtime controls — `gomaxprocs`, `memory_limit_mb`, etc. |
| `admin` | UI / API path, sessions, external-exposure policy, trusted CIDRs, admin rate limit |
| `paths` | Locations of rules, bypass, country, rate, bot, semantic, CRS, sites, tasks, artifacts |
| `proxy` | Rollback history and process-wide proxy engine controls |
| `crs` | CRS enable flag |
| `storage` | DB-only runtime store (`sqlite` / `mysql` / `pgsql`), retention, sync interval, log file rotation limit |
| `fp_tuner` | AI that judges a block (OpenAI, Claude or your own provider), approval, timeout, audit, block records for Center |
| `request_metadata` | Country resolution method (`header` / `mmdb`, etc.) |
| `observability` | OTLP tracing settings |

Env typically required for container startup:

| Variable | Example | Description |
|---|---|---|
| `WAF_CONFIG_FILE` | `conf/config.json` | Startup config path. |
| `WAF_LISTEN_PORT` | `9090` | Compose helper / healthcheck port. Match `server.listen_addr`. |

### A.1.3 Inbound timeout boundary

- The public HTTP/1.1 data-plane listener is handled by the Tukuyomi
  native HTTP/1.1 server. The admin listener, the HTTP redirect
  listener, and the HTTP/3 helper remain separate control / edge
  helpers.
- `server.read_header_timeout_sec`: request line and headers only.
- `server.read_timeout_sec`: inbound read budget for request line +
  headers + body in total. On HTTP/3, from 1.7.3, the limit applies
  to each request body separately and starts after the headers arrive.
- `server.write_timeout_sec`: upper bound for the time of a whole response. The
  default is 0 (no limit). When you set it, it also ends long downloads and
  event streams.
- `server.send_timeout_sec`: closes a response when the client accepts no data
  for this long (default 60, at most 3600; `0` means the default). Every write
  that makes progress starts it again, so long downloads and event streams are
  not limited. It covers HTTP/1.1, WebSocket, HTTP/2 and HTTP/3 streams, the
  admin listener and the Center.
- `server.idle_timeout_sec`: upper bound for keep-alive idle between
  requests.
- `server.graceful_shutdown_timeout_sec`: upper bound for draining
  live connections on deploy / reload. **Force-close after the
  budget.**
- During shutdown, the Gateway sends GOAWAY on public HTTP/2 connections
  and waits for active streams up to the shutdown timeout.
- `server.max_header_bytes`: upper bound for the request line and
  headers together (default 64 KiB, kept between 1 KiB and 16 MiB). The
  WAF inspects all of it, so a large value lets one request take seconds
  of CPU time. The default was 1 MiB before 1.8.0, and settings saved by
  an earlier version keep that value: lower it in the settings.
  Over HTTP/1, a request line that alone is over the bound gets `414`,
  a longer header block gets `431`, and the connection is closed.
  HTTP/2 and HTTP/3 use it as the header list limit.
- `server.max_header_count`: upper bound for the number of header
  fields in one public request (default 100, at most 32767; `0` means
  the default). A request with more fields gets `431 Request Header
  Fields Too Large` before the `max_concurrent_*` caps and WAF
  inspection.
  Each rejection increments
  `tukuyomi_proxy_request_header_limit_rejected_total`, and a warning is
  logged at most once a minute. Raise it when a CDN or proxy in front
  adds many headers. Cookies that HTTP/2 and HTTP/3 clients split into
  several fields count as one. Over HTTP/1 the fields are counted while
  the request is read, also on admin paths and `/healthz` of a shared
  listener, and the connection is closed after a plain-text `431`. The
  first `Host` and the first `Transfer-Encoding` line are not counted.
  HTTP/2 and HTTP/3 requests are counted after decoding. Changing it
  requires a restart.
- The native HTTP/1 server returns `400` and closes the connection if a
  request header name is invalid.
- The native HTTP/1 server trims only spaces and tabs from both ends of
  each request header value. A bare CR in the value causes the server
  to return `400` and close the connection.
- `server.max_cookie_bytes` and `server.max_cookie_pairs`: upper bounds
  for the total size of the `Cookie` header values (default 16384 bytes,
  at most 16 MiB) and for the number of cookies (`;`-separated parts that
  are not just spaces, default 200, at most 32767) in one public
  request. Several `Cookie` lines are added together; `0` means the
  default. The WAF inspects every cookie name and value, so a cookie
  header costs it far more per byte than other headers. A request over
  either bound gets `431` before WAF inspection, also on routes that do
  not use the WAF. Each rejection increments
  `tukuyomi_proxy_request_cookie_limit_rejected_total`, and a warning
  naming the exceeded setting is logged at most once a minute. Raise
  them only for applications that need larger cookies. Changing them
  requires a restart.
- The fixed limit for `Host` (`:authority` on HTTP/2 and HTTP/3) is
  **261 bytes**, including the port. In a route's `match.hosts`, use
  the ASCII `xn--` form for each non-ASCII label in an internationalized
  domain name. The proxy rejects raw UTF-8 names and any `Host` containing `%`.
  - The native HTTP/1 server checks characters and length on all
    paths, including admin paths and `/healthz` on a shared listener.
    It returns a plain-text `400` and closes the connection on rejection.
    HTTP/1.0 allows requests without `Host`.
  - The HTTP/2 library resets the stream when it detects invalid characters
    in `:authority`. `tukuyomi_native_http1_parse_errors_total` counts HTTP/1
    host rejections and HTTP/2 resets for characters such as spaces and tabs.
    The library rejects NUL, CR, LF, VT and DEL before checking `:authority`,
    so those resets do not increment the counter. This counter covers only
    the first active public listener, excluding redirect listeners.
  - On HTTP/2 and HTTP/3, the proxy returns a JSON `400` if the host
    exceeds the limit or contains `%`. Each rejection increments
    `tukuyomi_proxy_request_host_rejected_total`. Like the HTTP/2
    library, the HTTP/3 library resets the stream when it detects
    invalid characters in `:authority`, before the request reaches the
    proxy. On HTTP/2 and HTTP/3, the proxy skips this check on admin
    paths and `/healthz`.
  - The redirect listener checks the characters and length of `Host`
    before handling a redirect or an HTTP-01 challenge. If either check
    fails, it returns `400` without logging the rejection. It has no
    rejection counter. `OPTIONS *` skips this check because `net/http`
    answers it before calling the listener's handler.
- The fixed limit for `Content-Type` is **4,096 bytes** across all
  values in one proxied request. Exceeding it returns a JSON `431` and
  increments `tukuyomi_proxy_request_content_type_limit_rejected_total`.
  Routes that bypass the WAF are included. Admin paths, `/healthz`,
  redirects and requests handled by ACME are exempt.
- The proxy checks both limits before the concurrency caps and WAF
  inspection. It logs at most one warning per minute for each limit,
  with the connecting address and without the header values. The host
  warning appears only when the proxy rejects an HTTP/2 or HTTP/3
  request, not for HTTP/1 parse errors or stream resets.
- The TLS public listener advertises HTTP/1.1 by default. With
  `server.http2.enabled=true`, it advertises `h2` and `http/1.1`.
  **HTTP/3 lives on a dedicated listener.**

### A.1.4 Overload backpressure

```json
"server": {
  "max_concurrent_requests": 96,
  "max_queued_requests": 0,
  "queued_request_timeout_ms": 0,
  "max_concurrent_proxy_requests": 80,
  "max_queued_proxy_requests": 32,
  "queued_proxy_request_timeout_ms": 100
}
```

- `max_concurrent_requests`: process-wide cap.
- `max_concurrent_proxy_requests`: data-plane cap.
- Queues only apply when the corresponding `max_concurrent_*` is
  greater than `0`.
- Successful queued responses include:
  - `X-Tukuyomi-Overload-Queued: true`
  - `X-Tukuyomi-Overload-Queue-Wait-Ms`
- Rejections return `503` with a queue-related reason.

### A.1.5 Built-in TLS termination (optional)

```json
"server": {
  "listen_addr": ":9443",
  "http2": {
    "enabled": true
  },
  "http3": {
    "enabled": true,
    "alt_svc_max_age_sec": 86400
  },
  "tls": {
    "enabled": true,
    "cert_file": "/etc/tukuyomi/tls/fullchain.pem",
    "key_file":  "/etc/tukuyomi/tls/privkey.pem",
    "min_version": "tls1.2",
    "redirect_http": true,
    "http_redirect_addr": ":9080"
  }
}
```

Key points:

- `server.tls.enabled=false` is the default.
- `server.http2.enabled=true` requires built-in TLS and controls only
  client-to-Gateway HTTPS ALPN.
- `server.http3.enabled=true` requires built-in TLS.
- HTTP/3 uses the same numeric port as `server.listen_addr` over **UDP**.
- In the legacy single-listener shape, `server.tls.redirect_http=true` adds a
  plain HTTP listener.
- HTTPS redirects keep the brackets around IPv6 addresses in `Location`
  and omit the port when the target port is 443.
- ACME auto TLS is selected from TLS bindings. The ACME account key,
  challenge tokens, and certificate cache live under the `acme/`
  namespace of `persistent_storage`.
- Sites are routing objects and require `default_upstream`. TLS bindings are
  Host/SNI certificate objects independent of Sites and Proxy Rules.
- For ACME HTTP-01, port 80 must reach a Gateway HTTP listener.
- For HTTP-01 challenges, both the public HTTP listener and the redirect
  listener match `Host` against the TLS binding without regard to case,
  the port or a trailing dot.
- Let's Encrypt `staging` / `production` is selected per TLS binding.
- `paths.site_config_file` defaults to `conf/sites.json`. In the
  DB-backed runtime this is a seed / export path for an empty DB.
- `paths.tls_binding_config_file` defaults to `conf/tls-bindings.json`.
  In the DB-backed runtime this is also a seed / export path.

### A.1.6 Persistent file storage

`persistent_storage` holds **runtime artifacts that persist as bytes,
not in the DB**, such as the ACME cache.

```json
{
  "persistent_storage": {
    "backend": "local",
    "local": { "base_dir": "data/persistent" }
  }
}
```

- `local` is for a single node or an operator-prepared shared mount.
- The S3 settings in DB `app_config` hold **only non-secret information**:
  provider name, bucket, region, endpoint, prefix, etc. Use
  `force_path_style=true` for MinIO and other S3-compatible
  endpoints.
- API keys / secret keys / client secrets / tokens / connection
  strings are **not** stored in JSON or DB.
- Pass S3 credentials as environment variables. Credentials from an
  instance profile, a task role, managed identity, Workload Identity or ADC
  are not supported.
- The S3 backend reads `AWS_ACCESS_KEY_ID` /
  `AWS_SECRET_ACCESS_KEY` (both required) / optional `AWS_SESSION_TOKEN` /
  `AWS_REGION` / `AWS_DEFAULT_REGION` from the runtime env. Startup fails
  without the two required ones.
- Azure Blob / GCS are fail-closed until provider adapters ship; no
  implicit fallback to local.

S3-compatible backend example:

```json
{
  "persistent_storage": {
    "backend": "s3",
    "s3": {
      "bucket": "tukuyomi-runtime",
      "region": "us-east-1",
      "endpoint": "http://minio:9000",
      "prefix": "prod",
      "force_path_style": true
    }
  }
}
```

The MinIO integration test is skipped under regular regression. To
run it, prepare an existing bucket and set
`TUKUYOMI_MINIO_S3_ENDPOINT` / `TUKUYOMI_MINIO_S3_BUCKET` /
`AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`.

### A.1.7 Admin basics

- `admin.session_secret` is **server-side only**.
- CLI / automation use **per-user personal access tokens**.
- Gateway and Center admin UIs use username / password login plus a
  DB-backed session cookie.
- The bundled seed holds no password: `make setup` creates `admin` with a random
  one and prints it once. An administrator created from a seed file changes the
  password at first sign-in on Gateway or Center, then signs in again. An administrator
  created from `TUKUYOMI_ADMIN_BOOTSTRAP_*` keeps the password you chose.
  The exception is one created by 1.7.2 or earlier whose first password was
  never changed: change it once after the upgrade.
  While `must_change_password` is set, you can check the session, change the
  password, complete sign-in MFA and sign out. Other admin API requests return
  `403`, including those made with that user's personal access tokens.
  Gateway and Center allow this initial password change even with `admin.read_only=true`.
- A user has the role `owner`, `operator` or `viewer`, set in the `role` field
  of the seed. A `viewer` can read everything, change the own password, manage
  the own two-step verification and revoke the own API tokens; every other
  change returns `403`, also with a token. An `operator` has the same rights as
  an `owner`.
- Settings show their secrets only to whoever may change them. A `viewer` and a
  token with the `Read only` scope see `[redacted]` in place of environment
  values, commands and arguments of Runtime Apps and scheduled tasks, PHP values,
  password hashes, the values of headers and query parameters that a setting adds,
  the user information and query of URLs, and the path of feed URLs. ETags of
  these settings are empty for them, and a configuration export made this way has
  to be filled in before a restore. On Center the same applies to proxy rules, to
  the configuration that a device sent, and to the scripts and the script output
  of a deployment. The content of a deployed file needs a sign-in with write
  access. The path of an upstream URL is shown, so keep tokens out of it.
- Changing the password ends the user's other sessions and revokes all of the
  user's personal access tokens. A user can have 20 active tokens. Revoked and
  expired ones leave the list 30 days later, when the user creates another one.
- Check `admin_auth_audit` for sign-ins (`signed_in` for password only or
  `mfa_verified` for MFA), password changes (`password_changed`) and API token
  creation and revocation (`api_token_created`, `api_token_revoked`). Only a
  lock after ten consecutive wrong passwords adds a `password_locked` row, at
  most one in 15 minutes for each account. The log names every address that
  caused a lock. Unknown account names are not recorded. Sign-in still works if the audit write fails.
  Rows stay until you delete them from the DB.
- After 10 consecutive wrong passwords for one user name from one client
  address (one /64 for IPv6), that name is refused from that address for
  15 minutes with `429` and `Retry-After`. The sign-in and the password checks
  of signed-in users count together, and a correct password resets the count.
  The counts are in memory. Behind an HTTP proxy, set
  `admin.trust_forwarded_for=true`: otherwise all clients share the address of
  the proxy, and anyone who reaches the sign-in can lock a user name for all of
  them.
- With `admin.read_only=true`, Center rejects every admin API request that is
  not a read with `403` and `read_only: true`, such as approving enrollments,
  revoking devices, assigning rules, runtimes and app deployments, and
  Remote SSH sessions. Signing in and out and checking proxy rules still work.
- Sign-in and MFA bodies are read up to 8 KiB. Passwords are checked
  with argon2id (64 MiB and about a tenth of a second of a CPU core per
  check), so at most 2 sign-in checks run at once and up to 8 more wait
  for at most 5 seconds; the rest get `503` (`scope=admin_login`).
  Password checks of signed-in users have their own limit with the same
  values (`scope=admin_password_check`). Rejections increment
  `tukuyomi_admin_password_check_rejected_total` and are logged at most
  once a minute. During a sign-in flood, operators inside
  `admin.trusted_cidrs` cannot sign in either; sessions and API tokens
  keep working. Throttle sign-ins with `admin.rate_limit` or a proxy in
  front. Unknown and disabled users take the same password check.
- Operators can enable local TOTP two-step verification from each admin
  UI's **User > Two-step verification** section. The QR code is generated
  in the browser from an `otpauth://` URI; no external MFA service is
  contacted.
- Save the one-time recovery codes when two-step verification is enabled
  or regenerated. After MFA is enabled, password login only creates a
  short-lived challenge; the browser session cookie is issued after a
  valid authenticator code or unused recovery code.
- One MFA challenge accepts at most 5 code checks; after that, sign in
  with the password again. After 10 consecutive wrong authenticator codes
  for one user, counted across challenges and the code checks for
  disabling MFA or regenerating recovery codes, authenticator codes are
  refused for 15 minutes with `429` and `Retry-After`, and one
  `mfa_locked` row is written to `admin_auth_audit`. Unused recovery codes
  are still accepted during the lock, and a successful code resets the
  count. The limits are kept in the database and apply whether or not
  `admin.rate_limit` is enabled.
- Anyone who knows the password can trigger the lock. Treat an
  `mfa_locked` row as a sign that someone else knows the password, and
  change it.
- If the authenticator app and all recovery codes are lost, a shell
  operator can disable MFA for one user:
  `WAF_CONFIG_FILE=conf/config.json ./bin/tukuyomi admin-mfa disable --username admin --reason "lost authenticator"`.
  For Center, point `WAF_CONFIG_FILE` at the Center bootstrap config,
  for example `conf/config.center.json`. The command writes an
  `admin_auth_audit` row and does not change the password.
- `Settings` is `Save config only`. **Listener / runtime / storage
  changes require a restart.**

### A.1.8 Host network hardening (L3/L4 basics)

`tukuyomi` is an **L7 gateway**. **It is not a substitute for upstream
DDoS protection.** The bare minimum host hardening is the following
sysctls:

`/etc/sysctl.d/99-tukuyomi-network-hardening.conf`:

```conf
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 4096
net.core.somaxconn = 4096

net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0

# Symmetric routing assumed. For asymmetric routing or environments with
# multiple NICs / tunnels, consider 2.
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
```

Apply:

```bash
sudo sysctl --system
```

## A.2 Admin dashboard

The admin UI is served from the Go binary at **`/tukuyomi-ui`**. The
main screens:

| Path | Role |
|---|---|
| `/status` | Runtime status / config snapshot / listener topology |
| `/logs` | WAF / security log browsing |
| `/rules` | Runtime WAF rule order / base rule editor / CRS toggle |
| `/bypass` / `/country-block` / `/rate-limit` | DB-synced policy editing |
| `/ip-reputation` / `/bot-defense` / `/semantic` | Request-time security controls |
| `/notifications` | Aggregate alerting settings |
| `/cache` | Cache rules and the internal cache store |
| `/proxy-rules` | Direct upstream / backend pool / route editing for what Runtime Apps does not own; validate / probe / dry-run / apply / rollback |
| `/backends` | List of direct upstream backend objects. Direct named upstreams support runtime enable / drain / disable / weight override; Runtime App generated targets live under Runtime Apps |
| `/sites` | Site ownership and generated fallback routing with a required default upstream |
| `GET /sites/audit` | Read site changes and rollbacks, newest first. Each entry shows the actor, settings (excluding TLS) and ETags before and after the change, and the version restored on rollback. Set `limit` to 1–100 entries (default 20). API only. |
| `/tls` | Host/SNI TLS bindings, ACME mode, and certificate files independent of routing |
| `/options` | Runtime inventory / optional artifacts / GeoIP / Country DB management |
| `/runtime-apps` | Runtime listener / docroot / runtime / generated backend management for static / `php-fpm` / `psgi` apps |
| `/scheduled-tasks` | Cron-style command tasks and last-run status |
| `/settings` | Edit DB `app_config` (restart-required settings) |

### A.2.1 Bringing it up

First set `admin.session_secret` in `data/conf/config.json` to a random string
of 16 characters or more. The repository does not ship this value, and the
server does not start without it (`make install` generates it for you).

```bash
make env-init
make db-migrate
make crs-install
make db-import
make compose-up
```

Open the admin UI at
`http://localhost:${CORAZA_PORT:-9090}/tukuyomi-ui`. In an empty DB,
`make db-import` creates the administrator `admin` with a random password and
prints it once. To choose the password yourself, run it as
`WAF_ADMIN_PASSWORD=<password> make db-import`.

`make crs-install` stages the default OWASP CRS version and imports
it into DB `waf_rule_assets`. Each import replaces all WAF rule assets,
including rules edited in the UI; see Chapter 13 §13.8 for choosing another
version and for updating an installation that is already in use.

### A.2.2 Common Make targets

```bash
make help
make build
make check
make smoke
make smoke-extended
make ci-local
make ci-local-extended
make deployment-smoke
make release-binary-smoke
make http3-public-entry-smoke
make compose-down
```

## A.3 Proxy routing and transport (reference)

Three patterns for the response on upstream failure:

- Both `error_html_file` and `error_redirect_url` unset: the default
  `502 Bad Gateway`.
- `error_html_file` set: a maintenance page for HTML clients,
  plain-text `503` for everything else.
- `error_redirect_url` set: redirect `GET` / `HEAD`; other methods get the
  built-in HTML `503` page if the client accepts HTML, and a plain-text
  `503` otherwise.

`error_html_file` must name a regular file of at most 1 MiB whose name
ends in `.html` or `.htm` (any letter case); a symbolic link must point to
such a file. The Gateway reads it when it applies the configuration.
Validation, saving, rollback and startup reject any other setting, and a
stored configuration that breaks the rule keeps the Gateway from starting.

Clients receive an HTTP/1 upstream's rejection, such as `413`, even
during an upload. `response_header_timeout` starts after the whole
request has been sent.

An HTTP/1 client disconnect after the Gateway has read the request
cancels the upstream request or the wait for a connection. A client that
closes only its sending side counts as disconnected. The Gateway does
not retry the request or count the cancellation against the upstream
for passive health or the circuit breaker.

From 1.7.3, a `HEAD` response sent to an HTTP/1 client keeps the
upstream's `Content-Length`. With buffering enabled this also holds
when the value exceeds `max_response_buffer_bytes`.

With `max_response_buffer_bytes` above `0`, the Gateway buffers an upstream
response up to that size before sending it. A larger response (not for
`HEAD`) is an upstream failure and is answered as described above. The
seeded default is `0`, so that large responses such as downloads pass.
Response compression needs a value above `0`; this is a proxy-wide setting.
With `0`, responses are streamed, and a response that ends early is handled
as described in the next paragraph.

A buffered upstream response (`max_response_buffer_bytes` above `0`)
whose body ends before its declared `Content-Length`, or before the end
of a chunked body, is an upstream failure. A streamed one is aborted
(HTTP/1 closes the connection, HTTP/2 and HTTP/3 reset the stream) and,
like a response the client disconnects from, is not cached.

A request that tukuyomi cannot write for the upstream is never sent and
does not count against the upstream for passive health or the circuit
breaker. If the method, query, `Host` or trailer names from the client
are the cause, the answer is `400` without a retry. Otherwise it is one
of the three patterns above: check the route and upstream settings.

Routing model:

- `routes[]` is **first-match in ascending `priority` order**.
- Selection order:
  1. Explicit `routes[]`.
  2. The generated host fallback route derived from the DB `sites`
     domain.
  3. `default_route`.
- Host match: exact and `*.example.com`.
- Path match: `exact` / `prefix` / `regex`.
- `upstreams[]`: catalog of direct backend nodes not owned by
  Runtime Apps. Each row uses either a static `url` or a
  `discovery`. It is not an implicit fallback route.
- `backend_pools[]`: per-route balancing sets composed of named
  upstream members.
- `action.backend_pool`: the standard balancing route binding.
- `action.upstream`: a direct upstream name from `upstreams[]`. Server-generated
  Runtime App targets are not valid route targets here.
- `action.canary_upstream` and `action.canary_weight_percent`:
  route-level canary.
- `action.host_rewrite` / `action.path_rewrite.prefix` /
  `action.query_rewrite`: outbound rewriting.
- `action.request_headers` / `action.response_headers`: bounded
  header control.
- An `Accept-Encoding` that a route sets or removes in
  `request_headers` changes only the request to the upstream. From
  1.7.3, the Gateway compresses a response by the `Accept-Encoding` of
  the client's request. Before, it used the one sent to the upstream,
  so a route that set it made the Gateway compress for clients that did
  not accept compression, and a route that removed it stopped the
  compression. A response that the upstream compresses because of that
  header still reaches every client as it is.
- The Gateway does not compress a partial response (206): `Content-Range`
  counts the bytes of the response as the upstream sent it.
- `response_header_sanitize`: the final response-header safety gate.
- The structured editor surfaces the workflow in this order:
  1. `Upstreams`
  2. `Backend Pools`
  3. `Routes` / `Default route`
- Each row in `Upstreams` has a dedicated `Probe`.
- `Runtime Apps` exposes generated backends to the effective runtime.
- `Runtime Apps` does not rewrite the configured upstream URL.

### A.3.1 Proxy engine

```json
{ "proxy": { "engine": { "mode": "tukuyomi_proxy" } } }
```

- The supported engine is **only `tukuyomi_proxy`**. Restart-required.
- `tukuyomi_proxy` runs Tukuyomi's response bridge after WAF / routing
  selection.
- The legacy `net_http` bridge has been removed. Anything other than
  `tukuyomi_proxy` is rejected at config validation.
- HTTP/1.1 and explicit upstream HTTP/2 modes use the Tukuyomi native
  upstream transport. HTTPS `force_attempt` falls back to native
  HTTP/1.1 only when ALPN does not select `h2`.
- Upgrade / WebSocket handshakes are handled inside `tukuyomi_proxy`.
- Runtime visibility: `proxy_engine_mode` from `/tukuyomi-api/status`.

### A.3.2 WAF engine

```json
{ "waf": { "engine": { "mode": "coraza" } } }
```

- The only available engine in this build is **`coraza`**.
- `mod_security` is a known mode reserved for a future adapter; it
  fails closed when the adapter is not compiled in.
- Unknown modes are rejected at config validation.
- Runtime visibility: `waf_engine_mode` / `waf_engine_modes` from
  `/tukuyomi-api/status` and `Settings → Runtime Inventory`.
- The left navigation treats `Security > Coraza` as engine-specific
  and hides it when the active WAF engine is not Coraza.
  `Security > Request Controls` is Tukuyomi request policy and stays
  visible.

Request body inspection (since 1.6.0, applied after a restart):

```json
{ "waf": { "request_body": { "mode": "enforce", "inspect_limit_bytes": 16384, "oversize_action": "inspect_prefix" } } }
```

- `mode`: `enforce` (default) inspects and blocks, `detect` records
  body-caused blocks as `waf_block_dry_run` without stopping requests,
  `off` skips inspection of the body contents.
- From 1.7.3 the WAF sees `Transfer-Encoding: chunked` for HTTP/2 and
  HTTP/3 bodies without `Content-Length`. The Gateway finds out whether
  a body is present from its inspection or, when it does not inspect
  the body, by checking for the first byte. A `POST`, `PUT` or `PATCH`
  with a `Content-Type` is the exception: if inspection is off, skipped
  for the path by a bypass entry (`request_body: skip`) or unavailable
  for that type, the Gateway assumes a body without waiting for data.
- Form, multipart, JSON and XML bodies are inspected up to
  `inspect_limit_bytes` (1 KiB to 1 MiB); the rest streams through.
  `oversize_action: reject` answers `413` instead.
- `enforce` also answers `400` for unparseable bodies and for more than
  1000 arguments. From 1.7.6, each text and attribute value of an XML body
  counts as an argument. A multipart body that fits within
  `inspect_limit_bytes` also gets `400` for more than 100 files, or when
  applications can read it in different ways (such as a part with
  `filename*` but no `filename`). Set
  `SecArgumentsLimit` or `SecUploadFileLimit` in a base rule file to raise
  the limits.
- Rule IDs `1090200` to `1090299` are reserved for tukuyomi.
- Rules generated from OpenAPI descriptions in Center use `60000` to
  `69999` by default.

### A.3.3 Runtime backend operations

- PSGI app names, PHP-FPM `runtime_id` values and Supervisor worker
  generations are used as directory names, so each must be a single name:
  neither `.` nor `..`, and no `/` or `\`. Its directory must be a direct
  child of its root and cannot be a symbolic link. The Gateway refuses to
  start with a stored app name or `runtime_id` that breaks this rule.
- Device enrollment follows redirects only on the original scheme, host and
  port; any other redirect fails the enrollment. A health check follows
  the same redirects. For any other redirect it uses the backend's own
  3xx answer, which counts as healthy.
- The normalized `upstream_runtime` DB domain holds **opt-in runtime
  overrides per backend key** materialized from direct upstreams /
  DNS discovery. `data/conf/upstream-runtime.json` is seed / export
  for an empty DB.
- `Backends` lists direct upstream backend objects and offers the
  following runtime operations:
  - `enabled`
  - `draining`
  - `disabled`
  - Positive `weight_override`
- A backend without overrides behaves as configured in DB
  `proxy_rules`.
- Operable runtime targets are static direct upstreams and DNS
  discovery materialized targets.
- Runtime App generated targets are handled in `Runtime Apps`, not
  in `Backends`.
- Runtime App generated targets are **not operable** at runtime.
- Backends in `draining` / `disabled` / `unhealthy` are excluded
  from new target selection.
- Without `health_check_path`, a backend that passive health checks
  marked `unhealthy` is tried again with one request after a wait (see
  Chapter 5 §5.3.1).
- The `proxy_access` log records the selected backend (see Chapter
  5 §5.3.1).

For ordinary `http://` / `https://` upstream proxying, the following
headers are added automatically:

- `X-Forwarded-For`
- `X-Forwarded-Host`
- `X-Forwarded-Proto`

With `emit_upstream_name_request_header=true`:

- `X-Tukuyomi-Upstream-Name`

This is an internal observability header. The proxy strips any inbound
header of the same name first and re-emits only when the final target
is a configured named upstream from `Proxy Rules > Upstreams`, or a target
generated from a site's `default_upstream` (named `site:<site name>`). These
runtime-managed headers cannot be overridden from a route-level
`request_headers`.

### A.3.4 Minimal upstream / backend pool examples

```json
{
  "upstreams": [
    { "name": "primary", "url": "http://app.internal:8080", "weight": 1, "enabled": true }
  ],
  "load_balancing_strategy": "round_robin",
  "hash_policy": "cookie",
  "hash_key": "session",
  "expose_waf_debug_headers": false
}
```

A minimal route-scoped backend pool (same as Chapter 5 §5.1.4):

```json
{
  "upstreams": [
    { "name": "localhost1", "url": "http://127.0.0.1:8081", "weight": 1, "enabled": true },
    { "name": "localhost2", "url": "http://127.0.0.1:8082", "weight": 1, "enabled": true },
    { "name": "localhost3", "url": "http://127.0.0.1:9081", "weight": 1, "enabled": true },
    { "name": "localhost4", "url": "http://127.0.0.1:9082", "weight": 1, "enabled": true }
  ],
  "backend_pools": [
    { "name": "site-localhost", "strategy": "round_robin", "members": ["localhost1", "localhost2"] },
    { "name": "site-app",       "strategy": "round_robin", "members": ["localhost3", "localhost4"] }
  ],
  "routes": [
    { "name": "site-localhost", "priority": 10, "match": { "hosts": ["localhost"] }, "action": { "backend_pool": "site-localhost" } },
    { "name": "site-app",       "priority": 20, "match": { "hosts": ["app"] },       "action": { "backend_pool": "site-app" } }
  ]
}
```

### A.3.5 Dynamic DNS backend discovery

See Chapter 5 §5.5. `type=dns` resolves A / AAAA;
`type=dns_srv` resolves SRV. Refresh cadence is governed by
`refresh_interval_sec`. If the first lookup fails, there is no
last-good set and no target can be selected. If a later lookup fails, the
last-good set is retained.

### A.3.6 Backend pool sticky sessions

See Chapter 5 §5.6.
`backend_pools[].sticky_session.enabled=true` makes the proxy issue a
signed cookie. A tampered or expired cookie is ignored, and so is a
target that is unknown, disabled, draining or unhealthy. `same_site=none`
requires `secure=true`.

### A.3.7 Dry-run

In the admin UI, open the `User` screen and create a personal access token
with the default `Read only` scope. Keep it in the environment variable
`WAF_ADMIN_TOKEN`. To check a draft that is not saved yet, send it as `raw`
with a token that has the `Read and write` scope. The example sends the request
to a Gateway that listens on the default `:9090`.

```bash
curl -sS \
  -H "Authorization: Bearer ${WAF_ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -X POST \
  --data '{"host":"api.example.com","path":"/servicea/users"}' \
  http://127.0.0.1:9090/tukuyomi-api/proxy-rules/dry-run
```

Route-related logs:

- `proxy_route`
- `original_host` / `original_path` / `original_query`
- `rewritten_host` / `rewritten_path` / `rewritten_query`
- `selected_route`

`proxy_route` is emitted **after** route classification but
**before** WAF / final target selection, so it carries no
`selected_upstream` / `selected_upstream_url`. Post-selection logs do.

Request flow:

- Request metadata resolution
- Route classification and rewrite planning
- Country block / request-security plugins / rate limit / WAF
- Final target selection
- Proxy transport, or direct static / php-fpm serving

## A.4 Admin API

For schema details, see `docs/api/admin-openapi.yaml`. Major endpoint
groups:

| Group | Examples |
|---|---|
| Runtime status / metrics | `/status`, `/metrics` |
| Logs / evidence | `/logs/read`, `/logs/stats`, `/logs/security-audit*`, `/logs/download` |
| Rules / CRS | `/rules*`, `/crs-rule-sets*` |
| Policy files | `/bypass-rules*`, `/country-block-rules*`, `/rate-limit-rules*`, `/ip-reputation*`, `/notifications*`, `/bot-defense-rules*`, `/semantic-rules*` |
| FP Tuner | `/fp-tuner/propose`, `/fp-tuner/apply`, `/fp-tuner/exclusions` |
| Cache | `/cache-rules*`, `/cache-store*` |
| PHP / Runtime Apps / tasks | `/php-runtimes*`, `/runtime-apps*`, `/scheduled-tasks*` |
| Sites / proxy routing | `/sites*`, `/proxy-rules*` |
| GeoIP country update | `/request-country-mode`, `/request-country-db*`, `/request-country-update*` |

`GET /tukuyomi-api/status` shows:

- Listener / runtime disclosure
- TLS / HTTP/3 state
- Site runtime state
- Upstream HA / runtime state
- Request-security counters and a config snapshot

## A.5 Policy files and security controls

A policy is rejected when two keys under `hosts` name the same host after
normalization, such as `example.com` and `example.com.`, or keys that differ
only in letter case.

### A.5.1 WAF bypass / special rule

`paths.bypass_file` defaults to `conf/waf-bypass.json`.

```json
{
  "default": {
    "entries": [
      { "path": "/assets/" },
      { "path": "/about/user.php" }
    ]
  },
  "hosts": {
    "example.com": {
      "entries": [
        { "path": "/search", "extra_rule": "orders-preview.conf" }
      ]
    }
  }
}
```

- Managed `extra_rule` bodies are stored in **DB `waf_rule_assets`** as
  kind `bypass_extra_rule` and edited from
  `Rules > Advanced > Bypass snippets`. Importing WAF rule assets replaces
  them.
- There is **no** filesystem fallback at `conf/rules`.
- `extra_rule` is **not** mixed into the base WAF rule set at
  startup; it is loaded only when a bypass entry references its
  logical `extra_rule` name.
- Host scope precedence: exact `host:port` → bare `host` →
  `default`. **A host-specific scope replaces `default` rather than
  merging with it.**
- Since 1.6.0, `"request_body": "skip"` turns off body inspection for
  the path, and `"request_body_inspect_limit_bytes"` overrides the
  inspection limit (1 KiB to 1 MiB, not with `skip`). Entries with
  these options keep the WAF on; only entries with neither
  `extra_rule` nor body options are full bypasses.
- An entry applies to a request only when every reading of the request
  path matches it (A.5.14).

### A.5.2 Country block

`paths.country_block_file` defaults to `conf/country-block.json`.

- JSON fields are `default.blocked_countries` and optional
  `hosts.<host>.blocked_countries`.
- Values are ISO-3166 alpha-2 country codes plus `UNKNOWN`.
- A match returns `403` **before WAF**.
- Country resolution is the responsibility of
  `request_metadata_resolvers`.
- `header` mode: `X-Country-Code`, used only from a trusted proxy in
  `server.forwarded_client_ip` (A.5.13); other requests are
  `UNKNOWN`.
- `mmdb` mode: load a DB-managed country MMDB asset into the runtime.
- Host scope precedence: exact `host:port` → bare `host` →
  `default`.

### A.5.3 Rate limit

The in-memory state of rate limiting, quarantine, temporary IP blocks and
pending bot challenges holds at most 65,536 entries per table. The request
histories of semantic security and bot behavior, and the rate limit of the
admin API, hold at most 4,096. A new key replaces an expired entry first. If
the table is still full, the entry that would expire first is removed, so a
count or temporary block can end early. Rate limits keyed by a session or
JWT subject use a table of their own, so they never displace the counters of
IP addresses and countries.

Bot behavior checks count up to 4,096 distinct paths and 4,096 distinct
`User-Agent` values per IP address per window. A `path_fanout_threshold`
or `ua_churn_threshold` above that limit cannot be reached.

`paths.rate_limit_file` defaults to `conf/rate-limit.json`.

- JSON has `default_policy` and `rules`.
- `key_by`: `ip` / `country` / `ip_country` / `session` /
  `ip_session` / `jwt_sub` / `ip_jwt_sub`.
- A rule applies to a request when any reading of the request path
  matches it (A.5.14). For each reading, the first rule in order that
  matches is used.
- Adaptive throttling can use bot / semantic risk.
- Feedback can promote sustained abuse to **bot-defense quarantine**.

### A.5.4 IP reputation

`paths.ip_reputation_file` defaults to `conf/ip-reputation.json`.

- Supports local files and HTTP / HTTPS feeds.
- Keep each feed at or below **8 MiB**. The Gateway skips an oversized
  feed in full and uses the feeds it can read. If all feeds fail,
  `fail_open` determines how the Gateway handles requests.
- Refresh errors identify each feed by its position in `feed_urls`,
  starting at 1. They omit the URL and the HTTP response body.
- Inline allowlist takes precedence over feed-based blocks.
- Validating, reading or exporting the configuration does not fetch
  feeds. The Gateway fetches them when it applies the configuration
  (save or startup) and then refreshes them every
  `refresh_interval_sec`. Applying a new configuration stops the refresh
  of the previous one.
- Request-time security order: **`ip_reputation → bot_defense →
  semantic`**.

### A.5.5 WebSocket scope

- The HTTP upgrade handshake is inspected like a normal request.
- Frames after upgrade **pass through** — no WAF / body inspection.

### A.5.6 Admin surface hardening

- `admin.external_mode`: `deny_external` / `api_only_external` /
  `full_external`.
- Define trusted peers via `admin.trusted_cidrs`.
- `admin.trust_forwarded_for=true` only applies when the direct
  peer is trusted. `X-Forwarded-For` is then read from the right with
  `admin.trusted_cidrs` as the trusted proxies, as in A.5.13.
  `X-Real-IP` is not used, so the proxy must append to or overwrite
  `X-Forwarded-For`.
- By default, loopback and **all private addresses** are trusted, so
  every host and container of the same private network can open the
  admin UI. To narrow it, list only the addresses that operators use
  and keep loopback, for example
  `["127.0.0.1/32", "::1/128", "192.168.10.5/32"]`.
- Behind an HTTP proxy or load balancer with a private address, every
  request comes from that trusted address, and **clients on the
  internet can open the admin UI**. Set
  `admin.trust_forwarded_for=true` and check from outside that the UI
  answers `403`. Or do not forward the admin paths at the proxy, or
  move the admin UI to an unpublished port with `admin.listen_addr`.
- `admin.rate_limit` adds throttling specifically for the admin
  surface. Buckets are keyed by the connecting address only (the client
  address when PROXY protocol is enabled), so clients behind one HTTP
  proxy, and API tokens used from one address, share a bucket. It is
  disabled by default; the MFA attempt limits do not depend on it.

### A.5.7 Observability

- `/metrics` exposes counters for TLS / upstream HA / rate limit /
  semantic / request-security.
- WAF / access events are **DB-backed**. The security audit remains
  on a separate file / evidence stream; file rotation settings apply
  to file-backed audit / legacy log streams.
- Logs and events show the names of query parameters and `[redacted]` in place of
  their values (`original_query`, `rewritten_query`, the `[WAF] Blocked` line).
  `observability.request_log.query_values=true` keeps the values, except those that
  a query rewrite of the route adds. The text that a
  WAF rule matched (`matched_value`) stays by default, because the false positive
  tuning needs it, and can hold a password or a token that a client sent;
  `observability.request_log.matched_values=false` replaces it too. Both are under
  **Settings > Observability** and apply to new entries after a restart. The
  security audit has its own settings.
- The user information and the query of `selected_upstream_url` are `[redacted]`,
  also in lines stored by earlier versions.
- Optional OTLP tracing under `observability.tracing`.
- The server span records `101` for a successful Upgrade. If the proxy
  takes over the connection but cannot send the response, the span omits
  the status code.

### A.5.8 Notifications

`paths.notification_file` defaults to `conf/notifications.json`.

- Notifications are about **aggregate state transitions**, not
  per-request events.
- `webhook` and `email` are supported.
- Webhook redirects must keep the original scheme, host and port.
  Otherwise delivery fails.
- Set the email subject prefix (`subject_prefix`) on one line. Line breaks
  cause both configuration validation and mail delivery to fail.
- `GET /notifications` and the admin UI show `[redacted]` for the webhook URL,
  the header values and the SMTP user name and password. Saving `[redacted]`
  keeps the stored value of the sink with the same `name`; without a stored
  value, saving fails and names the field.
- Test notifications via `/notifications/test`.
- Sink / runtime status via `/notifications/status`.

### A.5.9 Bot defense

`paths.bot_defense_file` defaults to `conf/bot-defense.json`.

The API and the admin UI show `challenge_secret` as `[redacted]`. Saving
`[redacted]` keeps the stored secret.

Major features:

- Suspicious-UA challenge
- Behavioral detection
- Browser / device telemetry cookies
- First-request header signals
- TLS fingerprint heuristic for direct HTTPS
- Repeated-strike quarantine
- Path-aware overrides
- Global / per-flow `dry_run`

The challenge, the signal checks and the behavior counting apply to
`GET` requests only. A quarantine rejects a client with
`quarantine.status_code` for every method. Before 1.7.3, a quarantined
client could still send `POST`, `PUT`, `DELETE` and other requests that
are not `GET`. `path_prefixes`, `exempt_cidrs` and `dry_run` limit the
quarantine in the same way for every method.

A request is in the scope of `path_prefixes` when any reading of its
path is under one of the prefixes (A.5.14). When the readings of a path
lead to different path-aware overrides (`path_policies`), the stricter
value of every setting applies.

### A.5.10 Semantic security

`paths.semantic_file` defaults to `conf/semantic.json`.

- Enforcement stages: `off` / `log_only` / `challenge` / `block`.
- A request skips scoring only when every reading of its path is under
  one of the `exempt_path_prefixes` (A.5.14).
- Request scoring with temporal signals.
- The `semantic_anomaly` log includes `reason_list` and
  `score_breakdown`.

### A.5.11 Security audit trail

`security_audit` adds a **request-level signed audit trail**.

- Decision-chain JSON: `paths.security_audit_file`.
- Encrypted evidence blob: `paths.security_audit_blob_dir`.
- Body retention is **opt-in and bounded**.
- Verify integrity via `/logs/security-audit/verify`.

### A.5.12 Rules / CRS editing

- `/rules` shows Coraza CRS assets and base WAF rule assets in
  runtime order.
- The active DB-backed base rule asset is editable.
- Base WAF rule assets can be disabled. A disabled asset stays
  editable but drops out of the live WAF load set.
- Toggle DB-backed CRS assets named like
  `rules/crs/rules/*.conf`.
- A successful save triggers a WAF hot reload. A reload failure
  triggers an **auto rollback**.

### A.5.13 Client address behind proxies

`server.forwarded_client_ip` decides the client address that rate
limits, IP reputation, bot defense, semantic checks, the `client_ip`
hash policy, logs and country lookup see.

- **Off by default.** The client address is the connection source, or
  the PROXY protocol source with `server.proxy_protocol`. Client-sent
  `X-Forwarded-For`, `X-Real-IP` and `X-Country-Code` are ignored. When
  `X-Forwarded-For` or `X-Real-IP` arrives, a warning is logged at most once
  a minute (not for `X-Country-Code`).
- **Behind an HTTP load balancer** that does not send PROXY protocol,
  set `enabled: true` and list the proxy addresses in `trusted_cidrs`.
  Otherwise every client has the proxy's address: rate limits are
  shared by everyone, and bot defense exempts a private proxy address.
- Only connections from `trusted_cidrs` are read, and only the one
  `header` chosen (`X-Forwarded-For` by default, or `X-Real-IP`).
  `X-Forwarded-For` is read from the right: trusted entries are
  skipped and the first other entry is the client. A missing header, or a
  non-IP entry reached before the client is found when reading from the
  right, gives the proxy's address. If every entry is a trusted address, the leftmost one is used. At
  most the 32 rightmost entries are read. `X-Real-IP` is read only when it
  is a single line.
- The trusted proxy must append the client to `X-Forwarded-For` or
  overwrite it (overwrite `X-Real-IP` when that is selected). A proxy
  that passes the client's header through lets clients choose their
  address.
- `X-Country-Code` is used only from trusted proxies, so the proxy must
  set or overwrite it.
- Route `access.*` CIDRs keep using the connection source.
- A listener setting: **restart required**.

### A.5.14 How request paths are matched

From 1.7.3, the policy files that name a path read the path of a request in
two ways, and in a third way when an escape is written twice:

- **As received.** Every `%XX` escape is decoded once and nothing else
  changes: `/a%2Fb` is `/a/b`, `//a` stays `//a`, and `/a/../b` stays
  `/a/../b`.
- **Normalized.** In addition, `\` and `%5C` are read as `/`,
  `;parameters` are removed from every segment, repeated slashes are
  merged, and `.` and `..` segments are resolved (RFC 3986 section 5.2.4).
  `/a/..%2Fb;x=1//c` is `/b/c`. A trailing slash stays.
- **Decoded again.** Only when an escape is written twice (`%252e`): the
  normalized reading of the path with those escapes decoded as well, which
  is what an application that decodes the path again reads.
  `/a/%252e%252e/b` is `/b`.

In the first two readings an escape is decoded once: `%252e` is the text
`%2e`, not a dot.

Which readings must match depends on what the rule does:

| Rule | Applies to a request when |
| --- | --- |
| Rate limit rule (`exact`, `prefix`, `regex`) | any reading matches; when the readings lead to different rules, the request counts in each of them |
| Bot defense scope (`path_prefixes`) | any reading is under a prefix |
| Bot defense `path_policies` | each reading selects a policy; when they differ, the stricter value of every setting applies |
| WAF bypass entry (full bypass, `extra_rule`, `request_body`) | every reading matches |
| Semantic `exempt_path_prefixes` | every reading is under a prefix |
| Route (`match.path`), from 1.7.5 | any reading matches; the first such route in `priority` order is selected |
| Route `access`, from 1.7.5 | for each reading, the route that this reading selects must allow the client |
| Cache rule, from 1.7.5 | a response is stored when every reading selects the same `ALLOW` rule; a `DENY` rule for any reading prevents it |
| Runtime App access rule, from 1.7.5 | each reading selects its first matching rule; one that refuses is enough |

A rule that restricts a request thus also applies to the other spellings of
its path, and an exemption holds only for a path that every reading puts
inside it. `/static/a%2Fb` and `/static//a` are inside a `/static/` entry in
every reading and stay exempt; `/static/..%2Fadmin` is not.

The match types keep their meaning: an entry that ends in `/` is a prefix,
other entries name one path (a bypass entry also accepts repeated
slashes and one trailing slash on the request), and paths are compared
case-sensitively. The `%XX` escapes in a bypass entry are decoded once, when it is
loaded, so `/a%2Fb/` and `/a/b/` are one entry. Before 1.7.5, route
matching, route `access`, cache rules and the access rules of Runtime Apps
read only the path as received.

From 1.7.5, a trailing slash makes no difference for an `exact` rate limit
rule, an `exact` `DENY` cache rule and the `access` of an `exact` route: a
rule for `/login` also covers `/login/`. The route itself is still selected
for its exact path only.

From 1.7.5, the Gateway answers `400` when no reading of a path is safe to
forward:

| `reason` | Path |
| --- | --- |
| `dot_segment` | a `.` or `..` segment, also when it is escaped (`%2e%2e`), escaped twice (`%252e%252e`) or followed by parameters (`..;x`) |
| `control_character` | an escaped control character, such as `%00` or `%0a` |
| `asterisk_target` | the request target `*` with a method other than `OPTIONS` |
| `route_prefix` | a route with `path_rewrite` whose prefix is not separated by `/` in the received path, such as `/a%2Fb` for the prefix `/a` |

The WAF decides first, so an attack that its rules know keeps its status and
its `waf_block` event. A refusal is recorded as `proxy_request_path_block`
with the `reason`, and the Status page counts it under Route Access.
Browsers and common HTTP libraries resolve dot segments before they send a
request.

## A.6 Logs and cache

### A.6.1 Log retrieval

```bash
curl -s -H "Authorization: Bearer <your-personal-access-token>" \
     "http://<host>/tukuyomi-api/logs/read?tail=100&country=JP" | jq .
```

### A.6.2 Cache feature

Cache rules and internal cache store settings are **versioned per DB
table**. `data/conf/cache-rules.json` remains seed / import material
for an empty DB. Internal cache store settings are seeded from DB
defaults when the normalized rows are missing;
`data/conf/cache-store.json` is meaningful only on the explicit no-DB
fallback path.

Example:

```json
{
  "default": {
    "rules": [
      {
        "kind": "ALLOW",
        "match": { "type": "prefix", "value": "/_next/static/chunks/" },
        "methods": ["GET", "HEAD"],
        "ttl": 600,
        "vary": ["Accept-Encoding"]
      },
      {
        "kind": "DENY",
        "match": { "type": "prefix", "value": "/tukuyomi-api/" }
      }
    ]
  },
  "hosts": {
    "admin.example.com": {
      "rules": [
        {
          "kind": "DENY",
          "match": { "type": "prefix", "value": "/" },
          "methods": ["GET", "HEAD"],
          "ttl": 600
        }
      ]
    }
  }
}
```

Behavior:

- A per-host cache scope **does not merge with the default scope**;
  on a match it **replaces** it.
- A matched response can be stored in the internal file-backed cache.
- The Gateway streams cached responses from disk. Transfers in progress
  continue after you clear the cache.
- Enable `memory_enabled` to also keep responses whose bodies fit within
  `memory_max_bytes` in the L1 memory cache.
- A response remains eligible for caching if the client disconnects just
  after the Gateway sends all `Content-Length` bytes without a transfer
  error.
- `POST /tukuyomi-api/cache-store/clear` clears everything
  immediately.
- Validating the cache store settings does not create `store_dir`. The
  Gateway creates it when it applies enabled settings, and rejects the
  settings if it cannot.
- Only `GET` and `HEAD` requests without a body can use the cache.
- The Gateway bypasses the cache if any `Cookie` or `Authorization` field
  remains after it removes its own admin cookies. Responses with
  `Set-Cookie` are never stored.
- The matching rule's `ttl` applies even if the upstream sends
  `Cache-Control: no-cache` or `max-age=0`. The Gateway respects
  `no-store` and `private`.
- Clients receive the full response even if the body exceeds the
  cache's `max_bytes`. The Gateway then stops copying the body and
  removes the temporary file.
- From 1.7.3, the Gateway removes only the files it wrote from
  `store_dir`: names of 64 hexadecimal digits ending in `.json` or
  `.body`, and its temporary files. Before, applying the settings also
  removed other `.json` files that it could not read as cache entries.
- From 1.7.3, `max_bytes` also counts the key and headers of each
  stored response and 4 KiB for each entry, which stands for its two
  files and its record in memory. A response without a body, such as
  `204`, `302`, `404` or a `HEAD` response, counts too, and a
  `max_bytes` below that size stores nothing. `cache_size_bytes` in the
  status includes the same amounts. At the first start after the
  upgrade, a cache that now exceeds `max_bytes` loses its least recently
  used entries.
- From 1.7.3, a stored response is returned only to requests that match
  the upstream's `Vary` header. List a header in the rule's `vary` to
  keep one response per value. Otherwise only one is kept per cache key.
- If the Gateway changes a request header named in `Vary` before
  forwarding it, it skips storing the response. `X-Forwarded-Proto` and
  `X-Forwarded-Host` do not prevent storing, because the scheme and host
  are part of the cache key.
- From 1.7.3, requests with `Range` go to the upstream, and HTTP and
  HTTPS responses are stored separately.

Diagnostic headers:

- `X-Tukuyomi-Cacheable: 1`
- `X-Accel-Expires: <seconds>`
- `X-Tukuyomi-Cache: MISS|HIT`
