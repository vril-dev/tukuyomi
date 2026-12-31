# Operator Reference

This document holds the detailed operator-facing reference that previously
lived inline in `README.md`.

## Runtime Configuration

Use `.env` only for Docker/runtime wiring. `data/conf/config.json` is the DB
connection bootstrap; after DB opens, application, proxy, runtime, and policy
behavior are loaded from normalized DB tables.

### Docker / Local MySQL (Optional)

| Variable | Example | Description |
| --- | --- | --- |
| `MYSQL_PORT` | `13306` | Host port mapped to the local MySQL container `3306` when profile `mysql` is enabled. |
| `MYSQL_DATABASE` | `tukuyomi` | Initial database name created in the local MySQL container. |
| `MYSQL_USER` | `tukuyomi` | Application user created in the local MySQL container. |
| `MYSQL_PASSWORD` | `tukuyomi` | Password for `MYSQL_USER`. |
| `MYSQL_ROOT_PASSWORD` | `tukuyomi-root` | Root password for the local MySQL container. |
| `MYSQL_TZ` | `UTC` | Container timezone. |

### `data/conf/config.json` / DB `app_config`

`data/conf/config.json` must provide `storage.db_driver`, `storage.db_path`, and
`storage.db_dsn` before DB can be opened. The rest of the product-wide config is
stored in DB `app_config` after bootstrap/import.

Main blocks:

| Block | Purpose |
| --- | --- |
| `server` | Listener address, timeouts, backpressure, TLS, inbound HTTP/2, HTTP/3, public/admin split listener behavior |
| `runtime` | Go runtime caps such as `gomaxprocs` and `memory_limit_mb` |
| `admin` | UI/API paths, session behavior, external exposure policy, trusted CIDRs, admin rate limit |
| `paths` | File locations for rules, bypass, country, rate, bot, semantic, CRS, sites, scheduled tasks, and artifacts |
| `proxy` | Rollback history limits and process-wide proxy engine behavior |
| `crs` | CRS enable flag |
| `storage` | DB-only runtime store (`sqlite`, `mysql`, `pgsql`), retention, sync interval, log file rotation limits |
| `fp_tuner` | AI that judges a block (OpenAI, Claude or your own provider), approval, timeout, audit controls, and block records for Center |
| `request_metadata` | Metadata resolution source such as `header` or `mmdb` for country resolution |
| `observability` | OTLP tracing configuration |

Container startup usually needs only:

| Variable | Example | Description |
| --- | --- | --- |
| `WAF_CONFIG_FILE` | `conf/config.json` | Startup config path. |
| `WAF_LISTEN_PORT` | `9090` | Compose helper/healthcheck port. Keep aligned with `server.listen_addr`. |

### Inbound Timeout Boundary

- The public HTTP/1.1 data-plane listener is served by Tukuyomi's native
  HTTP/1.1 server. The admin listener, HTTP redirect listener, and HTTP/3
  helper remain separate control/edge helpers.
- `server.read_header_timeout_sec` applies only to the request line and headers.
- `server.read_timeout_sec` limits the time to read the request line, headers and body. On HTTP/3, from 1.7.3, the limit applies to each request body separately and starts after the headers arrive.
- `server.write_timeout_sec` bounds the time of a whole response. The default is 0
  (no limit). When you set it, it also ends long downloads and event streams.
- `server.send_timeout_sec` closes a response when the client accepts no data for
  this long (default 60, at most 3600; `0` means the default). Every write that
  makes progress starts it again, so long downloads and event streams are not
  limited, and a pause of the upstream does not count. It covers HTTP/1.1,
  WebSocket and other upgraded connections, HTTP/2 and HTTP/3 streams, the admin
  listener and the Center. Before 1.8.0, a client that stopped reading could
  hold its upstream connection without limit.
- `server.idle_timeout_sec` bounds keep-alive idle time between requests.
- `server.graceful_shutdown_timeout_sec` bounds deploy/reload drain time before force-closing live connections.
- During shutdown, the Gateway sends GOAWAY on public HTTP/2 connections and waits for active streams up to the shutdown timeout.
- `server.max_header_bytes` bounds the request line and headers together
  (default 64 KiB, kept between 1 KiB and 16 MiB). The WAF inspects all of it: a
  query of 1 MiB took it about 5 seconds of CPU time in a test, one of 64 KiB about
  0.3 seconds. The default was 1 MiB before 1.8.0, and settings saved by an
  earlier version keep that value: lower it in the settings. A warning in the
  startup log names a larger value. Over HTTP/1, a request line
  that alone is over the bound gets `414 URI Too Long`, a longer header block
  gets `431 Request Header Fields Too Large`, and the connection is closed.
  HTTP/2 and HTTP/3 use it as the header list limit.
- `server.max_header_count` bounds the number of header fields in one public
  request (default 100, at most 32767; `0` means the default). A request with
  more fields gets `431 Request Header Fields Too Large` before the
  `max_concurrent_*` caps and WAF inspection. Each rejection increments
  `tukuyomi_proxy_request_header_limit_rejected_total`, and a
  `[PROXY][HEADER_LIMIT][WARN]` line is logged at most once a minute with the
  connecting address (behind a CDN or proxy, its address). Raise the limit when
  a CDN or proxy in front adds many headers. Cookies that HTTP/2 and HTTP/3
  clients split into several fields count as one. Over HTTP/1 the server
  counts the fields while it reads the request and stops reading at the limit;
  it answers a plain-text 431 and closes the connection. This also applies to
  admin paths and `/healthz` on a shared listener, because the client chooses
  the request path. The first `Host` line and the first `Transfer-Encoding`
  line are not counted; every other line is, including repeated `Host` and
  `Content-Length` lines. HTTP/2 and HTTP/3 requests are counted after they are
  decoded, and there admin paths and `/healthz` on a shared listener are not
  counted. Changing it requires a restart.
- The native HTTP/1 server returns `400 Bad Request` and closes the connection
  if a request header name is invalid.
- The native HTTP/1 server trims only spaces and tabs from both ends of each
  request header value. If the value contains a bare CR, the server returns
  `400 Bad Request` and closes the connection.
- `server.max_cookie_bytes` bounds the total size of the `Cookie` header values
  in one public request (default 16384, at most 16 MiB), and
  `server.max_cookie_pairs` bounds the number of cookies, counted as
  `;`-separated parts that are not just spaces (default 200, at most 32767).
  Several `Cookie` lines are added together, and `0` means the default. A
  request over either bound gets `431 Request Header Fields Too Large` before
  the `max_concurrent_*` caps and WAF inspection, also on routes that do not
  use the WAF. The WAF inspects every cookie name and value, so a cookie header
  costs it far more per byte than other headers; without these bounds one
  request could use many seconds of CPU time and gigabytes of memory. Each
  rejection increments `tukuyomi_proxy_request_cookie_limit_rejected_total`,
  and a `[PROXY][COOKIE_LIMIT][WARN]` line naming the exceeded setting is
  logged at most once a minute with the connecting address. Admin paths and
  `/healthz` on a shared listener are not checked. Raise them only for
  applications that need larger cookies.
  Changing them requires a restart.
- The request `Host` (`:authority` on HTTP/2 and HTTP/3) has a fixed limit of
  **261 bytes**, including the port. In a route's `match.hosts`, use the
  ASCII `xn--` form for each non-ASCII label in an internationalized
  domain name. The proxy rejects raw UTF-8 names and any `Host` containing `%`.
  - The native HTTP/1 server checks the length and characters on every
    path, including admin paths and `/healthz` on a shared listener. It
    returns a plain-text `400 Bad Request` and closes the connection on
    rejection. HTTP/1.0 requests can still omit `Host`.
  - The HTTP/2 library resets the stream when it detects invalid characters
    in `:authority`. `tukuyomi_native_http1_parse_errors_total` counts HTTP/1
    host rejections and HTTP/2 resets for characters such as spaces and tabs.
    The library rejects NUL, CR, LF, VT and DEL before checking `:authority`,
    so those resets do not increment the counter. This counter covers only
    the first active public listener, excluding redirect listeners.
  - On HTTP/2 and HTTP/3, the proxy returns a JSON `400 Bad Request` if
    the host exceeds the limit or contains `%`. Each rejection increments
    `tukuyomi_proxy_request_host_rejected_total`. Like the HTTP/2 library,
    the HTTP/3 library resets the stream when it detects invalid characters
    in `:authority`, before the proxy sees the request.
    The proxy skips the host check on admin paths and `/healthz` on
    shared HTTP/2 and HTTP/3 listeners.
  - The HTTP redirect listener checks the characters and length of `Host`
    before handling a redirect or an HTTP-01 challenge. If either check
    fails, it returns `400` without logging the rejection. It has no
    rejection counter. `OPTIONS *` skips this check because `net/http`
    answers it before calling the listener's handler.
- The `Content-Type` values of a proxied request have a fixed limit of
  **4,096 bytes in total** across all lines. Exceeding it returns a JSON
  `431 Request Header Fields Too Large` and increments
  `tukuyomi_proxy_request_content_type_limit_rejected_total`. This check
  also applies to routes that bypass the WAF. It does not apply to admin
  paths, `/healthz`, redirects or requests handled by ACME.
- The proxy checks both limits before the `max_concurrent_*` caps and WAF
  inspection. It logs `[PROXY][HOST][WARN]` and
  `[PROXY][CONTENT_TYPE_LIMIT][WARN]` at most once a minute each, with
  the connecting address and without the header values.
  `[PROXY][HOST][WARN]` appears only when the proxy rejects an HTTP/2 or
  HTTP/3 request, not for HTTP/1 parse errors or stream resets.
- TLS public listeners advertise HTTP/1.1 by default. When
  `server.http2.enabled=true`, HTTPS public listeners advertise `h2` and
  `http/1.1` through ALPN; HTTP/1.1 remains available for clients and WebSocket
  upgrade paths that use it. HTTP/3 is still handled by the dedicated HTTP/3
  listener when enabled.

### Overload Backpressure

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

- `max_concurrent_requests` is the process-wide cap.
- `max_concurrent_proxy_requests` is the data-plane cap.
- Queueing is active only when the matching `max_concurrent_*` value is greater than `0`.
- Successful queued responses add:
  - `X-Tukuyomi-Overload-Queued: true`
  - `X-Tukuyomi-Overload-Queue-Wait-Ms`
- Rejected overload responses return `503` with queue-related reason fields.

### Optional Built-in TLS Termination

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
    "key_file": "/etc/tukuyomi/tls/privkey.pem",
    "min_version": "tls1.2",
    "redirect_http": true,
    "http_redirect_addr": ":9080"
  }
}
```

Notes:

- `server.tls.enabled=false` is the default.
- `server.http2.enabled=true` requires built-in TLS and controls only
  client-to-Gateway HTTPS ALPN. It does not change Gateway-to-upstream
  transport; use Proxy Rules upstream HTTP/2 settings for that.
- `server.http3.enabled=true` requires built-in TLS termination.
- HTTP/3 uses the same numeric port as `server.listen_addr`, but over UDP.
- In the legacy single-listener shape, `server.tls.redirect_http=true` starts a second plain HTTP listener that redirects to HTTPS.
- HTTPS redirects keep the brackets around IPv6 addresses in `Location` and omit the port when the target port is 443.
- ACME auto TLS is selected from the TLS screen with binding `mode=acme`; ACME account keys, challenge tokens, and certificate cache are stored below the `acme/` namespace in `persistent_storage`.
- Sites are routing objects. `default_upstream` is required because a Site creates a generated host fallback route and upstream.
- TLS bindings are independent Host/SNI certificate objects. They can protect hosts routed by Sites, Proxy Rules, Runtime Apps, or any other route source.
- TLS-managed ACME supports DNS hostnames only. IP address certificates are intentionally outside this flow; use a DNS name or a manually managed certificate if an IP endpoint is unavoidable.
- ACME HTTP-01 requires port 80 to reach a Gateway HTTP listener. Select Let's Encrypt `staging` or `production` from the TLS screen.
- For HTTP-01 challenges, both the public HTTP listener and the redirect listener match `Host` against the TLS binding without regard to case, the port or a trailing dot.
- For direct-host rollout, use explicit `server.public_listeners` rows when adding `:443` so the existing setup port can stay online during validation. After HTTPS is verified, express port-80 HTTPS redirect as an HTTP listener row with `http_behavior=redirect`; do not combine it with legacy `server.tls.redirect_http`.
- `paths.site_config_file` defaults to `conf/sites.json`; in DB-backed runtime this is the empty-DB seed/export path, not the live source of truth.
- `paths.tls_binding_config_file` defaults to `conf/tls-bindings.json`; in DB-backed runtime this is also a seed/export path.

### Persistent File Storage

`persistent_storage` places runtime artifacts that must remain durable as bytes
instead of DB rows, starting with the ACME cache.

```json
{
  "persistent_storage": {
    "backend": "local",
    "local": {
      "base_dir": "data/persistent"
    }
  }
}
```

- `local` is for single-node installs or an operator-provided shared mount.
- S3 config contains only non-secret placement fields such as bucket, region, endpoint, and prefix. Use `force_path_style=true` for S3-compatible endpoints such as MinIO.
- API keys, secret keys, client secrets, tokens, and connection strings are not stored in JSON or DB app config. Pass S3 credentials as environment variables. Credentials from an instance profile, a task role, managed identity, Workload Identity or ADC are not supported.
- The S3 backend reads `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optional `AWS_SESSION_TOKEN`, and `AWS_REGION` / `AWS_DEFAULT_REGION` from runtime env.
- Azure Blob Storage and Google Cloud Storage still fail closed until provider adapters are implemented. They do not silently fall back to local disk.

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

The MinIO integration test is skipped in normal regression. To run it, create a
bucket and set `TUKUYOMI_MINIO_S3_ENDPOINT`, `TUKUYOMI_MINIO_S3_BUCKET`,
`AWS_ACCESS_KEY_ID`, and `AWS_SECRET_ACCESS_KEY`.

TLS certificate selection happens during the TLS handshake, before host/path
routing runs.

### Admin Surface Basics

- Keep a dedicated `admin.session_secret` server-side.
- CLI and automation use per-user personal access tokens.
- The embedded Gateway and Center admin UIs use username/password login and DB-backed session cookies.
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
- A user has the role `owner`, `operator` or `viewer`, which is set in the
  `role` field of the seed. A `viewer` can read everything in the admin UI and
  API, change the own password, manage the own two-step verification and revoke
  the own API tokens; every other change returns `403`, also with a token. An
  `operator` has the same rights as an `owner`.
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
  Other addresses are not affected. The counts are in memory, so a restart
  clears them. Behind an HTTP proxy, set `admin.trust_forwarded_for=true`:
  otherwise all clients share the address of the proxy, and anyone who reaches
  the sign-in can lock a user name for all of them.
- With `admin.read_only=true`, Center rejects every admin API request that is not
  a read with `403` and `read_only: true`: approving or rejecting enrollments,
  revoking devices, enrollment tokens, assignments of rules, runtimes and app
  deployments, Remote SSH sessions, account and token changes. Signing in and
  out and checking proxy rules still work.
- Sign-in and MFA bodies are read up to 8 KiB. Passwords are checked with argon2id, which uses 64 MiB and about a tenth of a second of a CPU core per check, so at most 2 sign-in checks run at once and up to 8 more wait for at most 5 seconds; the rest get `503` with `scope=admin_login`. Password checks of signed-in users (account and password changes, API token creation, MFA setup, disable and recovery-code regeneration) have their own limit with the same values (`scope=admin_password_check`). Rejections increment `tukuyomi_admin_password_check_rejected_total`, and a `[ADMIN][PASSWORD_CHECK][WARN]` line is logged at most once a minute. During a sign-in flood, operators inside `admin.trusted_cidrs` cannot sign in either; existing sessions and API tokens keep working. Throttle sign-ins with `admin.rate_limit` or a proxy in front. Unknown and disabled users take the same password check, so the answer time does not show which user names exist.
- Operators can enable local TOTP two-step verification from each admin UI's **User > Two-step verification** section.
  The QR code is generated in the browser from an `otpauth://` URI; no external MFA service is contacted.
- Save recovery codes when they are shown. Once two-step verification is enabled, password login creates only a short-lived MFA challenge, and the browser session cookie is issued after a valid authenticator code or unused recovery code.
- One MFA challenge accepts at most 5 code checks; after that, sign in with the password again.
  After 10 consecutive wrong authenticator codes for one user, counted across challenges and the code checks for disabling MFA or regenerating recovery codes, authenticator codes are refused for 15 minutes with `429` and `Retry-After`, and one `mfa_locked` row is written to `admin_auth_audit`.
  Unused recovery codes are still accepted during the lock, and a successful code resets the count.
  The limits are kept in the database and apply whether or not `admin.rate_limit` is enabled.
- Anyone who knows the password can trigger the lock. Treat an `mfa_locked` row as a sign that someone else knows the password, and change it.
- If the authenticator app and all recovery codes are lost, shell access can disable MFA for one user:
  `WAF_CONFIG_FILE=conf/config.json ./bin/tukuyomi admin-mfa disable --username admin --reason "lost authenticator"`.
  For Center, select the Center bootstrap config, for example `conf/config.center.json`.
  The command writes an `admin_auth_audit` row and does not change the password.
- `Settings` is `Save config only`: listener/runtime/storage changes need restart.

### Host Network Hardening (L3/L4 Basics)

`tukuyomi` is an L7 gateway. It does not replace upstream DDoS
protection.

`/etc/sysctl.d/99-tukuyomi-network-hardening.conf`

```conf
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 4096
net.core.somaxconn = 4096

net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0

# Assumes symmetric routing. Consider 2 for asymmetric routing, multi-NIC, or tunnel setups.
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
```

Apply with:

```bash
sudo sysctl --system
```

## Admin Dashboard

Admin UI is served by the Go binary at `/tukuyomi-ui`.

Main screens:

| Path | Purpose |
| --- | --- |
| `/status` | Runtime status, config snapshot, listener topology, health/runtime disclosure |
| `/logs` | WAF/security logs and detail lookups |
| `/rules` | Runtime WAF rule order, base rule editing, and CRS toggles |
| `/bypass` / `/country-block` / `/rate-limit` | DB-synced policy editing |
| `/ip-reputation` / `/bot-defense` / `/semantic` | Request-time security controls |
| `/notifications` | Aggregate alerting config and runtime status |
| `/cache` | Cache rules and internal cache store controls |
| `/proxy-rules` | Structured direct upstream/backend-pool/route editor for traffic not owned by Runtime Apps, with validate/probe/dry-run/apply/rollback |
| `/backends` | Direct upstream backend inventory. Direct named upstreams support runtime enable/drain/disable and weight override; Runtime App-generated targets stay on the Runtime Apps surface |
| `/sites` | Hostname ownership and generated fallback routing with a required default upstream |
| `GET /sites/audit` | Read site changes and rollbacks, newest first. Each entry shows the actor, settings (excluding TLS) and ETags before and after the change, and the version restored on rollback. Set `limit` to 1–100 entries (default 20). API only. |
| `/tls` | Host/SNI TLS bindings, ACME certificate mode, and certificate files independent of routing |
| `/options` | Runtime inventory, optional artifacts, GeoIP/Country DB management |
| `/runtime-apps` | Static / `php-fpm` / `psgi` application listener, docroot, runtime, and generated-backend ownership |
| `/scheduled-tasks` | Command-based cron task definitions and run status |
| `/settings` | Product-wide DB `app_config` editor for restart-required settings |

UI samples live under `docs/images/ui-samples/`.

### Startup

First set `admin.session_secret` in `data/conf/config.json` to a random string of 16 characters or more. The repository does not ship this value, and the server does not start without it (`make install` generates it for you).

```bash
make env-init
make db-migrate
make crs-install
make db-import
make compose-up
```

Open the embedded admin UI at `http://localhost:${CORAZA_PORT:-9090}/tukuyomi-ui`. In an empty DB, `make db-import` creates the administrator `admin` with a random password and prints it once. To choose the password yourself, run it as `WAF_ADMIN_PASSWORD=<password> make db-import`.

`make crs-install` stages the default OWASP CRS version and imports it into DB `waf_rule_assets`. Each import replaces all WAF rule assets, including rules edited in the UI; see [Updating the OWASP CRS](../build/binary-deployment.md#updating-the-owasp-crs) for choosing another version and for updating an existing installation.

### Common Make Targets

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

### Related Guides

- binary deployment: [../build/binary-deployment.md](../build/binary-deployment.md)
- container deployment: [../build/container-deployment.md](../build/container-deployment.md)
- request-time security plugins: [request_security_plugins.md](request_security_plugins.md)
- regression matrix: [../operations/regression-matrix.md](../operations/regression-matrix.md)
- benchmark baseline: [../operations/benchmark-baseline.md](../operations/benchmark-baseline.md)
- upstream HTTP/2: [../operations/upstream-http2.md](../operations/upstream-http2.md)
- HTTP/3 public-entry smoke: [../operations/http3-public-entry-smoke.md](../operations/http3-public-entry-smoke.md)
- WAF tuning: [../operations/waf-tuning.md](../operations/waf-tuning.md)
- FP Tuner API contract: [../operations/fp-tuner-api.md](../operations/fp-tuner-api.md)
- PHP runtime / Runtime Apps: [../operations/php-fpm-vhosts.md](../operations/php-fpm-vhosts.md)
- scheduled tasks: [../operations/php-scheduled-tasks.md](../operations/php-scheduled-tasks.md)
- DB operations: [../operations/db-ops.md](../operations/db-ops.md)

## Proxy Routing and Transport

Upstream failure response behavior:

- If `error_html_file` and `error_redirect_url` are both unset, the proxy returns the default `502 Bad Gateway`.
- If `error_html_file` is set, HTML-capable clients receive that page and other clients receive plain text `503`.
- If `error_redirect_url` is set, `GET` / `HEAD` requests are redirected there. Other methods receive the built-in HTML `503` page if the client accepts HTML, and a plain-text `503` otherwise.
- `error_html_file` must name a regular file of at most 1 MiB whose name ends in `.html` or `.htm` (any letter case). If it is a symbolic link, the file it points to must meet the same rules. tukuyomi reads the file when it applies the configuration. Validation, saving, rollback and startup reject a setting that breaks the rules, and a stored configuration that breaks them keeps tukuyomi from starting until you correct it.

Clients using HTTP/1, HTTP/2 or HTTP/3 receive the HTTP/1 upstream's response, such as `413`, even when it rejects an upload before reading the whole body. `response_header_timeout` starts when tukuyomi finishes sending the request.

Once tukuyomi has read the request body, or immediately for a request without one, an HTTP/1 client can cancel the upstream request or leave the connection queue by disconnecting. Closing just the sending side also cancels the request. tukuyomi does not retry a cancelled request or count the cancellation against the upstream for passive health or the circuit breaker.
If an HTTP/1 client disconnects while a request with a body is queued, the request keeps its queue slot until processing starts or the queue timeout expires.

From 1.7.3, a `HEAD` response sent to an HTTP/1 client keeps the upstream's `Content-Length`. With response buffering enabled, this also holds when the reported size exceeds `max_response_buffer_bytes`.

With `max_response_buffer_bytes` above `0`, tukuyomi buffers an upstream response up to that size before sending it. A larger response (not for `HEAD`) is an upstream failure and is answered as above. The seeded default is `0`, so that large responses such as downloads pass. Response compression needs a value above `0`; this is a proxy-wide setting. With `0`, responses are streamed, and a response that ends early is handled as described in the next paragraph.

An upstream response whose body ends before its declared `Content-Length`, or before the end of a chunked body, is an upstream failure when the response is buffered (`max_response_buffer_bytes` above `0`), and is answered as above. When the response is streamed, the client already has the status, so tukuyomi aborts the response instead: HTTP/1 closes the connection before the end of the body, and HTTP/2 and HTTP/3 reset the stream. A response aborted this way, or one the client disconnects from, is not stored in the response cache.

A request that tukuyomi cannot write for the upstream is never sent, so it is not counted against the upstream for passive health and the circuit breaker. When the method, query, `Host` or trailer names sent by the client are the cause, tukuyomi answers `400` and does not retry. Otherwise it answers as above: check the route (`host_rewrite`, `request_headers`), the query in the upstream URL, and, for HTTP/2 upstreams, whether the request uses `CONNECT` or HTTP/1.1 `Upgrade`, or exceeds the header list size the upstream accepts.

Routing model:

- `routes[]` are evaluated in ascending `priority` order with first-match semantics.
- Selection order is:
  1. explicit `routes[]`
  2. generated host fallback routes from the DB `sites` domain
  3. `default_route`
- Host matching supports exact host and `*.example.com` wildcard host.
- Path matching supports `exact`, `prefix`, and `regex`.
- `upstreams[]` is the direct backend node catalog for targets not owned by Runtime Apps. A row can use either a static `url` or `discovery`, never both. It is not an implicit fallback route.
- `backend_pools[]` groups named upstream members into route-scoped balancing sets.
- `action.backend_pool` is the standard route binding for balancing.
- `action.upstream` can reference a direct upstream name from `upstreams[]`. Server-generated Runtime App targets are not valid route targets here.
- `action.canary_upstream` and `action.canary_weight_percent` provide route-level canary.
- `action.host_rewrite`, `action.path_rewrite.prefix`, and `action.query_rewrite` rewrite outbound traffic.
- `action.request_headers` and `action.response_headers` allow bounded header manipulation.
- An `Accept-Encoding` that a route sets or removes in `request_headers` changes only the request to the upstream. From 1.7.3, the Gateway compresses a response by the `Accept-Encoding` of the client's request. Before, it used the one sent to the upstream, so a route that set it made the Gateway compress for clients that did not accept compression, and a route that removed it stopped the compression. A response that the upstream compresses because of that header still reaches every client as it is.
- The Gateway does not compress a partial response (206): `Content-Range` counts the bytes of the response as the upstream sent it.
- `access.allow_cidrs` and `access.deny_cidrs` restrict a matched route by
  Gateway listener source IP. Deny entries are checked first; a non-empty
  allow list requires a match. To allow only specific sources, set
  `access.allow_cidrs` and leave `access.deny_cidrs` empty. `*` is not
  supported. This does not trust `X-Forwarded-For`. Other spellings of the path
  do not lead around it (see How Request Paths Are Matched); `access_route` in the
  `proxy_route_access_block` event names the route that refused.
- `response_header_sanitize` is the final proxy-side response-header safety gate.
- The structured editor shows operator workflow in this order:
  1. `Upstreams`
  2. `Backend Pools`
  3. `Routes` / `Default route`
- Each `Upstreams` row has its own `Probe` action so connectivity checks target one configured upstream at a time.
- `Runtime Apps` publish generated runtime-listener backends in the effective runtime.
- `Runtime Apps` do not rewrite configured upstream URLs. A configured `primary` remains the URL shown in `Proxy Rules > Upstreams`.
- `generated_target` is server-owned Runtime App materialization state and is not normal operator input.
- PHP-FPM/PSGI/static application listener settings belong in `Runtime Apps`; public traffic routing belongs in `Proxy Rules`. Allowlisted PHP-FPM pool settings, including slow request logging, are also Runtime App settings. Slowlog paths are tukuyomi-managed and should be protected and rotated like other runtime logs.

### Proxy Engine

DB `app_config` exposes the process-wide proxy engine under `proxy.engine.mode`
for schema compatibility. Current builds support only Tukuyomi's native proxy
engine, so the setting is fixed to `tukuyomi_proxy` and is not operator-selectable
in Settings.

```json
{
  "proxy": {
    "engine": {
      "mode": "tukuyomi_proxy"
    }
  }
}
```

- `tukuyomi_proxy` is the built-in engine and uses Tukuyomi's response bridge after WAF/routing selection while preserving the same HTTP parser, upstream transport, health, retry, TLS, HTTP/2, cache, route response headers, 1xx informational responses, trailers, streaming flush behavior, native Upgrade/WebSocket tunnel, and response-sanitize path.
- The legacy `net_http` bridge has been removed; setting `proxy.engine.mode` to any value other than `tukuyomi_proxy` is rejected during config validation.
- HTTP/1.1 and explicit upstream HTTP/2 modes use Tukuyomi native upstream transports; HTTPS `force_attempt` falls back to native HTTP/1.1 only when ALPN does not select `h2`.
- Upgrade/WebSocket handshake requests stay inside `tukuyomi_proxy`; WebSocket frame payloads after `101 Switching Protocols` are tunnel data and are not HTTP WAF inspection input.
- Runtime visibility is exposed through `/tukuyomi-api/status` as `proxy_engine_mode`.

### WAF Engine

DB `app_config` exposes the process-wide WAF engine under `waf.engine.mode`.
The current build runs Coraza only, but the engine catalog is explicit so future
adapters can be registered without pretending an unsupported engine is live.

```json
{
  "waf": {
    "engine": {
      "mode": "coraza"
    }
  }
}
```

- `coraza` is the only available engine in this build.
- `mod_security` is a recognized future engine mode, but it is unavailable unless a ModSecurity adapter is compiled in; config validation rejects it fail-closed.
- unknown `waf.engine.mode` values are rejected during config validation.
- Runtime visibility is exposed through `/tukuyomi-api/status` as `waf_engine_mode` and `waf_engine_modes`, and through `Settings -> Runtime Inventory`.
- The left navigation treats `Security > Coraza` as engine-specific and hides it when the active WAF engine is not Coraza. `Security > Request Controls` remains visible because those controls are Tukuyomi request policy, not Coraza rule authoring.
- `Bypass Rules` are request controls. Their `extra_rule` references are Coraza-backed DB-managed `.conf` snippets and are unavailable when the active WAF engine is not Coraza; full bypass entries still apply.

### WAF Request Body Inspection

DB `app_config` controls how request bodies reach the WAF under `waf.request_body`. Changes apply after a restart.

```json
{
  "waf": {
    "request_body": {
      "mode": "enforce",
      "inspect_limit_bytes": 16384,
      "oversize_action": "inspect_prefix"
    }
  }
}
```

- `mode`: `enforce` (default) inspects bodies and blocks. `detect` records body-caused blocks as `waf_block_dry_run` events with action `would_block` and lets the request through. `off` skips inspection of the body contents.
- From 1.7.3, rules on `Transfer-Encoding` also match HTTP/2 and HTTP/3 bodies without `Content-Length`. The Gateway supplies `Transfer-Encoding: chunked` only to the WAF. This includes custom rules and CRS rule 920171, which rejects `GET` and `HEAD` with `Transfer-Encoding`. The Gateway finds out whether a body is present from its inspection or, when it does not inspect the body, by checking for the first byte, which it puts back for the upstream. A `POST`, `PUT` or `PATCH` with a `Content-Type` is the exception: if inspection is off, skipped for the path by a bypass entry (`request_body: skip`) or unavailable for that type, the Gateway assumes a body without waiting for data, even if the request sends none.
- Inspected content types: `application/x-www-form-urlencoded`, `multipart/form-data`, JSON (`application/json`, `*+json`, and `application/x-amz-json-1.0` / `-1.1` of the AWS JSON protocols) and XML (`application/xml`, `text/xml`, `*+xml`). The first `Content-Type` header decides. Other bodies, such as `application/octet-stream` or `text/plain`, are forwarded without body inspection.
- `inspect_limit_bytes` (1024 to 1048576, default 16384): at most this many bytes are read and inspected. The rest of the body streams to the upstream unchanged, so memory per request stays bounded. Inspection cost grows with the inspected size: with CRS, plain text costs roughly 4 ms of CPU per KiB, so raise the limit only where the extra CPU per request is acceptable.
- `oversize_action`: `inspect_prefix` (default) inspects the first `inspect_limit_bytes` and forwards the whole body. `reject` answers `413` without forwarding.
- In multipart uploads, field names, field values and filenames are inspected; file contents are not matched by CRS argument rules. A field placed after a large file beyond the limit is not inspected.
- With `enforce`, tukuyomi also answers `400` for bodies the WAF cannot parse (unless tukuyomi truncated them at the limit) and for requests with more than 1000 arguments in the query or body, because Coraza drops arguments beyond `SecArgumentsLimit`. From 1.7.6, each text and attribute value of an XML body counts as an argument. With `detect` these are recorded as dry-run events; with `off` they do not apply.
- From 1.7.6, `enforce` also answers `400` for more than 100 files in one multipart body, and for multipart bodies that applications can read in different ways: a part with `filename*` but no `filename`, a backslash in a quoted field name, `{`, `}` or `*` in an unquoted `name` or `filename`, or an unquoted boundary with characters other than letters, digits and `+_-.`. This applies only to a body that fits within `inspect_limit_bytes`. To raise the limits, set `SecUploadFileLimit` or `SecArgumentsLimit` in a base rule file such as `tukuyomi.conf`.
- From 1.7.6, `REQUEST_URI` holds the path and query percent-decoded once, and `REQUEST_URI_RAW` holds them as received. In `@rx`, `^` and `$` match only at the start and end of the value. After an upgrade, check custom rules that look for encoded text in `REQUEST_URI`, apply `t:urlDecode` to it, or rely on `^` and `$` at line breaks.
- Rule IDs `1090200` to `1090299` are reserved for rules that tukuyomi appends after the configured rule assets. Do not use them in custom rules.
- Rules that Center generates from an OpenAPI description use `60000` to `69999` by default (`policy.rule_id_base`). See [OpenAPI Allow Rules](openapi-allow-rules.md).
- Runtime visibility: `waf_request_body_mode`, `waf_request_body_inspect_limit_bytes` and `waf_request_body_oversize_action` in `/tukuyomi-api/status`. Block and dry-run events decided by the body policy carry `request_body_reason` (`rule`, `oversize`, `parse_error` or `arguments_limit`).
- `buffer_request_body` in the proxy config buffers at most 64 MiB and answers `413` beyond that. What exceeds 256 KiB goes to temporary files in `data/tmp`, at most 1 GiB for all requests together; when these are full, the answer is `503`. A client body that ends before its declared `Content-Length`, or before the end of a chunked body, gets `400`. With `buffer_request_body` the upstream is not called; without it the upload to the upstream stops there, and the failed attempt is neither counted against the upstream for passive health and the circuit breaker nor retried.

### Runtime Backend Operations

- PSGI app names, PHP-FPM `runtime_id` values and Supervisor worker
  generations are used as directory names, so each must be a single name:
  neither `.` nor `..`, and no `/` or `\`. Its directory must be a direct
  child of its root and cannot be a symbolic link. The Gateway refuses to
  start with a stored app name or `runtime_id` that breaks this rule.
- Device enrollment follows redirects only on the original scheme, host and
  port; any other redirect fails the enrollment. A health check follows
  the same redirects. For any other redirect it uses the backend's own
  3xx answer, which counts as healthy.
- The normalized `upstream_runtime` DB domain stores opt-in runtime overrides for backend keys materialized from direct upstreams and DNS discovery; `data/conf/upstream-runtime.json` is only an empty-DB seed/export path.
- `Backends` lists direct upstream backend objects, not backend pools.
- `Backends` is the runtime operations panel for:
  - `enabled`
  - `draining`
  - `disabled`
  - positive `weight_override`
- No override means configured behavior from DB `proxy_rules`; `data/conf/proxy.json` is only seed/import/export material.
- Runtime operations apply to static direct upstreams and DNS-discovered materialized targets.
- Runtime App-generated targets stay on the `Runtime Apps` surface and are not listed in `Backends`.
- Runtime App-generated targets are not runtime operation targets.
- `draining`, `disabled`, and `unhealthy` backends are excluded from new target selection.
- The Gateway counts interrupted upstream response bodies separately from failures before or at the headers. At `passive_failure_threshold` consecutive interruptions, passive health checks mark the backend `unhealthy` and the circuit breaker opens, each if enabled. A complete body resets the count. Client disconnects, cancellations and per-attempt timeouts do not count as body failures.
- Without `health_check_path`, a backend that passive health checks marked `unhealthy` is tried again. After `circuit_breaker_open_sec` (30 seconds when unset, 3600 at most; used with the circuit breaker off too), one client request at a time is sent to it. Success brings the backend back, and failure starts another wait. While the backend is still down, that request gets an error unless retries send it to another backend.
- `proxy_access` logs now expose the selected backend runtime state via:
  - `selected_upstream_admin_state`
  - `selected_upstream_health_state`
  - `selected_upstream_effective_selectable`
  - `selected_upstream_effective_weight`
  - `selected_upstream_inflight`
- Blocked requests do not emit selected-backend fields.

Standard `http://` and `https://` upstream proxying automatically adds:

- `X-Forwarded-For`
- `X-Forwarded-Host`
- `X-Forwarded-Proto`

Optional `emit_upstream_name_request_header=true` also adds:

- `X-Tukuyomi-Upstream-Name`

This is an internal observability header. The proxy strips any inbound value and
re-emits it only when the final selected target is a configured named upstream
from `Proxy Rules > Upstreams`, or a target generated from a site's `default_upstream` (named `site:<site name>`).

Those runtime-managed headers cannot be overridden by route-level
`request_headers`.

### Minimal Upstream Example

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

### Dynamic DNS Backend Discovery

Use `upstreams[].discovery` when backend addresses are owned by DNS, such as
container or Kubernetes service discovery. Routes and backend pools still refer
to the canonical upstream name. The runtime resolves DNS on a bounded interval,
materializes the resolved targets, and keeps the last-good target set when a
later lookup fails.

```json
{
  "upstreams": [
    {
      "name": "app",
      "enabled": true,
      "weight": 1,
      "discovery": {
        "type": "dns",
        "hostname": "app.default.svc.cluster.local",
        "scheme": "http",
        "port": 8080,
        "record_types": ["A", "AAAA"],
        "refresh_interval_sec": 10,
        "timeout_ms": 1000,
        "max_targets": 32
      }
    },
    {
      "name": "api-srv",
      "enabled": true,
      "weight": 1,
      "discovery": {
        "type": "dns_srv",
        "service": "http",
        "proto": "tcp",
        "name": "api.default.svc.cluster.local",
        "scheme": "https",
        "refresh_interval_sec": 10,
        "timeout_ms": 1000,
        "max_targets": 32
      }
    }
  ]
}
```

- `type=dns` resolves A/AAAA records and requires `hostname`, `scheme`, and `port`.
- `type=dns_srv` resolves `_service._proto.name` records and uses the SRV port.
- `scheme` is limited to `http` or `https`; `fcgi` and `static` are not discovery targets.
- DNS is not resolved per request. Runtime refresh is controlled by `refresh_interval_sec`.
- On initial lookup failure with no last-good targets, that upstream has no selectable targets.
- `Backends` and health status expose each materialized target and discovery errors.

### Minimal Route-Scoped Backend Pool Example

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
    { "name": "site-app", "strategy": "round_robin", "members": ["localhost3", "localhost4"] }
  ],
  "routes": [
    { "name": "site-localhost", "priority": 10, "match": { "hosts": ["localhost"] }, "action": { "backend_pool": "site-localhost" } },
    { "name": "site-app", "priority": 20, "match": { "hosts": ["app"] }, "action": { "backend_pool": "site-app" } }
  ]
}
```

### Backend Pool Sticky Sessions

`backend_pools[].sticky_session` enables proxy-issued signed affinity cookies.
This is different from `hash_policy=cookie`: `hash_policy=cookie` only hashes an
application cookie that already exists, while `sticky_session` issues and
refreshes the load-balancer cookie itself.

```json
{
  "backend_pools": [
    {
      "name": "site-api",
      "strategy": "round_robin",
      "members": ["api-a", "api-b"],
      "sticky_session": {
        "enabled": true,
        "cookie_name": "tky_lb_site_api",
        "ttl_seconds": 86400,
        "path": "/",
        "secure": true,
        "http_only": true,
        "same_site": "lax"
      }
    }
  ]
}
```

- A valid sticky cookie is preferred before round-robin, least-conn, or hash selection.
- Invalid, expired, tampered, unknown, disabled, draining, or unhealthy sticky targets are ignored. A backend that passive health checks marked `unhealthy` is the exception once its wait has passed: a request with its sticky cookie can be the one request that tries it again.
- The cookie value is signed and stores only a selected target identifier and expiry, not the backend URL.
- The signing key is process-local and generated on startup. After restart, old sticky cookies are safely rejected and refreshed.
- `same_site=none` requires `secure=true`.

### Route Example

```json
{
  "routes": [
    {
      "name": "service-a-prefix",
      "enabled": true,
      "priority": 10,
      "match": {
        "hosts": ["api.example.com"],
        "path": { "type": "prefix", "value": "/servicea/" }
      },
      "action": {
        "upstream": "service-a",
        "host_rewrite": "service-a.internal",
        "path_rewrite": { "prefix": "/service-a/" }
      }
    }
  ]
}
```

### Dry-Run Example

In the admin UI, open the `User` screen and create a personal access token with the default `Read only` scope. Keep it in the environment variable `WAF_ADMIN_TOKEN`. To check a draft that is not saved yet, send it as `raw` with a token that has the `Read and write` scope. The example sends the request to tukuyomi listening on the default `:9090`.

```bash
curl -sS \
  -H "Authorization: Bearer ${WAF_ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -X POST \
  --data '{"host":"api.example.com","path":"/servicea/users"}' \
  http://127.0.0.1:9090/tukuyomi-api/proxy-rules/dry-run
```

Route-related logs include:

- `proxy_route`
- `original_host`, `original_path`, `original_query`
- `rewritten_host`, `rewritten_path`, `rewritten_query`
- `selected_route`
- `proxy_route` is emitted after route classification but before WAF / final target selection, so it does not disclose `selected_upstream` or `selected_upstream_url`
- `proxy_access` and post-selection transport logs disclose `selected_upstream` and `selected_upstream_url` only after a final target has been chosen. The user information and the query of `selected_upstream_url` are `[redacted]`, also in lines stored by earlier versions

Request flow is:

- request metadata resolution
- route classification and rewrite planning
- country block / request-security plugins / rate limit / WAF
- final target selection
- proxy transport or direct static / php-fpm serving

## Admin API

Detailed schemas live in [../api/admin-openapi.yaml](../api/admin-openapi.yaml).

Main endpoint groups:

| Group | Examples |
| --- | --- |
| Runtime status / metrics | `/status`, `/metrics` |
| Logs / evidence | `/logs/read`, `/logs/stats`, `/logs/security-audit*`, `/logs/download` |
| Rules / CRS | `/rules*`, `/crs-rule-sets*` |
| Policy files | `/bypass-rules*`, `/country-block-rules*`, `/rate-limit-rules*`, `/ip-reputation*`, `/notifications*`, `/bot-defense-rules*`, `/semantic-rules*` |
| FP Tuner | `/fp-tuner/propose`, `/fp-tuner/apply`, `/fp-tuner/exclusions` |
| Cache | `/cache-rules*`, `/cache-store*` |
| PHP / Runtime Apps / tasks | `/php-runtimes*`, `/runtime-apps*`, `/scheduled-tasks*` |
| Sites / proxy routing | `/sites*`, `/proxy-rules*` |
| GeoIP country update | `/request-country-mode`, `/request-country-db*`, `/request-country-update*` |

`GET /tukuyomi-api/status` also exposes:

- listener/runtime disclosure
- TLS/HTTP3 state
- site runtime state
- upstream HA/runtime state
- request-security counters and configuration snapshots

## Policy Files and Security Controls

A policy is rejected when two keys under `hosts` name the same host after
normalization, such as `example.com` and `example.com.`, or keys that differ
only in letter case.

### WAF Bypass / Special Rule Application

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

Managed `extra_rule` bodies are stored in DB `waf_rule_assets` as kind `bypass_extra_rule` and edited from `Rules` > Advanced > `Bypass snippets`; importing WAF rule assets replaces them. There is no `conf/rules` filesystem fallback. They are not added to the base WAF rule set at startup; they are loaded only when a bypass entry references their logical `extra_rule` name.
Host scope precedence is exact `host:port`, then bare `host`, then `default`. Host-specific entries replace the default scope; they do not merge with it.

Since 1.6.0, an entry can also change request body inspection for its path without turning the WAF off:

```json
{ "path": "/upload/", "request_body": "skip" }
{ "path": "/api/", "request_body_inspect_limit_bytes": 65536 }
```

- `request_body`: `skip` turns off body inspection for the path. Omit it, or use `inherit`, to follow `waf.request_body`.
- `request_body_inspect_limit_bytes`: overrides `waf.request_body.inspect_limit_bytes` for the path (1024 to 1048576). It cannot be combined with `skip`.
- An entry with either option keeps the WAF on with the base rules, or with its `extra_rule`. Only an entry with neither `extra_rule` nor a request body option is a full bypass.
- When several entries match, the first matching entry with request body options decides them. A matching `extra_rule` still takes precedence over a full bypass.
- Releases before 1.6.0 reject bypass files that contain these fields.
- An entry applies to a request only when every reading of the request path matches it (see How Request Paths Are Matched).

### How Request Paths Are Matched

From 1.7.3, the policy files that name a path read the path of a request in two ways, and in a third way when an escape is written twice:

- **As received.** Every `%XX` escape is decoded once and nothing else changes: `/a%2Fb` is `/a/b`, `//a` stays `//a`, and `/a/../b` stays `/a/../b`.
- **Normalized.** In addition, `\` and `%5C` are read as `/`, `;parameters` are removed from every segment, repeated slashes are merged, and `.` and `..` segments are resolved (RFC 3986 section 5.2.4). `/a/..%2Fb;x=1//c` is `/b/c`. A trailing slash stays.
- **Decoded again.** Only when an escape is written twice (`%252e`): the normalized reading of the path with those escapes decoded as well, which is what an application that decodes the path again reads. `/a/%252e%252e/b` is `/b`.

In the first two readings an escape is decoded once: `%252e` is the text `%2e`, not a dot.

Which readings must match depends on what the rule does:

| Rule | Applies to a request when |
| --- | --- |
| Rate limit rule (`exact`, `prefix`, `regex`) | any reading matches; for each reading the first matching rule applies, and when the readings lead to different rules, the request counts in each of them |
| Bot defense scope (`path_prefixes`) | any reading is under a prefix |
| Bot defense `path_policies` | each reading selects a policy; when they differ, the stricter value of every setting applies |
| WAF bypass entry (full bypass, `extra_rule`, `request_body`) | every reading matches |
| Semantic `exempt_path_prefixes` | every reading is under a prefix |
| Route (`match.path`), from 1.7.5 | any reading matches; the first such route in `priority` order is selected |
| Route `access`, from 1.7.5 | for each reading, the route that this reading selects must allow the client |
| Cache rule, from 1.7.5 | a response is stored when every reading selects the same `ALLOW` rule; a `DENY` rule for any reading prevents it |
| Runtime App access rule, from 1.7.5 | each reading selects its first matching rule; one that refuses is enough |

A rule that restricts a request thus also applies to the other spellings of its path, and an exemption holds only for a path that every reading puts inside it. `/static/a%2Fb` and `/static//a` are inside a `/static/` entry in every reading and stay exempt; `/static/..%2Fadmin` is not.

The match types keep their meaning: an entry that ends in `/` is a prefix, other entries name one path (a bypass entry also accepts repeated slashes and one trailing slash on the request), and paths are compared case-sensitively. A bypass entry is read as an escaped path once, when it is loaded, so `/a%2Fb/` and `/a/b/` are one entry. Before 1.7.5, route matching, route `access`, cache rules and the access rules of Runtime Apps read only the path as received.

From 1.7.5, a trailing slash makes no difference for an `exact` rate limit rule, an `exact` `DENY` cache rule and the `access` of an `exact` route: a rule for `/login` also covers `/login/`. The route itself is still selected for its exact path only.

From 1.7.5, the Gateway answers `400` when no reading of a path is safe to forward:

| `reason` | Path |
| --- | --- |
| `dot_segment` | a `.` or `..` segment, also when it is escaped (`%2e%2e`), escaped twice (`%252e%252e`) or followed by parameters (`..;x`) |
| `control_character` | an escaped control character, such as `%00` or `%0a` |
| `asterisk_target` | the request target `*` with a method other than `OPTIONS` |
| `route_prefix` | a route with `path_rewrite` whose prefix is not separated by `/` in the received path, such as `/a%2Fb` for the prefix `/a` |

The WAF decides first, so an attack that its rules know keeps its status and its `waf_block` event. A refusal is recorded as `proxy_request_path_block` with the `reason`, and the Status page counts it under Route Access. Browsers and common HTTP libraries resolve dot segments before they send a request.

### Client Address Behind Proxies

`server.forwarded_client_ip` decides which address rate limits, IP reputation, bot defense, semantic checks, the `client_ip` hash policy, logs and country lookup use for a public request.

- Off by default: the client address is the connection source, or the PROXY protocol source when `server.proxy_protocol` is enabled. `X-Forwarded-For`, `X-Real-IP` and `X-Country-Code` from clients are ignored. When `X-Forwarded-For` or `X-Real-IP` arrives, a warning is logged at most once a minute (not for `X-Country-Code`).
- Behind an HTTP load balancer or reverse proxy that does not send PROXY protocol, set `enabled: true` and list the proxy addresses in `trusted_cidrs`. Without this, every client has the proxy's address: rate limits are shared by all clients, and bot defense exempts them when the proxy has a private address.
- Only requests whose connection comes from `trusted_cidrs` are read. `header` selects the one header to read, `X-Forwarded-For` (default) or `X-Real-IP`; the other header is ignored. `X-Forwarded-For` is read from the right: trusted entries are skipped, and the first other entry is the client. A missing header, or an entry that is not an IP address reached before the client is found when reading from the right, gives the proxy's address. If every entry is a trusted address, the leftmost one is used. At most the 32 rightmost entries are read. `X-Real-IP` is read only when it is a single line.
- The trusted proxy must append the client address to `X-Forwarded-For` or overwrite it, or overwrite `X-Real-IP` when that header is selected. A proxy that passes the client's header through unchanged lets clients choose their address.
- `X-Country-Code` in `header` country mode is used only from trusted proxies, so the proxy must set or overwrite it. Other requests resolve to `UNKNOWN`.
- Route `access.allow_cidrs` / `access.deny_cidrs` keep using the connection source.
- Listener settings need a restart.

```json
"forwarded_client_ip": {
  "enabled": true,
  "header": "X-Forwarded-For",
  "trusted_cidrs": ["10.0.0.0/16"]
}
```

### Country Block

`paths.country_block_file` defaults to `conf/country-block.json`.

- JSON fields: `default.blocked_countries`, optional `hosts.<host>.blocked_countries`
- allowed values remain ISO-3166 alpha-2 country codes plus `UNKNOWN`
- matched countries are blocked with `403` before WAF inspection
- country resolution is now handled by `request_metadata_resolvers`
- `header` mode uses `X-Country-Code` only from a trusted proxy in `server.forwarded_client_ip`; other requests resolve to `UNKNOWN`
- `mmdb` mode resolves from the DB-managed country MMDB asset loaded into runtime
- host scope precedence is exact `host:port`, then bare `host`, then `default`

### Rate Limit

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

Key ideas:

- file format is JSON with `default_policy` and `rules`
- `key_by` supports `ip`, `country`, `ip_country`, `session`, `ip_session`, `jwt_sub`, `ip_jwt_sub`
- a rule applies when any reading of the request path matches it (see How Request Paths Are Matched)
- adaptive throttling can combine bot/semantic risk
- feedback can promote sustained rate-limit abuse into bot-defense quarantine

### IP Reputation

`paths.ip_reputation_file` defaults to `conf/ip-reputation.json`.

- supports local files and HTTP/HTTPS feeds
- keep each feed at or below 8 MiB. The Gateway skips an oversized feed in full and uses the feeds it can read. If all feeds fail, `fail_open` determines how the Gateway handles requests
- refresh errors identify each feed by its position in `feed_urls`, starting at 1. They omit the URL and the HTTP response body
- inline allowlist always wins over feed-sourced block entries
- validating, reading or exporting the configuration does not fetch feeds. tukuyomi fetches them when it applies the configuration (save or startup) and then refreshes them every `refresh_interval_sec`; applying a new configuration stops the refresh of the previous one
- request-time security order is `ip_reputation -> bot_defense -> semantic`

### WebSocket Scope

- HTTP upgrade handshake is inspected like normal request traffic
- upgraded frames are pass-through and are not WAF/body-inspected

### Admin Surface Hardening

- `admin.external_mode`: `deny_external`, `api_only_external`, `full_external`
  An empty string selects `api_only_external`.
- `admin.trusted_cidrs` controls trusted peers
- `admin.trust_forwarded_for=true` is honored only when the direct peer is already trusted. `X-Forwarded-For` is read from the right as for public requests, with `admin.trusted_cidrs` as the trusted proxies; `X-Real-IP` is not used, so the proxy must append to or overwrite `X-Forwarded-For`
- By default, loopback and all private addresses are trusted, so every host and container of the same private network can open the admin UI and its sign-in. To narrow it, list only the addresses that operators use and keep loopback, for example `["127.0.0.1/32", "::1/128", "192.168.10.5/32"]`
- Behind an HTTP proxy or load balancer with a private address, every request comes from that trusted address: **clients on the internet can then open the admin UI**. Set `admin.trust_forwarded_for=true` so that the client address decides, and check from outside that the UI answers `403`. Or do not forward the admin paths (`/tukuyomi-ui` and `/tukuyomi-api` by default) at the proxy, or give the admin UI a port of its own with `admin.listen_addr` and do not publish it
- `admin.rate_limit` adds a dedicated admin throttle. Buckets are keyed by the connecting address only (the client address when PROXY protocol is enabled), so clients behind one HTTP proxy, and API tokens used from one address, share a bucket. It is disabled by default; the MFA attempt limits do not depend on it

### Observability

- `/metrics` exposes TLS, upstream HA, rate limit, semantic, and request-security counters
- WAF/access events are DB-backed. Security audit remains a separate file/evidence stream; file rotation settings apply to file-backed audit/legacy log streams.
- Logs and events show the names of query parameters and `[redacted]` in place of
  their values (`original_query`, `rewritten_query`, the `[WAF] Blocked` line).
  `observability.request_log.query_values=true` keeps the values, except those that
  a query rewrite of the route adds. The text that a
  WAF rule matched (`matched_value`) stays by default, because the false positive
  tuning needs it, and can hold a password or a token that a client sent;
  `observability.request_log.matched_values=false` replaces it too. Both are under
  **Settings > Observability** and apply to new entries after a restart. The
  security audit has its own settings.
- optional OTLP tracing is configured under `observability.tracing`
- The server span records `101` for a successful Upgrade. If the proxy takes over the connection but cannot send the response, the span omits the status code.

### Notifications

`paths.notification_file` defaults to `conf/notifications.json`.

- aggregate state transitions instead of per-request alerts
- supports `webhook` and `email`
- Webhook redirects must keep the original scheme, host and port.
  Otherwise delivery fails.
- Set the email subject prefix (`subject_prefix`) on one line. Line breaks
  cause both configuration validation and mail delivery to fail.
- `GET /notifications` and the admin UI show `[redacted]` for the webhook URL,
  the header values and the SMTP user name and password. Saving `[redacted]`
  keeps the stored value of the sink with the same `name`; without a stored
  value, saving fails and names the field.
- `/notifications/test` sends a test notification
- `/notifications/status` shows sink/runtime state

### Bot Defense

`paths.bot_defense_file` defaults to `conf/bot-defense.json`.

The API and the admin UI show `challenge_secret` as `[redacted]`. Saving
`[redacted]` keeps the stored secret.

Capabilities include:

- classic suspicious UA challenge
- behavioral detection
- browser/device telemetry cookie
- first-request header signals
- TLS fingerprint heuristics for direct HTTPS traffic
- repeated-strike quarantine
- path-aware bot policy overrides
- global or per-flow `dry_run`

The challenge, the signal checks and the behavior counting apply to `GET` requests only. A quarantine rejects a client with `quarantine.status_code` for every method. Before 1.7.3, a quarantined client could still send `POST`, `PUT`, `DELETE` and other requests that are not `GET`. `path_prefixes`, `exempt_cidrs` and `dry_run` limit the quarantine in the same way for every method.

A request is in the scope of `path_prefixes` when any reading of its path is under one of the prefixes (see How Request Paths Are Matched). When the readings of a path lead to different path-aware overrides (`path_policies`), the stricter value of every setting applies.

### Semantic Security

`paths.semantic_file` defaults to `conf/semantic.json`.

- staged enforcement: `off | log_only | challenge | block`
- a request skips scoring only when every reading of its path is under one of the `exempt_path_prefixes` (see How Request Paths Are Matched)
- request scoring with temporal signals
- `semantic_anomaly` logs include `reason_list` and `score_breakdown`

### Security Audit Trail

`security_audit` adds a signed request-level audit trail.

- decision-chain JSON is written to `paths.security_audit_file`
- encrypted evidence blobs are written to `paths.security_audit_blob_dir`
- body retention is opt-in and bounded
- integrity verification is available from `/logs/security-audit/verify`

### Rules / CRS Editing

- `/rules` shows Coraza CRS assets and base WAF rule assets in runtime order
- `/rules` edits active DB-backed base WAF rule assets
- base WAF rule assets can be disabled; disabled assets stay editable but are
  excluded from the live WAF load set
- `/rules` toggles DB-backed CRS assets under logical `rules/crs/rules/*.conf` names
- importing WAF rule assets (`make crs-install`, `make install`) replaces edited base rules, added base rule files, and bypass snippets with the staged files
- successful saves hot-reload WAF
- failed reloads auto-rollback

## Logs and Cache

### Log Retrieval

```bash
curl -s -H "Authorization: Bearer <your-personal-access-token>" \
     "http://<host>/tukuyomi-api/logs/read?tail=100&country=JP" | jq .
```

### Cache Feature

Cache rules and internal cache store settings are versioned in DB tables.
`data/conf/cache-rules.json` remains seed/import material for an empty DB.
Internal cache store settings seed from DB defaults when the normalized row is
missing, and `data/conf/cache-store.json` is only relevant for explicit no-DB
fallback runs.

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

Behavior summary:

- host-specific cache scopes replace, rather than merge with, the default scope
- matching responses can be stored in the internal file-backed cache
- The Gateway streams cached responses from disk. Clearing the cache lets transfers already in progress finish.
- Enable `memory_enabled` to also keep responses whose bodies fit within `memory_max_bytes` in the L1 memory cache.
- A response remains eligible for caching if the client disconnects just after the Gateway sends all `Content-Length` bytes without a transfer error.
- `POST /tukuyomi-api/cache-store/clear` clears the cache immediately
- validating the cache store settings does not create `store_dir`. The Gateway creates it when it applies enabled settings, and rejects the settings if it cannot
- only `GET` and `HEAD` requests without a body can use the response cache
- the Gateway bypasses the cache if any `Cookie` or `Authorization` field remains after it removes its own admin cookies. Responses with `Set-Cookie` are never stored
- the matching rule's `ttl` applies even if the upstream sends `Cache-Control: no-cache` or `max-age=0`. The Gateway respects `no-store` and `private`
- clients receive the full response even when its body exceeds the cache's `max_bytes`. The Gateway stops copying it and removes the temporary file as soon as it exceeds the limit
- from 1.7.3, the Gateway removes only the files it wrote from `store_dir`: names of 64 hexadecimal digits ending in `.json` or `.body`, and its temporary files. Before, applying the settings also removed other `.json` files that it could not read as cache entries
- from 1.7.3, `max_bytes` also counts the key and headers of each stored response and 4 KiB for each entry, which stands for its two files and its record in memory. A response without a body, such as `204`, `302`, `404` or a `HEAD` response, counts too, and a `max_bytes` below that size stores nothing. `cache_size_bytes` in the status includes the same amounts. At the first start after the upgrade, a cache that now exceeds `max_bytes` loses its least recently used entries
- from 1.7.3, a stored response is returned only to requests that match the upstream's `Vary` header. List a header in the rule's `vary` to keep one response per value. Otherwise only one response is kept per cache key
- if the Gateway changes a request header named in `Vary` before forwarding it, it skips storing the response. `X-Forwarded-Proto` and `X-Forwarded-Host` do not prevent storing, because the scheme and host are part of the cache key
- from 1.7.3, requests with `Range` go to the upstream, and HTTP and HTTPS responses are stored separately

Verify with response headers:

- `X-Tukuyomi-Cacheable: 1`
- `X-Accel-Expires: <seconds>`
- `X-Tukuyomi-Cache: MISS|HIT`
