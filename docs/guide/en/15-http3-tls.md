# Chapter 15. HTTP/2, HTTP/3, and TLS

Chapter 14 framed the current listener-topology decision. This chapter
covers **what TLS, inbound HTTP/2, and HTTP/3 do on the public listener path**:

1. Enabling built-in TLS termination and the available options.
2. TLS binding ACME (Let's Encrypt automatic certificate refresh).
3. Inbound HTTP/2 ALPN on HTTPS public listeners.
4. Built-in HTTP/3 and `Alt-Svc` behavior.
5. What the HTTP/3 public-entry smoke checks.

## 15.1 Built-in TLS termination

tukuyomi has **built-in TLS termination**. You can use `tukuyomi`
itself as a direct HTTPS entrypoint without staging nginx or an ALB
in front.

Configure TLS in the `server` block of DB `app_config`:

```json
{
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
}
```

Key points:

- `server.tls.enabled=false` is the **default**.
- `server.http2.enabled=true` requires built-in TLS and controls only
  client-to-Gateway HTTPS ALPN. It does not change Gateway-to-upstream
  transport.
- `server.http3.enabled=true` requires built-in TLS.
- HTTP/3 uses **the same numeric port as `server.listen_addr` over
  UDP**.
- In the legacy single-listener shape, `server.tls.redirect_http=true` adds a
  plain HTTP listener on `http_redirect_addr`.
- `server.public_listeners` can be used for staged moves such as keeping
  `:9090` online while adding an HTTP row on `:80` and an HTTPS row on `:443`.
  If you want HTTP to redirect after HTTPS is verified, express that as an HTTP
  listener row with `http_behavior=redirect`.
- ACME auto TLS is selected from TLS bindings. The ACME account key,
  challenge tokens, and certificate cache live under the **`acme/`
  namespace of `persistent_storage`**.
- Sites are routing objects and require `default_upstream`. TLS bindings
  are Host/SNI certificate objects independent of Sites and Proxy Rules.
- Because ACME HTTP-01 is used, **port 80 must reach a Gateway HTTP listener**.
- Let's Encrypt `staging` / `production` is selected per TLS binding.
- `paths.site_config_file` defaults to `conf/sites.json`. In the
  DB-backed runtime this is **a seed / export path for an empty DB**,
  not the live source of truth (Chapter 13).
- `paths.tls_binding_config_file` defaults to `conf/tls-bindings.json`.
  In the DB-backed runtime this is also a seed / export path.

## 15.2 Inbound timeout boundary

This is loosely related to TLS, but if you publish HTTPS / HTTP/3 as
a direct entrypoint you should understand the **inbound timeout
boundary**:

- The public data-plane listener is handled by Tukuyomi's native server.
  HTTP/1.1 remains the default. When `server.http2.enabled=true`, HTTPS
  public listeners also accept HTTP/2 over ALPN. The admin listener, the HTTP
  redirect listener, and the HTTP/3 helper remain separate control / edge
  helpers.
- `server.read_header_timeout_sec` covers the **request line and
  headers only**.
- `server.read_timeout_sec` is the inbound read budget for **the
  request line + headers + body in total**. On HTTP/3, from 1.7.3,
  the limit applies to each request body separately and starts after
  the headers arrive.
- `server.write_timeout_sec` is the **upper bound on the time of a
  whole response**. The default is 0 (no limit).
- `server.send_timeout_sec` closes a response when the client
  **accepts no data** for this long. The default is 60 seconds; a
  response that moves on is not limited.
- `server.idle_timeout_sec` is the **upper bound on keep-alive idle
  between requests**.
- `server.graceful_shutdown_timeout_sec` is the upper bound on
  draining live connections during deploy / reload. **After the
  budget, force-close.**
- The TLS public listener **advertises HTTP/1.1 by default**. With
  `server.http2.enabled=true`, it advertises `h2` and `http/1.1`. HTTP/3 is
  handled on a **dedicated HTTP/3 listener** even when enabled.
- You can combine `server.public_listeners` with
  `server.http3.enabled=true`. At least one https row must be enabled.
  HTTP/3 listens on the UDP port with the same number as each https row.

## 15.3 TLS Binding ACME

For ACME on a TLS binding, select **`mode=acme`** on the `TLS` screen.
`production` and `staging` choose Let's Encrypt's production or staging CA,
and the account email is optional.

When you use ACME:

- Because HTTP-01 challenge is used, **the DNS name must point at this Gateway
  and port 80 must be externally reachable**. When `server.public_listeners` is
  used, enable an HTTP listener row on `:80`. On the challenge path, the Gateway
  matches `Host` against ACME bindings, ignoring case, the port and a trailing
  dot. If no ACME binding matches, normal proxying or redirection applies.
- Add the HTTPS listener as a `protocol=https` public listener row on `:443` in
  `Settings` -> `Listener & Network`. Enable `Enable built-in TLS on the public
  listener`, save, and restart the Gateway.
- The TLS binding `Hosts` value must be the DNS name used in the browser.
  `https://<IP address>/...` warns because the certificate is issued for the DNS
  name.
- Verify challenge handling and HTTPS reachability with `staging` before
  switching to the production CA. A browser that saw the staging certificate may
  keep a warning state; after switching to `production`, re-check in a new tab or
  private window.
- The certificate cache, ACME account key, and challenge tokens are
  stored under the **`acme/` namespace of `persistent_storage`**.
- For single-node VPS / on-prem, **back up
  `persistent_storage.local.base_dir`** (default `data/persistent`).
- For replicated or node-replacement scenarios, use **the S3 backend
  or a shared mount**. Azure Blob / GCS are fail-closed until a
  provider adapter ships.

This is the persistent byte storage discussion from Chapter 3 §3.5
revisited, this time from the angle of "where does the ACME
certificate live?".

## 15.4 Inbound HTTP/2 on HTTPS public listeners

Inbound HTTP/2 is a listener-level setting, not a Routing or upstream setting.
Enable it with:

```json
{
  "server": {
    "http2": {
      "enabled": true
    },
    "tls": {
      "enabled": true
    }
  }
}
```

When enabled, HTTPS public listeners advertise `h2` and `http/1.1` through
ALPN. Browser and API clients can use HTTP/2 to reach Tukuyomi, while the
application behind Tukuyomi can still be PHP-FPM, PSGI, or an HTTP/1.1
upstream.

This is intentionally separate from upstream HTTP/2:

- `server.http2.enabled`: client -> Gateway HTTPS listener.
- `upstreams[].http2_mode`: Gateway -> named upstream.

PHP-FPM and PSGI do not use the HTTP upstream transport, so upstream HTTP/2 mode
does not apply to them.

## 15.5 Built-in HTTP/3

A typical HTTP/3-enabled configuration:

```json
{
  "server": {
    "listen_addr": ":443",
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
      "redirect_http": true,
      "http_redirect_addr": ":80"
    }
  }
}
```

Behavioral points:

- HTTP/3 uses **the same numeric port as `listen_addr` over UDP**.
  For `:443`, that means **opening both TCP/443 and UDP/443**.
- The TLS public listener handles HTTP/2 / HTTP/1.1 when
  `server.http2.enabled=true`; HTTP/3 is served on a **dedicated listener**.
- HTTPS responses include `Alt-Svc`. `alt_svc_max_age_sec` controls
  the advertise TTL.
- HTTP/3 **does not guarantee QUIC connection continuity across
  process replacement** (Chapter 4 §4.4). Client reconnects can
  occur during task / pod swap.

When enabling built-in HTTP/3 on a container deployment, **open both
TCP and UDP** on the listener port (Chapter 4 §4.11).

## 15.6 HTTP/3 public-entry smoke

Because HTTP/3 is sensitive to environment, tukuyomi provides a
**dedicated smoke command**:

```bash
make http3-public-entry-smoke
```

### 15.6.1 What it checks

The smoke spins up a temporary local runtime with:

- **The built binary**
- **Built-in TLS enabled**
- **Built-in HTTP/3 enabled**
- A temporary self-signed certificate for `127.0.0.1` and `localhost`
- A local echo upstream for routed traffic

It verifies:

- **The HTTPS listener is healthy.**
- **The HTTPS response carries `Alt-Svc`.**
- Routed proxy traffic flows through the HTTPS entry.
- **`/tukuyomi-api/status` returns
  `server_http3_enabled=true` and `server_http3_advertised=true`.**
- **An actual HTTP/3 request over UDP succeeds** against the live
  runtime.

### 15.6.2 Why it is a dedicated command

This smoke is **deliberately not** part of `make smoke` /
`make deployment-smoke` / `make ci-local`, because it depends on:

- **TLS runtime startup**
- **UDP availability on the local host**
- **A temporary self-signed certificate**
- **A Go-based HTTP/3 probe**

It is valuable for release readiness and operator validation, but it
has too much environmental dependency to live in the fast smoke
suite.

### 15.6.3 Prerequisites

- Go toolchain
- Docker is **not** required.
- `make`, and Node.js with npm (used to build the UIs; the npm registry
  must be reachable; `HTTP3_SMOKE_SKIP_BUILD=1` skips the build)
- `curl`, `jq`, `python3`, `rsync`, `install`
- Local UDP loopback is available.

### 15.6.4 Recommended timing

Run it after any of:

- Changes under `server.http3.*`.
- Changes to built-in TLS listener behavior.
- Changes to how `Alt-Svc` is handled.
- Startup-time changes that could affect the HTTPS / HTTP/3 listener
  pair.

It is also a good fit before announcing **`tukuyomi` as a direct
HTTPS / HTTP/3 entrypoint**. Smoke usually passes in a setup with a
fronting LB; for direct exposure it pays to run this once.

## 15.7 Recap

- Enable built-in TLS with `server.tls.enabled=true`. TLS is required
  for `http3.enabled=true`. HTTP/3 uses **the same numeric port over
  UDP**.
- ACME auto TLS is configured on TLS bindings. **Port 80 reachability is
  required** for HTTP-01, and the certificate cache lives under the
  `acme/` namespace of `persistent_storage`.
- Inbound timeouts are bounded by **six settings**:
  `read_header_timeout_sec` / `read_timeout_sec` /
  `write_timeout_sec` / `send_timeout_sec` / `idle_timeout_sec` /
  `graceful_shutdown_timeout_sec`.
- For direct HTTP/3 exposure, **open both TCP and UDP**.
- Validate HTTP/3 via the dedicated **`make http3-public-entry-smoke`**.
  Do not mix it into the fast smoke suite.

## 15.8 Bridge to the next chapter

Part VI has two more chapters. Chapter 16 covers an optional feature
that is OFF by default in normal Web / VPS deployments — **IoT / Edge
device enrollment (`device-auth-enrollment`)**. It is the procedure
for deployments that require a device identity approved by Tukuyomi
Center. Chapter 17 builds on it and covers **Remote SSH**.
