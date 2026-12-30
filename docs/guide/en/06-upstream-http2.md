# Chapter 6. Upstream HTTP/2 and h2c

Chapter 5 built the routing picture; this chapter covers **which HTTP
protocol tukuyomi speaks to the chosen upstream**.

Specifically:

- The runtime-wide switches `force_http2` and `h2c_upstream`.
- Per-named-upstream control via `upstreams[].http2_mode`.
- How to compose mixed topologies that contain both HTTP and HTTPS
  upstreams.

The defining feature of tukuyomi here is that **how strongly to require
HTTP/2** and **whether to speak cleartext or TLS** are layered choices
that you make per layer.

## 6.1 The modes

`tukuyomi` has carried `force_http2` for a long time, but it was
frequently misread as "a switch that **strictly pins** to HTTP/2". The
current operator model splits the question into three modes.

### 6.1.1 `force_http2=false`

- Use the **Tukuyomi native HTTP/1.1 upstream transport** for dial,
  TLS, request write, response parse, connection reuse, trailers, and
  Upgrade tunnel.
- HTTPS upstreams **stay HTTP/1.1** unless the chosen upstream mode
  explicitly requires HTTP/2.
- HTTP upstreams stay HTTP/1.1.

This is the "do not require HTTP/2 runtime-wide" value, and it applies when
the key is not set. The bundled seed configuration sets `force_http2=true`.

### 6.1.2 `force_http2=true`

- Use the **Tukuyomi native HTTP/2 upstream transport** during HTTPS
  ALPN negotiation.
- Offer `h2` and `http/1.1` explicitly. If the upstream does not pick
  `h2`, **do not implicitly hand off to Go's client transport**;
  **explicitly fall back** to the native HTTP/1.1 transport.
- This biases HTTPS upstreams toward HTTP/2 more strongly. **It does
  not guarantee that every upstream request is HTTP/2.**

So the behavior is "HTTPS upstreams take HTTP/2 if ALPN selects `h2`,
otherwise HTTP/1.1".

### 6.1.3 `h2c_upstream=true`

- Switch the upstream transport to **Tukuyomi native prior-knowledge
  cleartext HTTP/2**.
- The scope is **all upstream traffic in the runtime**:
  - The primary upstream
  - Named upstreams
  - Active health checks
- Every configured upstream **must** use the `http://` scheme.
- Cannot be combined with upstream TLS settings (runtime-wide or per
  upstream) or with `upstreams[].http2_mode`.
- A single runtime **cannot** mix `http://` and `https://`.

`h2c_upstream` is for the case where a **trusted internal network
explicitly expects cleartext HTTP/2 on the upstream side**. It is not
the HTTP/1.1 upgrade flavor; it speaks h2c with prior knowledge.

## 6.2 Mixed topologies via explicit upstream mode

When you want **HTTPS + ALPN and cleartext HTTP/2 in the same runtime**,
keep `h2c_upstream=false` and specify the mode close to the target.
This is the recommended pattern today.

### 6.2.1 `http2_mode` on a named upstream

Use `upstreams[].http2_mode`:

```json
{
  "upstreams": [
    { "name": "tls-app", "url": "https://tls.internal:8443", "enabled": true, "http2_mode": "force_attempt" },
    { "name": "h2c-app", "url": "http://h2c.internal:8080",  "enabled": true, "http2_mode": "h2c_prior_knowledge" }
  ]
}
```

`http2_mode` takes one of three values:

| Value | Behavior |
|---|---|
| `default` | Inherit the runtime-wide mode. With `force_http2=false`, use the native HTTP/1.1 transport. |
| `force_attempt` | Use the Tukuyomi native HTTP/2 ALPN transport; explicitly fall back to native HTTP/1.1 when ALPN does not select `h2`. |
| `h2c_prior_knowledge` | Use the Tukuyomi native cleartext HTTP/2 transport. Requires `http://` upstream. |

The named-upstream mode is honored consistently by active health checks,
passive health, retry, and the `/status` backend information.
Active health checks that use `health_check_headers`,
`health_check_expected_body` or `health_check_expected_body_regex` also
follow the mode of the chosen backend.

Set the mode on the upstream, not on the route: the validation rejects a
route whose `action.upstream_http2_mode` is anything but `default`.

### 6.2.2 Upstream TLS controls

HTTPS upstream TLS behavior is set in two layers — runtime-wide
defaults and per-named-upstream overrides.

Runtime-wide defaults:

- `tls_insecure_skip_verify`
- `tls_ca_bundle`
- `tls_min_version`
- `tls_max_version`
- `tls_client_cert` / `tls_client_key`
- `upstream_keepalive_sec`

Per-named-upstream overrides:

- `upstreams[].tls.server_name`
- `upstreams[].tls.ca_bundle`
- `upstreams[].tls.min_version`
- `upstreams[].tls.max_version`
- `upstreams[].tls.client_cert`
- `upstreams[].tls.client_key`

A configuration that sets TLS 1.2+ runtime-wide while overriding a
specific `payments` upstream to require TLS 1.3 with a client cert
might look like this:

```json
{
  "tls_ca_bundle": "/etc/tukuyomi/pki/root-ca.pem",
  "tls_min_version": "tls1.2",
  "upstreams": [
    {
      "name": "payments",
      "url": "https://payments.internal:9443",
      "enabled": true,
      "http2_mode": "force_attempt",
      "tls": {
        "server_name": "payments.internal",
        "ca_bundle": "/etc/tukuyomi/pki/payments-ca.pem",
        "min_version": "tls1.3",
        "client_cert": "/etc/tukuyomi/pki/payments-client.pem",
        "client_key": "/etc/tukuyomi/pki/payments-client.key"
      }
    }
  ]
}
```

TLS rules:

- The runtime-wide TLS defaults apply to HTTPS upstreams; per-named
  overrides take precedence.
- Per-upstream TLS settings apply **only to `https://` upstreams**.
- `h2c_prior_knowledge` is `http://` only and ignores upstream TLS
  settings.

## 6.3 Runtime visibility

The Status API surfaces the current HTTP/2 / h2c-related settings:

- `proxy_force_http2`
- `proxy_h2c_upstream`
- `proxy_upstream_http2_mode`
- `proxy_upstream_keepalive_sec`

`proxy_upstream_http2_mode` takes one of:

- `default`
- `force_attempt`
- `h2c_prior_knowledge`

## 6.4 Operator guidance

If you are unsure how to compose a mixed topology, start from these
defaults:

- For a simple runtime-wide HTTPS tweak, use `force_http2=true`.
- Use `h2c_upstream=true` only when **every upstream in the runtime**
  speaks cleartext HTTP/2.
- For HTTP / HTTPS mixed topologies, keep `h2c_upstream=false` and use
  **`upstreams[].http2_mode`**.
- Retry, passive health, active health checks (including
  header-augmented and body-match checks) follow the same transport
  mode as the chosen live target.
- `upstream_keepalive_sec` controls TCP keepalive for HTTP/1.1 / HTTPS
  / h2c upstream dials. Confirm the effective value via `/status`
  after a reload.
- Before an idle pooled HTTP/1 upstream connection is reused, tukuyomi
  checks that the upstream has not closed it, so a request after an
  idle gap opens a new connection instead of failing. A connection the
  upstream closes between that check and the request, or one a NAT or
  firewall drops silently, can still fail: keep `idle_conn_timeout`
  (default 90 seconds) shorter than the upstream's keep-alive timeout,
  and keep TCP keepalive on.
- The Gateway closes idle HTTP/1 and HTTP/2 upstream connections after
  `idle_conn_timeout`. HTTP/2 PING frames leave this timer running.
  Connections retired on reload and those that receive GOAWAY close when
  their last request finishes.
- At `max_conns_per_host`, waiting requests can use an HTTP/2 connection
  as soon as it has room for more streams.
- If another request has taken the last slot for a recovery probe, the
  Gateway tries the next candidate. Skipped candidates do not count
  toward the retry limit.
- Retries (`retry_attempts`, `retry_methods`) send the request again to
  another target of the pool, each target at most once; a route with a
  single upstream is never retried. A request is sent again only when its
  body can be read again: when `buffer_request_body` (a proxy-wide
  setting) is enabled, or when the request has no body. Otherwise
  the request is sent once and the first answer is returned. From 1.7.3,
  an HTTP/3 request with neither `Content-Length` nor `Content-Type` and
  no body (such as a browser `GET`) counts as a request without a body,
  whether or not the WAF inspects its path. It can be retried and can use
  the response cache.
- A request that an HTTP/2 upstream reports as not processed (GOAWAY, or
  `REFUSED_STREAM`) is sent again without any `retry_attempts` setting: at
  once the first time, then after 10 ms, 20 ms, 40 ms and so on, at most
  seven times and for less than a second in total. A request whose body cannot
  be read again is not sent again, nor is the first request of a connection
  that got a GOAWAY with an error code. A request that the upstream may have
  processed is sent again once, as `net/http` does, only if all of these hold:
  another request was sent on the connection before it, the connection ended
  before any byte of the response, the request has no body, and its method is
  `GET`, `HEAD`, `OPTIONS` or `TRACE` or it carries an `Idempotency-Key` or
  `X-Idempotency-Key` header. A new request tries the open HTTP/2 connections
  oldest first. The connection that a resend tries first moves on by one with
  each resend, those of other requests included, so that the requests refused
  by an upstream that ends a connection after a number of requests, such as
  nginx with `keepalive_requests`, do not all go to the connection that it ends
  next.
- A request without a body is sent to the upstream without body framing:
  no empty chunked body to an HTTP/1 upstream and no empty DATA frame to
  an HTTP/2 upstream. `POST`, `PUT` and `PATCH` without a body carry
  `Content-Length: 0`.
- Request trailers are not forwarded by default: they arrive after the body, when
  the WAF has decided and the request is already at the upstream. Set
  `server.forward_request_trailers=true` if an application reads them. (Versions
  1.7.4 to 1.7.6 always forwarded those of HTTP/2 and HTTP/3 clients. Response
  trailers, which gRPC uses, are not affected.)
- When forwarding trailers to an HTTP/2 upstream, the Gateway returns
  `400` for forbidden trailer names such as `Te` and `Keep-Alive`.
- With that setting, trailers that an HTTP/2 or HTTP/3 client announces in the
  `Trailer` header are forwarded to an HTTP/2 or HTTP/1 upstream, whether or not the request
  has body data. The Gateway reads their values when the body ends, so they
  can carry a value that the client knows only then, such as a checksum or a
  final status. A request that announces trailers goes to an HTTP/1 upstream
  as a chunked body and to an HTTP/2 upstream without a `content-length`
  field. Trailers that the client does not announce may not reach the
  upstream. A request that announces none keeps the framing that the client
  sent. Trailers of an HTTP/1 client are not forwarded.

## 6.5 Bridge to the next chapter

We have now covered tukuyomi's **routing and upstream transport** in
full.

Part IV — "WAF and request security" — covers how to **operationally
tune Coraza + CRS false positives** in Chapter 7, the AI-assisted
**FP Tuner API** in Chapter 8, and the **request-time security plugin
model** in Chapter 9.
