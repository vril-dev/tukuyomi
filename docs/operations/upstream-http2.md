# Upstream HTTP/2 Modes

`tukuyomi` already supported HTTPS upstream HTTP/2 negotiation through `force_http2`, but that knob was easy to misread as a strict protocol switch. This document defines the current operator model, the runtime-wide cleartext extension, and the mixed-topology shape for named upstreams.

This page is about Gateway-to-upstream transport. Client-to-Gateway HTTP/2 is
configured separately with `server.http2.enabled` under the public HTTPS
listener settings.

## Modes

### `force_http2=false`

- Uses Tukuyomi's native HTTP/1.1 upstream transport for dial, TLS, request write, response parse, connection reuse, trailers, and Upgrade tunnels
- HTTPS upstreams stay on HTTP/1.1 unless the selected upstream mode explicitly requests HTTP/2
- HTTP upstreams remain HTTP/1.1

### `force_http2=true`

- Uses Tukuyomi's native HTTP/2 upstream transport for HTTPS ALPN negotiation
- Offers `h2` and `http/1.1` explicitly; if the upstream does not select `h2`, Tukuyomi falls back to the native HTTP/1.1 transport instead of silently delegating to Go's client transport
- This is a stronger preference for HTTPS upstreams, not a guarantee that every upstream request becomes HTTP/2

### `h2c_upstream=true`

- Switches the upstream transport to Tukuyomi's native prior-knowledge cleartext HTTP/2 transport
- Applies to all configured upstream traffic:
  - primary upstreams
  - named upstreams
  - active health checks
- Requires every configured upstream to use the `http://` scheme
- Cannot be combined with upstream TLS settings (runtime-wide or per upstream) or with `upstreams[].http2_mode`
- Does not support mixed `http://` + `https://` upstream topologies in one runtime

`h2c_upstream` is intended for trusted internal networks where the upstream explicitly expects cleartext HTTP/2. It is not an HTTP/1.1 upgrade mode.

## Mixed topologies with explicit upstream modes

If you need both HTTPS + ALPN and cleartext HTTP/2 in one runtime, keep `h2c_upstream=false` and configure the mode closer to the target.

### Named upstreams

Use `upstreams[].http2_mode`:

```json
{
  "upstreams": [
    { "name": "tls-app", "url": "https://tls.internal:8443", "enabled": true, "http2_mode": "force_attempt" },
    { "name": "h2c-app", "url": "http://h2c.internal:8080", "enabled": true, "http2_mode": "h2c_prior_knowledge" }
  ]
}
```

- `default` inherits the runtime-wide mode; with `force_http2=false`, it uses Tukuyomi's native HTTP/1.1 transport
- `force_attempt` uses Tukuyomi's native HTTP/2 ALPN transport, with explicit native HTTP/1.1 fallback when ALPN does not select `h2`
- `h2c_prior_knowledge` uses Tukuyomi's native cleartext HTTP/2 transport and therefore requires an `http://` upstream
- Active health checks, passive health state, retry attempts, and `/status` backend entries follow the named upstream mode
- Active health checks may also send `health_check_headers` and require `health_check_expected_body` or `health_check_expected_body_regex`; those checks use the same upstream mode as the selected backend

### Upstream TLS controls

Runtime-wide defaults:

- `tls_insecure_skip_verify`
- `tls_ca_bundle`
- `tls_min_version`
- `tls_max_version`
- `tls_client_cert` / `tls_client_key`
- `upstream_keepalive_sec`

Per-upstream overrides:

- `upstreams[].tls.server_name`
- `upstreams[].tls.ca_bundle`
- `upstreams[].tls.min_version`
- `upstreams[].tls.max_version`
- `upstreams[].tls.client_cert`
- `upstreams[].tls.client_key`

Example:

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

- Runtime-wide TLS defaults apply to HTTPS upstreams unless the named upstream overrides them
- Per-upstream TLS settings are valid only for `https://` upstreams
- `h2c_prior_knowledge` remains `http://` only and does not use upstream TLS settings

## Runtime visibility

Status API fields:

- `proxy_force_http2`
- `proxy_h2c_upstream`
- `proxy_upstream_http2_mode`
- `proxy_upstream_keepalive_sec`

`proxy_upstream_http2_mode` values:

- `default`
- `force_attempt`
- `h2c_prior_knowledge`

## Operational guidance

- Use `force_http2=true` for simple runtime-wide HTTPS tuning
- Use `h2c_upstream=true` only when every upstream behind the runtime is cleartext HTTP/2 capable
- For mixed HTTP/HTTPS upstream topologies, keep `h2c_upstream=false` and configure `upstreams[].http2_mode`
- Set the mode on the upstream, not on the route: the validation rejects a route whose `action.upstream_http2_mode` is anything but `default`
- Retry, passive health, and active health checks follow the same transport mode as the selected live target
- Header-based and body-matching health checks follow that same transport mode as well
- `upstream_keepalive_sec` controls the TCP keepalive interval used for HTTP/1.1, HTTPS, and h2c upstream dials; confirm the active value in `/status` after reload
- Before an idle pooled HTTP/1 upstream connection is reused, tukuyomi checks that the upstream has not closed it, so a request after an idle gap opens a new connection instead of failing. A connection that the upstream closes between that check and the request, or one that a NAT or firewall drops silently, can still fail: keep `idle_conn_timeout` (default 90 seconds) shorter than the upstream's keep-alive timeout, and keep TCP keepalive on
- Clients can receive an HTTP/1 upstream's response, such as `413`, while an upload is still in progress. If the response ends before the upload does, tukuyomi closes that upstream connection.
- Once tukuyomi has read the request, an HTTP/1 client can disconnect to cancel the upstream request or leave the connection queue. A client that closes only its sending side counts as disconnected. The cancellation does not trigger a retry or count against the upstream for passive health or the circuit breaker.
- Requests share an HTTP/2 connection to an upstream. A response that times out, an upload that stalls, a client that disconnects, or a response that a client does not read ends only that request, not the others on the connection. `response_header_timeout` is how long tukuyomi waits for the response headers after it has sent the whole request, body included. After a timeout it checks the connection with a PING and closes it when there is no answer.
- Requests that an upstream reports as not processed, with GOAWAY or `REFUSED_STREAM`, are sent again without any `retry_attempts` setting: the first time at once, then after a pause of 10 ms, 20 ms, 40 ms and so on (plus up to 10 %), at most seven times. The pauses add up to less than a second, so an upstream that refuses everything hardly delays the 502 answer or, with `retry_attempts`, the change to another upstream. The pause ends with the request, so a client deadline or disconnect stops it. A request whose body cannot be read again is not sent again: it fails. After a GOAWAY that carries an error code, the first request of the connection is not sent again
- A request that the upstream may have processed is sent again once, as `net/http` does, only if all of these hold: another request was sent on the connection before it, the connection ended before any byte of the response arrived, the request has no body, and its method is `GET`, `HEAD`, `OPTIONS` or `TRACE` or it carries an `Idempotency-Key` or `X-Idempotency-Key` header. Other requests fail
- A new request tries the open HTTP/2 connections to an upstream oldest first. The connection that a resend tries first moves on by one with each resend, those of other requests included, so that the requests that one connection refused do not all go to the connection that an upstream with a limit on the requests of a connection, such as nginx with `keepalive_requests`, ends next
- The Gateway closes idle HTTP/1 and HTTP/2 upstream connections after `idle_conn_timeout`. HTTP/2 PING frames leave this timer running. Connections retired on reload and those that receive GOAWAY close when their last request finishes.
- At `max_conns_per_host`, waiting requests can use an HTTP/2 connection as soon as it has room for more streams.
- If another request has taken the last slot for a recovery probe, the Gateway moves to the next candidate. Skipping a candidate before sending the request leaves the retry budget intact.
- Retries (`retry_attempts`, `retry_methods`) send the request again to another target of the pool, each target at most once; a route with a single upstream is never retried. A request is sent again only when its body can be read again: when `buffer_request_body` (a proxy-wide setting) is enabled, or when the request has no body. Otherwise the request is sent once and the first answer is returned. From 1.7.3, an HTTP/3 request with neither `Content-Length` nor `Content-Type` and no body (such as a browser `GET`) counts as a request without a body, whether or not the WAF inspects its path. It can be retried and can use the response cache
- A request without a body is sent to the upstream without body framing: no empty chunked body to an HTTP/1 upstream and no empty DATA frame to an HTTP/2 upstream. `POST`, `PUT` and `PATCH` without a body carry `Content-Length: 0`
- Request trailers are not forwarded by default: they arrive after the body, when the WAF has decided and the request is already at the upstream. Set `server.forward_request_trailers=true` if an application reads them. (Versions 1.7.4 to 1.7.6 always forwarded those of HTTP/2 and HTTP/3 clients. Response trailers, which gRPC uses, are not affected.)
- When forwarding trailers to an HTTP/2 upstream, the Gateway returns `400` for forbidden trailer names such as `Te` and `Keep-Alive`.
- With that setting, trailers that an HTTP/2 or HTTP/3 client announces in the `Trailer` header are forwarded to an HTTP/2 or HTTP/1 upstream, whether or not the request has body data. The Gateway reads their values when the body ends, so they can carry a value that the client knows only then, such as a checksum or a final status. A request that announces trailers goes to an HTTP/1 upstream as a chunked body and to an HTTP/2 upstream without a `content-length` field. Trailers that the client does not announce may not reach the upstream. A request that announces none keeps the framing that the client sent. Trailers of an HTTP/1 client are not forwarded
