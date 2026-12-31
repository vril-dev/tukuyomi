[English](device-auth-enrollment.md) | [日本語](device-auth-enrollment.ja.md)

# IoT / Edge Device Enrollment

This document covers the current Tukuyomi Gateway to Tukuyomi Center device
enrollment workflow.

The current implementation registers a Gateway-owned device identity with
Center approval and lets the Gateway publish a signed configuration snapshot to
Center after approval. It does not mean every Web/VPS deployment should enable
IoT / Edge mode; leave it off unless the deployment needs edge/device-oriented
controls.

## Roles

- Center issues enrollment tokens and approves or rejects pending device
  enrollment requests.
- Gateway owns the local device identity, private key, and enrollment request.
- The enrollment token is a temporary registration secret. Gateway sends it once
  to Center and does not store it locally.

## Operator Flow

1. Start or open Center.
2. Open `Device Approvals`.
3. Create an enrollment token with `Create enrollment token`.
4. Copy the token immediately. Center does not show the full token again.
5. Open Gateway `Options`.
6. Enable `IoT / Edge Mode`.
7. Save the mode and restart Gateway so the running process loads
   `edge.enabled=true`.
8. In `Center Enrollment`, enter the Center URL and enrollment token.
9. Leave `Device ID` empty unless you need a stable operator-chosen ID.
10. Keep `Key ID` as `default` unless you intentionally manage multiple keys.
11. Submit `Request Center approval`.
12. Return to Center `Device Approvals`.
13. Approve or reject the pending device.

If approval would replace a registered device's public key, the pending list
shows a warning with its `Device ID`. Check the fingerprint with the Gateway
operator before approving the change. On every database,
`GET /devices/enrollments?status=pending` on the Center management API
identifies the affected device in `replaces_device_id`.

Use the exact registered ID when enrolling the same device again. If MySQL
treats two different spellings as equal, for example because it ignores case
or accents, Center refuses approval with HTTP `409` and leaves the device
unchanged. Choose a distinct ID for a new device.

After the request is sent, Gateway status moves to `pending` until Center
approval is completed.

When `edge.enabled=true` and device approval is required, Gateway public proxy
traffic is locked unless the local Center status is `approved`. A pending,
rejected, revoked, product-changed, failed, unknown, or missing identity returns
`503` on the proxy request path. Normal Web/VPS deployments keep
`IoT / Edge Mode` off and are not affected.

The proxy uses approval changes written by this Gateway immediately.
Changes made by another process to the same local database can take up to
one second to take effect. The interval for polling Center is separate.

After approving a device in Center, Gateway refreshes the local cached status by
polling Center. The default interval is 30 seconds and is controlled by
`edge.device_auth.status_refresh_interval_sec`; set it to `0` only when you want
manual refresh behavior. You can also run `Check Center status` from Gateway
`Options > Center Enrollment` to refresh immediately. This same signed status
path is used later for approval revocation and product ID/token switching:
Center owns the current authorization state, and Gateway locks the proxy for any
non-`approved` status after it refreshes that state.

## Center Device Views

After a device is registered, Center `Device Approvals > Registered devices >
Manage` enters a selected-device menu. `Device Status` shows approval state,
last status check, Gateway platform details, and config snapshot history. Use
that snapshot table to view or download the bounded, redacted Gateway JSON
payload.

`FP Tuner` shows what the WAF of the Gateway blocked lately, when the Gateway is
set to send it. You can start a proposal for an exclusion there and approve it. See
`WAF Blocks in Center` in `docs/operations/fp-tuner-api.md`.

`Runtime` shows the Gateway runtime deployment target, runtime inventory,
pending runtime requests, and compatible artifacts. Gateway reports platform
metadata and runtime inventory during the signed status polling path, so Center
can match artifacts to the device OS, architecture, distro, and distro version.

Center runtime builds require builder support on the Center host, such as the
Docker-backed PHP-FPM/PSGI build flow. Gateway does not need Docker for Center
deployment: it receives a pending request during polling, validates artifact
metadata and target, downloads the compressed artifact, and installs or removes
the runtime locally.

Center keeps the archive of each artifact as a file next to its database
record, by default under `data/persistent/center/runtime-artifacts/`. Back up
these files together with the database. The Gateway cannot install an artifact
whose archive is missing or damaged.

To restore the file, import the original archive again with
`POST /center-api/runtime-artifacts/import`
(put the archive in `artifact_b64` in the JSON body). Center checks the size and
hash and returns `duplicate` because the record already exists. A rebuild with
the same revision but a different hash cannot restore the file. The Center UI
has no import and offers no download of artifacts built by Center. Restore
those files from backup.

To free the space of an artifact that you no longer need, delete it with
`POST /center-api/runtime-artifacts/<artifact revision>/delete`. The Center UI has
no button for this. An artifact that is assigned to a device answers `409`. A
Gateway that has installed the artifact keeps its runtime.

Runtime requests are a delivery queue. A request can be canceled before Gateway
picks it up; after dispatch, the Gateway-side apply status and runtime
inventory are authoritative. Runtime removal is guarded on both sides: Center
only enables removal from the latest reported usage state, and Gateway checks
Runtime App references plus running processes again immediately before deleting
local runtime files.

When a runtime is running, Gateway stops it for the installation and starts it
again afterwards. If the installation fails after the stop, Gateway starts the
runtime again and reports the failure in the apply status.

`Runtime App Deploy` is an experimental selected-device page for small
application package delivery to `php-fpm`, `psgi`, and `daemon` Runtime Apps.
Center stores deployment profiles, immutable ZIP packages, package file
manifests, diff previews, and deployment history. Gateway receives one pending
app deployment request during polling, downloads the signed package, stages a
full replacement release, switches the app-level `current` symlink, then reloads
or restarts the runtime when requested.

To restore a missing or damaged app package, upload the original ZIP again
for the same device and app. Center keeps the package revision. A ZIP with a
different hash creates a separate revision.

Each profile can contain multiple logical roots. The Gateway still switches only
one app-level symlink:

```text
data/app-deployments/<app-id>/current
```

For example, PHP-FPM commonly maps package `public/` to `current/public`. PSGI
can map package `app/` and `static/` to separate runtime fields under the same
`current` release. Daemon apps map package `app/` to `current/app`. Gateway
blocks deploy and rollback if the Runtime App no longer points at the expected
managed paths, so Center cannot replace an arbitrary path.

A separate `run_user` can enter a newly deployed release directory.
The Gateway sets mode `0755` on that directory and on the top-level
directory of each PHP-FPM or PSGI bundle it installs from Center.
This includes a release that an earlier version left closed and that is
deployed again. The directories above it keep their mode, so check that
`run_user` can enter them.

After baseline adoption or the first successful Center-managed deploy, Gateway
rewrites the matching Runtime Apps binding to the managed path. For PHP-FPM,
that usually means `document_root` changes from the original source under
`data/runtime-sites/<app-id>/...` to:

```text
data/app-deployments/<app-id>/current/public
```

For PSGI, `app_root` and/or `document_root` are rewritten to the corresponding
`current/<runtime-subpath>` entries. For daemon apps, `app_root` is rewritten to
`data/app-deployments/<app-id>/current/app`, and configured `persistent_paths`
are symlinked to stable directories under
`data/app-deployments/<app-id>/persistent/`. The original
`data/runtime-sites/<app-id>/...` directory is the baseline source only; editing
it later does not update the Center-managed Runtime App. Make subsequent changes
by uploading a new Center package, or intentionally move the Runtime App binding
back to a local path before returning to local-only management.

For a daemon, set `command` to a regular file inside `app_root`. If a link
leads outside that directory, including into persistent storage, the Gateway
stops deployment before switching releases.

Baseline adoption only reads Gateway-local relative paths under
`data/runtime-sites/`. Move or copy the source tree there before adopting an
app into Center management.

Baseline adoption is explicit. Center must create an adoption request before a
Gateway uploads current source as the first Center-known package. Manual
rollback is done by choosing an older saved package, reviewing the diff, and
confirming the rollback request; there is no automatic rollback.

Center exposes this page only when
`TUKUYOMI_CENTER_EXPERIMENTAL_APP_DEPLOY_ENABLED` is enabled. The flag keeps the
experimental app-delivery surface separate from the core enrollment and runtime
artifact flow.

## Preview URLs

For fleet preview, keep both preview databases if you need to preserve Gateway
settings and Center tokens/approvals across restarts:

```bash
GATEWAY_PREVIEW_PERSIST=1 CENTER_PREVIEW_PERSIST=1 make fleet-preview-up
```

To preview the same shape as `INSTALL_ROLE=center-protected`, start fleet
preview with Center protected mode:

```bash
CENTER_PROTECTED_PREVIEW=1 \
GATEWAY_PREVIEW_PERSIST=1 \
CENTER_PREVIEW_PERSIST=1 \
make fleet-preview-up
```

In this mode, Center still runs as a separate preview process, but Gateway seeds
`/center-ui`, the operator-facing `/center-manage-api`, and the
Gateway/device-facing `/center-api` path to the Center preview over the shared
Docker preview network. Remote Gateways poll below `/center-api/v1`. Open
Center through Gateway at
`http://localhost:9090/center-ui`. Protected preview also enables Gateway
IoT / Edge mode and bootstraps the matching Center approval against the preview
Center DB.

`CENTER_PREVIEW_API_BASE_PATH` controls the Center UI management API path, and
`CENTER_PREVIEW_GATEWAY_API_BASE_PATH` controls the public Gateway/device API
path.

With `GATEWAY_PREVIEW_PERSIST=1`, those protected routes are seeded only when
the Gateway preview DB is created. If an existing persistent Gateway preview DB
is already present, reset that preview DB or add the routes from `Proxy Rules`.

When Gateway runs inside the preview container, do not use
`http://localhost:9092` as the Center URL. Inside the Gateway container,
`localhost` points back to Gateway itself.

Use the host-reachable Center URL instead:

```text
http://host.docker.internal:9092
```

If the Docker runtime does not provide `host.docker.internal`, configure the
preview/container host-gateway mapping or use a reachable Center address. The
Gateway preview sets `admin.allow_insecure_defaults` to `true`, so it accepts this
`http://` address.

## Center URL Rules

Gateway accepts an HTTPS Center URL with no userinfo credentials. `http://` is
accepted only for `localhost` and loopback addresses. For a local test on another
address, set `admin.allow_insecure_defaults` to `true` in `conf/config.json` and
restart Gateway. Over HTTP, anyone on the path could change the replies of
Center, and those replies install configurations and programs on the Gateway.

The path can be empty, `/`, or `/v1/enroll`, or it can be the base path of the
Center's Gateway API (`/center-api` by default) or of a reverse proxy in
front of the Center. A trailing `/v1/enroll` is removed. A query or a fragment
is not accepted. Gateway normalizes the enrollment request to Center
`/v1/enroll`.

Gateway follows a redirect only to the same scheme, host and port as the
Center URL. Any other redirect fails the enrollment, so if an `http://`
address redirects to `https://`, enter the `https://` URL.

After the enrollment, Gateway sends its status, uploads and downloads to the same
Center URL. Gateway follows a redirect of those requests only to the same
scheme, host and port, or from `http://` to `https://` on the same host name.
Any other redirect fails the request with an error that names the redirect:
the requests carry a signature and often a body, which must not reach another
host. A `301`, `302` or `303` redirect of a POST request also fails, because
the request would arrive as a GET without its body; `307` and `308` keep the
method and the body. Set the Center URL to the address that Center redirects
to.

### Change an http Center URL after an update

Before 1.8.0, Gateway accepted any `http://` Center URL. After the update, such a
Gateway no longer connects to Center: it takes no assignments and sends no
status. Its proxy and WAF keep working. `Options > Center Enrollment` shows the
reason and lets you enter the `https://` URL of the same Center:

1. Make Center reachable over HTTPS. If its certificate comes from a private CA,
   put the CA into `remote_ssh.gateway.center_tls_ca_bundle_file` of the Gateway and
   restart Gateway.
2. Open `Options > Center Enrollment`, enter the `https://` URL and click
   `Change Center URL`. Gateway asks Center for the device status at the new
   address and saves the address only when Center answers.

The host name or address must stay the same. The port can change, and the path can
be the saved one, none, or `/center-api`. When the certificate of Center names
another host, for example because the saved URL has an IP address, set
`remote_ssh.gateway.center_tls_server_name` to that name.

The device keeps its identity and its approval, and no enrollment token is needed.
The same request in the admin API is `POST /edge/device-auth/enroll` with only
`center_url` in the body.

To move the device to another host name, enroll it again. A Gateway that requires
approval stops its proxy until step 3 is done:

1. Set `admin.allow_insecure_defaults` to `true` in `conf/config.json` and restart
   Gateway, so that it reaches Center at the old address once more.
2. Revoke the device in Center, and click `Check Center status` on the Gateway.
3. Set `admin.allow_insecure_defaults` back to `false`, restart Gateway, and request
   the approval with the new URL and a new enrollment token.

## Identity and Fingerprint

Gateway generates an Ed25519 key pair when no local identity exists. The private
key is stored in the Gateway DB. The public key is sent to Center in the
enrollment request.

`Public key fingerprint` is:

```text
Ed25519 public key
 -> x509 PKIX DER
 -> SHA-256
 -> lowercase hex
```

It is the SHA-256 hash of the PKIX DER public key bytes, not the raw Ed25519
32-byte public key.

## Local Identity Constraints

Gateway currently owns one local device identity. If a local identity already
exists, a later enrollment request must use the same `Device ID` and `Key ID`;
otherwise Gateway rejects the request to avoid silently replacing the device
private key.

## Token Handling

- Treat enrollment tokens as secrets.
- For factory or rollout batches, always set `Expires at` and limit the use
  count to the number of devices. Without `Expires at`, Center gives a token no
  expiry, unless `Default token TTL days` under `Enrollment token defaults` in
  Center `Settings` is set (`0` by default).
- Leave tokens that have expired or used up their count as they are. They can
  no longer enroll a device, and the screen shows `Cannot enroll`. Revoke a
  token only when you must stop enrollment, for example when it has leaked.
- Revoking an enrollment token also revokes registered devices that were
  approved through that token. Center keeps those devices as audit records with
  status `revoked`; Gateway locks proxy traffic after the next `Check Center
  status`. Pending enrollment requests from that token are rejected at the same
  time, so they cannot be approved later. Pending and active Remote SSH
  sessions of those devices end at once. A revoked device does not come back
  until you create a new token, request approval again under `Center
  Enrollment` on that Gateway, and approve it in Center.
- A revoked or archived device still gets its state in the response to a status
  request, but Center no longer stores anything that it reports: the last seen
  time, the platform and runtime inventory and the apply status of proxy rules,
  WAF rules and app deployments stay as they were at the time of the revocation.
- Gateway stores the Center URL and local identity state, but not the enrollment
  token.
- Enrollment tokens are registration-time proof only. Runtime authorization is
  the Center device status cached by Gateway.

## Status Polling

Gateway never calls Center on each proxied request. The request path checks the
local cached device status only. The background poller updates that cache on a
bounded interval when all of the following are true:

- `edge.enabled=true`
- `edge.device_auth.enabled=true`
- `edge.device_auth.status_refresh_interval_sec > 0`
- a local device identity exists
- the local identity has a Center URL

The poller performs one immediate pass at startup and is woken immediately after
a successful enrollment request, so a newly enrolled Gateway does not wait for
the first interval before its initial Center status check.

Use a short interval for interactive approval/revocation workflows. Use a longer
interval if many Gateways report to one Center.

## Configuration Snapshot Sync

When the refreshed Center status is `approved`, Gateway builds a bounded,
redacted JSON snapshot of the current Gateway configuration and sends it to
Center over the same signed device channel. The snapshot is pushed only when its
revision changes.

This sync is deliberately outside the proxy hot path:

- Gateway does not call Center per request.
- The proxy request path reads only the local cached approval state.
- Snapshot push runs during the Center status refresh path after approval.
- A failed snapshot push records an error in Gateway device-auth status, but it
does not bypass device approval or unlock proxy traffic.

Center stores the latest snapshots per registered device. Operators can view or
download them from Center `Device Approvals > Registered devices > Manage >
Device Status > Config snapshots` when the device has published a snapshot.

The snapshot payload is capped at 2 MiB. It includes runtime/config domains that
are useful for fleet inspection and avoids storing enrollment tokens or local
device private keys.

Gateway replaces secrets with `[redacted]` before the snapshot leaves the
Gateway. A configuration domain without a redaction rule is not sent. The
rules cover these fields:

- `app_config`: the admin session secret, the security audit keys, the FP Tuner
  API key, the database DSN, and the user information and query of the
  endpoints of FP Tuner, tracing, S3 and Azure Blob storage.
- `proxy`: the user information and the query of an upstream URL and of the
  error redirect URL; the values of health check headers, of request headers
  set or added by a route, and of query parameters set or added by a route,
  when the name looks like a credential. The name is compared without regard to
  case and is masked if it contains one of `auth`, `token`, `secret`, `key`,
  `pass`, `pwd`, `pw`, `credential`, `cookie`, `session`, `sig`, `bearer`, `jwt`,
  `hmac`, `code`, `otp`, `private`, `sas` or `verify`; a name that only looks
  like one is masked as well and you type the value again.
- `sites`: the user information and the query of `default_upstream`.
- `notification_rules`: the webhook URL, the header values, and the SMTP user
  name and password.
- `bot_defense_rules`: `challenge_secret`.
- `ip_reputation_rules`: the user information and the query of feed URLs.
- `scheduled_tasks`: the values of `env`, and the `command` and `args`.
- `vhosts`: the values of `env`, `php_value` and `php_admin_value`, the `args`
  of a daemon, and the Basic authentication password hashes.

URLs keep scheme, host and path. Names of settings are matched without regard to
case. When Gateway cannot read a domain, the snapshot carries a short generic
text for it, not the error: the error of a configuration can contain its values.

When a Gateway is upgraded to a version that redacts these fields, it sends one
new snapshot, because the content of the snapshot changed. A snapshot that an
older Gateway sent may still hold secrets in clear text: delete it from the
`Config snapshots` table, and rotate the SMTP password, webhook
URLs and tokens, the bot defense challenge secret and the environment secrets
that were configured on Gateways that were registered with Center.

`Proxy Rules > Import current` shows `[redacted]` where a secret was removed.
Center does not build or assign proxy rules that still contain `[redacted]`: the
validation names the field, and you replace the marker with the actual value
first. A Gateway also refuses such a bundle, so a marker never overwrites the
secret that the Gateway holds.

This Center snapshot is not the same file as the Gateway Status `Download
config` export. The Status export is a seed/restore `config-bundle.json`
artifact, while the Center snapshot is a signed fleet-status payload with
device identity, revision metadata, and per-domain `etag`/`raw` entries.

## Signed Device Uploads

Gateway signs four uploads to Center in request headers as well as in the JSON
body: `/v1/device-config-snapshot`, `/v1/rule-artifact-bundle`,
`/v1/app-deploy-baseline-upload`, and `/v1/daemon-log-archive-upload`. Center
checks the headers, the device approval, and the signature before it reads the
body, and then checks that the body matches the signed content hash. The
headers are `X-Tukuyomi-Device-ID`, `X-Tukuyomi-Key-ID`,
`X-Tukuyomi-Public-Key-Fingerprint-SHA256`, `X-Tukuyomi-Timestamp`,
`X-Tukuyomi-Nonce`, `X-Tukuyomi-Content-SHA256`, `X-Tukuyomi-Body-Hash`, and
`X-Tukuyomi-Signature`. A reverse proxy between Gateway and Center must pass
them unchanged; the bundled `center-protected` Gateway route does.

`/v1/waf-blocks-upload` and `/v1/fp-tuner-result-upload`, which a Gateway uses only
with `fp_tuner.center_enabled`, are signed in the request headers alone. Center always
requires them there.

Gateways older than 1.6.7 sign only the JSON body. Center rejects their
uploads with `401` before it reads the body. Update those Gateways first, or set
`TUKUYOMI_CENTER_REQUIRE_SIGNED_DEVICE_UPLOAD_HEADERS=false` on Center until they
are updated. Center then accepts these uploads and logs a warning at most once a
minute.

Center accepts each signed request of a Gateway once. It stores the signature
until the time window of the request ends, and answers `409` when the same
request arrives again. Gateway signs a request anew each time it sends it.

## Stored Data in Center

For each device, Center keeps the newest 50 configuration snapshots and the newest
10 WAF rule bundles that the Gateway reported, besides those in use. It deletes
older ones when a new one arrives and when Center starts.

These items can be deleted from their tables. An item in use has no `Delete`
button, or the request answers `409`:

| Item | Page | Stays while |
| --- | --- | --- |
| Configuration snapshot | `Device Status` | it is the current one |
| Rule bundle of the proxy | `Proxy Rules` | it is assigned, or it is the last one that the device was asked to apply |
| WAF rule bundle | `WAF Rules` | it is assigned, the device runs it, or OpenAPI rules were deployed with it |
| App package | `Runtime App Deploy` | the device was asked to deploy it, or runs it |

The API path is the one of the item with `/delete` at the end, as a `POST`
request. A deleted item cannot be used for a rollback.

Center reads at most four configuration snapshot or rule artifact uploads and
one daemon log archive upload at the same time. Other uploads of those kinds
get `503` with `Retry-After`; Gateway keeps them pending and sends them again
on a later status refresh. Center reads one app deployment baseline upload at a
time, and up to eight more wait for up to five minutes. A baseline upload that
cannot wait gets `503`, which fails that adopt request, so request the adoption
again.

## Troubleshooting

- `connect: connection refused` with `localhost:9092`: Gateway is trying to
  reach itself inside the container. Use `host.docker.internal:9092` or another
  reachable Center address.
- `edge device authentication is not enabled in the running process`: save
  `IoT / Edge Mode`, then restart Gateway.
- `enrollment token is required`: paste a Center-created token into Gateway
  `Center Enrollment`.
- `center URL must use https`: see [Center URL Rules](#center-url-rules).
- `device request replay rejected` (`409`): the same signed request reached
  Center twice. Check whether a proxy between Gateway and Center sends requests
  again.
- `invalid enrollment token`: the token is wrong, revoked, expired, exhausted,
  or belongs to a different Center database.
- `local device identity already exists with a different device_id` (or `different key_id`): use
  the existing local identity values or reset the local Gateway identity state
  intentionally.
- `center status response exceeds the size limit`: Gateway reads at most 2 MiB
  of a status response and does not apply an assignment from a response that it
  could not read in full. A Center sends far less than that: the pre and post
  switch scripts of an app deployment are limited to 64 KiB each. Check what
  sits between Gateway and Center, and the size of the roots that the Gateway
  reports for the Runtime App.

For normal external Center enrollment, the supported operator entrypoint is
Gateway `Options > Center Enrollment` or the admin API behind that screen.
`INSTALL_ROLE=center-protected` and `CENTER_PROTECTED_PREVIEW=1` are local
same-owner exceptions that bootstrap Gateway identity and Center approval
without an enrollment token.
