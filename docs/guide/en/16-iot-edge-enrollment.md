# Chapter 16. IoT / Edge device enrollment

This chapter covers the optional **IoT / Edge device
enrollment (`device-auth-enrollment`)** feature. It is the workflow for
**registering a device identity from Tukuyomi Gateway with Tukuyomi
Center**, used by deployments that need edge / device controls.

## 16.1 When to enable this feature

A note up front:

> **You do not need to enable IoT / Edge mode on every Web / VPS
> deployment.**

Normal Web / VPS deployments can leave `IoT / Edge Mode` **OFF**.
Device authentication / Center approval covered here is for deployments
that need **a device identity confirmed centrally** —

- An **edge gateway** that obtains its identity at install time at the
  field site after factory shipment.
- **Fleet management** of many **IoT devices** under central approval.

For the general use case of "WAF + reverse proxy in front of the web",
you can skip this chapter.

![Center login screen](../../images/ui-samples/22-center-login.png)

## 16.2 Roles

Three actors run the workflow:

- **Center**
  - **Issues** enrollment tokens.
  - **Approves or rejects** pending device enrollment requests.
- **Gateway**
  - Owns the **local device identity**, the **private key**, and the
    **enrollment request**.
- **Enrollment token**
  - A temporary registration secret.
  - The Gateway sends it to the Center **once** and does **not store
    it locally**.

In short, the Gateway owns "**who am I (identity)**", and the Center
decides "**do I trust this Gateway**".

## 16.3 Operator flow

The flow alternates between the Center and the Gateway. Do not
shuffle the order.

![Center Device Approvals screen](../../images/ui-samples/24-center-device-approvals.png)

1. Open or start the Center.
2. Open `Device Approvals`.
3. Use **`Create enrollment token`** to generate an enrollment token.
4. **Copy the token immediately.** The Center does not show the full
   token again.
5. Open `Options` on the Gateway.
6. Enable **`IoT / Edge Mode`**.
7. Save the mode and **restart the Gateway** so the running process
   picks up `edge.enabled=true`.
8. Enter the **Center URL** and the **enrollment token** under
   `Center Enrollment`.
9. Leave `Device ID` **blank** unless you need a fixed ID.
10. Leave `Key ID` at **`default`** unless you intentionally manage
    multiple keys.
11. Run **`Request Center approval`**.
12. Return to `Device Approvals` on the Center.
13. **Approve or reject** the pending device.

Check the pending list before you approve a request. If approval would
**replace a registered device's public key**, the warning names that
device by its `Device ID`. Verify the fingerprint with the Gateway
operator and approve only if the key change is intentional.

When enrolling the same device again, enter its ID exactly as registered.
If MySQL treats different spellings as equal, for example `Edge-1` and
`EDGE-1`, the Center refuses approval with HTTP `409`. Give a new device
a distinct ID.

After submission, the Gateway's status sits at **`pending`** until the
Center approves it.

### 16.3.1 The proxy is locked until approved

When `edge.enabled=true` and device approval is required, **the
Gateway's public proxy opens only when the local Center status is
`approved`**.

The proxy uses approval changes written by this Gateway immediately.
Changes made by another process to the same local database can take up to
one second to take effect. The interval for polling Center is separate.

Specifically, in any of the following states, the proxy request path
**returns `503`**:

- `pending`
- `rejected`
- `revoked`
- `product_changed`
- `failed`
- unknown
- identity not configured

Normal Web / VPS deployments leave IoT / Edge mode OFF, so they **do
not hit this `503`**.

### 16.3.2 Status refresh after approval

![Center Status screen](../../images/ui-samples/23-center-status.png)

After the Center approves the device, the Gateway refreshes the local
cached status by polling the Center. The default interval is 30 seconds.
For an immediate refresh, return to `Options > Center Enrollment` on
the Gateway and run **`Check Center status`**. The Gateway sends a
**signed status request** to the Center and updates the locally cached
device status.

This status path is also used for future **revocation** and **product
ID / token rotation**. The current authorization state is **owned by
the Center**, and after refresh the Gateway **locks the proxy** if the
status is anything other than `approved`.

### 16.3.3 Center-managed device views

After a device is registered, use **`Device Approvals > Registered
devices > Manage`** to enter the selected device menu. The left
navigation then shows device-specific pages under `Device Approvals`.

![Center Device Status screen](../../images/ui-samples/26-center-device-status.png)

`Device Status` shows the approval state, last status check, platform
details reported by the Gateway, and the config snapshot history. The
snapshot table is the place to view or download the bounded, redacted
Gateway JSON payload.

The Gateway replaces secrets with `[redacted]` before it sends a snapshot:
notification credentials and header values, the bot defense challenge secret,
`env` values and arguments of scheduled tasks and virtual hosts, commands of
scheduled tasks, PHP settings of virtual hosts, credentials in upstream, feed
and endpoint URLs, credential-like proxy headers and query parameters, and the
secrets of the application settings. When the Gateway cannot read a
configuration, the snapshot says so in general terms and does not quote the
error. Snapshots that an older Gateway sent can still hold secrets in clear
text, so delete them from the table and rotate those secrets after the
upgrade. Center keeps the newest 50 snapshots of each device and deletes older
ones. When you import the current proxy rules on the `Proxy Rules` page, the
removed values appear as `[redacted]`. Replace each marker with the actual value
before you validate and assign the rules; Center and the Gateway both refuse
rules that still contain the marker.

This Center snapshot is not the same file as the Gateway Status
`Download config` export. The Status export is a seed/restore
`config-bundle.json` artifact; the Center snapshot is a signed
fleet-status payload with device identity, revision metadata, and
per-domain `etag`/`raw` entries.

![Center Runtime screen](../../images/ui-samples/27-center-runtime.png)

`Runtime` uses the Gateway-reported platform target to match runtime
artifacts. Center can build a PHP-FPM or PSGI runtime artifact for that
target, store it as a compressed artifact, and assign it to the
Gateway. Each build pulls the current official base image, so the
Center host needs access to the container registry (Docker Hub by
default). Existing compatible artifacts can also be assigned directly.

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

Runtime changes are not applied by the Center HTTP request itself.
They become **pending runtime requests**. The Gateway receives those
requests during the signed status polling path, validates the artifact
metadata and target, downloads the compressed artifact, and installs or
removes the runtime locally. A pending request can be canceled only
before the Gateway has picked it up. Removal is guarded twice: the
Center UI disables unsafe requests from the latest inventory, and the
Gateway checks Runtime App references and running processes again
before deleting local runtime files.

When a runtime is running, the Gateway stops it for the installation and
starts it again afterwards. If the installation fails after the stop,
the Gateway starts the runtime again and reports the failure in the
apply status.

`Runtime App Deploy` is an **experimental** Center device page for
small application package delivery to `php-fpm`, `psgi`, and `daemon`
Runtime Apps. Operators define deployment roots, upload a ZIP package
to Center, review the package-to-package diff, and then create a
one-shot deploy or rollback request. Optional pre-switch and post-switch
shell scripts run on the Gateway during that request. Each script runs in its
own process group with a timeout (60 seconds by default, 900 at most). A Gateway
that runs as root refuses a request that has a script. When the
timeout ends, the Gateway stops the whole group, children included. After a
script ends, the Gateway reads its output for 5 more seconds at most, so a
child that a script leaves running does not hold up the status refresh; do not
use a script to start a long-running service.

To restore a missing or damaged app package, upload the original ZIP again
for the same device and app. Center keeps the package revision. A ZIP with a
different hash creates a separate revision.

This page is intentionally Center-owned: package history, deployment
profiles, diff previews, and manual rollback choices live in Center,
while the Gateway only executes the validated request. Baseline
adoption is explicit; Center does not silently upload Gateway source
just because a device enrolled or reported a Runtime App.

Gateway uses one app-level deployment root:

```text
data/app-deployments/<app-id>/
  releases/<package-revision>/
  current -> releases/<package-revision>
  deploy-state.json
```

Multiple logical roots can live under that one `current` symlink. For
example, a PHP-FPM package may map `public/` to
`current/public`, while a PSGI package may map `app/` and `static/` to
`current/app` and `current/static`. A daemon package maps `app/` to
`current/app`. Gateway blocks deploy and rollback if the matching
Runtime App no longer points at the expected managed paths, so Center
cannot replace an arbitrary document root or app root. Rollback is
manual: choose an older saved package, review the diff, and confirm the
rollback request.

A separate `run_user` can enter a newly deployed release directory.
The Gateway sets mode `0755` on that directory and on the top-level
directory of each PHP-FPM or PSGI bundle it installs from Center.
This includes a release that an earlier version left closed and that is
deployed again. The directories above it keep their mode, so check that
`run_user` can enter them.

Once baseline adoption or the first Center-managed deploy succeeds, the
Gateway rewrites the matching Runtime Apps binding to the managed path.
For PHP-FPM, `document_root` typically moves from the original source
under `data/runtime-sites/<app-id>/...` to
`data/app-deployments/<app-id>/current/public`. For PSGI, `app_root`
and/or `document_root` move to the matching `current/<runtime-subpath>`
entries. For daemon apps, `app_root` moves to
`data/app-deployments/<app-id>/current/app`, and configured
`persistent_paths` are symlinked to stable directories under
`data/app-deployments/<app-id>/persistent/`. After that switch, the old
`data/runtime-sites/<app-id>/...` directory is only the source that was
adopted. Operators should upload a new package from Center for future
changes, or deliberately point Runtime Apps back at a local path before
leaving Center-managed deployment.

For a daemon, set `command` to a regular file inside `app_root`. If a link
leads outside that directory, including into persistent storage, the Gateway
stops deployment before switching releases.

Baseline adoption reads only Gateway-local relative paths under
`data/runtime-sites/`. Place the source tree under
`data/runtime-sites/<app-id>/` before adopting an app into Center
management.

For `daemon` Runtime Apps, Gateway also owns the supervisor log lifecycle.
The active log remains local at
`data/daemon-apps/<log-directory>/daemon-supervisor.log`. The directory name
includes a hash for app names containing spaces, for example. Check the
path on the Gateway's `/runtime-apps` page. Gateway rotates the log into
compressed archives before it can grow without bound. Standalone Gateways keep
those archives locally. Center-approved Gateways upload closed archives during
the signed status polling flow, and Center exposes them from the device's
`Runtime App Deploy` page for download or deletion. The active log file is not
uploaded while the daemon is still writing to it.

The feature is guarded by
`TUKUYOMI_CENTER_EXPERIMENTAL_APP_DEPLOY_ENABLED` on the Center side so
it can be removed from the operator surface without changing the core
Gateway / Center enrollment path.

`OpenAPI Rules`, in the main Center navigation rather than under a device,
turns an OpenAPI description into allow-list WAF rules. Center generates the
rule file and the JSON Schemas for request bodies, adds them to a device's
current WAF rule bundle, and queues the same WAF rule request as the
`WAF Rules` page. Start in detect mode, watch the logs, then switch to
enforce and deploy again. The checks, the overrides and the rule ID layout
are described in `docs/operations/openapi-allow-rules.md`. Rules generated
by 1.7.0 match no declared path on Gateways from 1.7.1, so enforce mode
answers `404` under the scope prefix there. Upgrade Center first, generate
and deploy the rules again, then upgrade the Gateways ("Upgrading from 1.7.0"
in the same document). Follow the same order for rules generated by 1.7.3 to
1.7.5: on Gateways from 1.7.6 they no longer reject an encoded slash or
backslash in the path ("Upgrading to 1.7.6").

Wait for an OpenAPI deployment to finish before sending another one to
the same device. While a request is pending, Center returns HTTP `409` for
a second deployment. Remove the rule set from every device before deleting it.

Rules generated from 1.7.3 onward check for bodies sent to operations
without a `requestBody`. The default `policy.undeclared_body: deny` returns
`400` in enforce mode. When regenerating a rule set, review detections
for missing `requestBody` declarations before enforcing it.

For uploads such as `application/octet-stream`, you can require
`Content-Length` per operation with `body.require_content_length: true`
to enforce the size limit. For HTTP/2 and HTTP/3, both body checks need
Gateway 1.7.3 or later to detect bodies without `Content-Length`.

Send `Content-Length: 0` to mark an empty body explicitly. When an HTTP/2
or HTTP/3 `POST`, `PUT` or `PATCH` of unknown length has a `Content-Type`
and the WAF does not inspect the body, both checks count the body as
present even if the stream ends empty. This includes unsupported types, inspection set
to `off` and paths whose bypass entry sets `request_body` to `skip`.

### 16.3.4 Signed uploads and the upgrade order

Configuration snapshots, rule artifacts, app deployment baselines, and
daemon log archives are the large uploads from a Gateway to Center. From
1.6.7, the Gateway signs each of them **in request headers as well as in the
JSON body**, so Center can check the device and its approval **before it
reads the body**. A reverse proxy between Gateway and Center must pass the
`X-Tukuyomi-*` request headers unchanged; the `center-protected` route does.

Gateways older than 1.6.7 sign only the body. Since 1.8.0, Center rejects
their uploads by default. **Update those Gateways before Center**, or set
`TUKUYOMI_CENTER_REQUIRE_SIGNED_DEVICE_UPLOAD_HEADERS=false` on Center until
every Gateway runs 1.6.7 or later. Gateways from 1.6.7 on and Center can be
updated in any order.

Center accepts each signed request once and answers `409` when the same
request arrives again.

Center also limits how many of these uploads it reads at the same time.
A snapshot, rule artifact, or log upload over the limit gets `503`, and the
Gateway sends it again on a later status refresh. Baseline uploads wait in a
short queue instead; one that cannot wait fails its adopt request, which then
has to be requested again.

## 16.4 Preview URLs

To preserve Gateway settings and Center token / approval state across
restarts during a fleet preview, **persist both preview DBs**:

```bash
GATEWAY_PREVIEW_PERSIST=1 CENTER_PREVIEW_PERSIST=1 make fleet-preview-up
```

To preview the same topology as `INSTALL_ROLE=center-protected`, enable
Center protected preview:

```bash
CENTER_PROTECTED_PREVIEW=1 \
GATEWAY_PREVIEW_PERSIST=1 \
CENTER_PREVIEW_PERSIST=1 \
make fleet-preview-up
```

In that mode, Center still runs separately, while Gateway seeds routes for
`/center-ui`, the operator-facing `/center-manage-api`, and the
Gateway/device-facing `/center-api` that forward to Center over the shared
Docker preview network. Remote Gateways poll under `/center-api/v1`.
Open Center through Gateway at `http://localhost:9090/center-ui`. Protected
preview also enables Gateway IoT / Edge mode and bootstraps the matching Center
approval against the preview Center DB.

`CENTER_PREVIEW_API_BASE_PATH` controls the Center UI management API path, and
`CENTER_PREVIEW_GATEWAY_API_BASE_PATH` controls the public Gateway/device API
path.

With `GATEWAY_PREVIEW_PERSIST=1`, these protected routes are seeded only when
the Gateway preview DB is created. If an existing persistent Gateway preview DB
is already present, reset that preview DB or add the routes from `Proxy Rules`.

If the Gateway is running inside a preview container, **do not point
the Center URL at `http://localhost:9092`**. Inside the Gateway
container, **`localhost` resolves to the Gateway itself**.

In preview, use a Center URL reachable from the host:

```text
http://host.docker.internal:9092
```

If your Docker runtime does not provide `host.docker.internal`,
**configure host-gateway mapping** on the preview / container side, or
specify a reachable Center address. The Gateway preview turns
`admin.allow_insecure_defaults` on, so it accepts this `http://` address.

## 16.5 Center URL rules

The Center URL accepted by the Gateway has constraints:

- **HTTPS**. `http://` is accepted only for `localhost` and loopback
  addresses, or with `admin.allow_insecure_defaults` set to `true` for a
  local test.
- **No userinfo credentials.**
- The path can be empty, `/`, or `/v1/enroll`, or it can be the base path of
  the Center's Gateway API (`/center-api` by default) or of a reverse proxy
  in front of the Center. A trailing `/v1/enroll` is removed. A query or a
  fragment is not accepted.
- The Gateway **normalizes the enrollment-request destination to
  `/v1/enroll`** on the Center.
- The Gateway follows a redirect only to the **same scheme, host and
  port** as the Center URL. Any other redirect fails the enrollment, so
  if an `http://` address redirects to `https://`, enter the `https://`
  URL.
- After the enrollment, the Gateway follows a redirect of its status,
  upload and download requests only to the same scheme, host and port, or
  from `http://` to `https://` on the same host name. A redirect to
  another host fails the request, and so does a `301`, `302` or `303`
  redirect of a POST request, which would arrive without its body.

Before 1.8.0, any `http://` address was accepted. After the update, a
Gateway with such an address **no longer connects to Center**, while its
proxy and WAF keep working. Make Center reachable over HTTPS, then open
`Options > Center Enrollment`, enter the `https://` URL and click
`Change Center URL`. The host name must stay the same. The approval stays,
and no enrollment token is needed.

## 16.6 Identity and fingerprint

If no local identity exists, the Gateway generates an **Ed25519 key
pair**:

- **Private key**: stored in the Gateway DB.
- **Public key**: sent to the Center in the enrollment request.

The `Public key fingerprint` format is:

```text
Ed25519 public key
 -> x509 PKIX DER
 -> SHA-256
 -> lowercase hex
```

That is, it is the **SHA-256 of the PKIX DER public-key bytes (lowercase
hex), not of the raw 32-byte Ed25519 public key**. Both sides compute the fingerprint
the same way so it can be confirmed at a glance.

## 16.7 Local-identity constraint

A Gateway currently owns **a single local device identity**. Once a
local identity exists, subsequent enrollment requests **must use the
same `Device ID` and `Key ID`**.

If a different value is supplied, the Gateway **rejects** the
enrollment request **rather than silently swapping the device private
key**. This is by design — to prevent an unnoticed key rotation.

## 16.8 Token handling

Operating policy for enrollment tokens:

- **Treat enrollment tokens as secrets.**
- For factory or rollout batches, **always set `Expires at`** and limit the
  use count to the number of devices. Without `Expires at`, Center gives a
  token no expiry, unless `Default token TTL days` under `Enrollment token
  defaults` in Center `Settings` is set (`0` by default).
- **Leave tokens that have expired or used up their count as they are.** They
  can no longer enroll a device, and the screen shows `Cannot enroll`.
  **Revoking a token also revokes every device approved with it: those
  devices change to `revoked`, each Gateway locks its public proxy (`503`) at
  the next status check, and their Remote SSH sessions end.** Revoke a token
  only when you must stop enrollment, for example when it has leaked. A
  revoked device does not come back until you create a new token, request
  approval again under `Center Enrollment` on that Gateway, and approve it in
  Center.
- **The Gateway stores Center URL and local identity state, but does
  not store the enrollment token.**
- An enrollment token is **proof at registration time** only;
  **runtime authorization is judged from the Center device status the
  Gateway caches**.

In other words, the enrollment token is **a one-shot key for initial
registration**, and it is not used in authorization decisions after
approval. Note that revoking the token changes the status of every device
approved with it to `revoked`.

## 16.9 Troubleshooting

Common errors and fixes seen in real deployments:

| Symptom | Cause and fix |
|---|---|
| `connect: connection refused` against `localhost:9092` | The Gateway is connecting to itself from inside the container. Use **`host.docker.internal:9092`** or another reachable Center address. |
| `edge device authentication is not enabled in the running process` | After saving `IoT / Edge Mode`, you have not **restarted the Gateway**. |
| `enrollment token is required` | The token created on the Center has not been pasted into **`Center Enrollment`** on the Gateway. |
| `invalid enrollment token` | The token is wrong, revoked, expired, has hit its use-count limit, or is for a different Center DB. |
| `local device identity already exists with a different device_id` (with a different `key_id`, the message ends in `different key_id`) | Use the existing local identity values, or **explicitly reset the local Gateway identity state**. |

For normal external Center enrollment, the supported operator entrypoint is
**`Options > Center Enrollment`** on the Gateway, or the admin API behind that
screen. `INSTALL_ROLE=center-protected` and `CENTER_PROTECTED_PREVIEW=1` are the
local same-owner exceptions: they bootstrap Gateway identity and Center approval
without an enrollment token.

## 16.10 Recap

- Normal Web / VPS deployments leave **IoT / Edge mode OFF**.
- Enrollment is a three-step pattern: **Center issues a token →
  Gateway requests approval → Center approves**.
- When `edge.enabled=true` and the device is unapproved, the
  Gateway's **public proxy returns `503`**.
- The Gateway generates an **Ed25519 key pair** locally. The
  fingerprint is **PKIX DER → SHA-256 → lowercase hex**.
- An enrollment token is **registration-time proof only**; runtime
  authorization comes from the Center-derived device status.

## 16.11 Bridge to the next chapter

Chapter 17 builds directly on the Center-managed device flow described here.
It covers **Remote SSH**: short-lived operator maintenance access through
Center, without opening an inbound SSH port on the Gateway.
