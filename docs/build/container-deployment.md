# Container Deployment

This guide is for container-first `tukuyomi` deployments such as:

- ECS
- AKS
- GKE
- Azure Container Apps
- generic Docker or Kubernetes environments

## Support Tiers

Treat container-platform support in three tiers.

### Tier 1: Mutable single-instance

This is the official supported path today.

- one deployment unit only
- one public `coraza` container
- one internal `scheduled-task-runner` sidecar
- shared writable paths for:
  - `/app/conf`
  - `/app/data/scheduled-tasks`
  - `/app/audit`
  - `/app/data/persistent` when using local `persistent_storage`
  - `/app/data/php-fpm` when bundled runtimes are used
  - `/app/db` when the database is SQLite
- live admin mutation is allowed

This is the path documented below for ECS, AKS, GKE, Azure Container Apps, and
generic container platforms.

### Tier 2: Immutable replicated rollout

This is not closed yet.

- multiple frontend replicas are a future official path
- config changes must happen by rollout, not by live admin mutation
- `admin.read_only=true` is required on those frontend replicas
- scheduled-task ownership must move to a dedicated singleton role instead of
  riding in every frontend replica

Until the rest of those guards are closed, do not treat replicated mutable
admin deployments as official.

### Tier 3: Distributed mutable cluster

This remains unsupported.

- no distributed config propagation
- no leader election
- no cluster-wide scheduler ownership
- no multi-writer mutable runtime model

## Official Topology Today

For container platforms, the current official topology is:

`client -> ALB/ingress/platform ingress -> coraza`

plus a sibling internal container:

`scheduled-task-runner`

Operational constraints:

- keep the deployment at one running unit only
- avoid overlapping revisions during rollout
- keep the writable runtime paths shared between `coraza` and
  `scheduled-task-runner`
- expose only the `coraza` container to the platform ingress or load balancer
- when the ingress or load balancer forwards HTTP without PROXY protocol (for example an ALB), set `server.forwarded_client_ip` with its address range so that rate limits and bot defense see each client; see "Client Address Behind Proxies" in the operator reference

## Split Public/Admin Listeners

When you need the public proxy listener on `:80` / `:443` but want admin UI/API
on a separate high port, set `admin.listen_addr` in DB `app_config`.

Sample:

- [config.split-listener.example.json](config.split-listener.example.json)

Operator contract:

- `server.listen_addr` remains the public listener
- `admin.listen_addr` moves admin UI/API/auth off the public listener
- `admin.external_mode` and `admin.trusted_cidrs` still decide who can reach
  the admin plane
- built-in TLS / HTTP redirect / HTTP/3 remain public-listener-only in this
  slice
- do not mistake split listeners for exposure control; port split and source
  guard solve different problems
- on container platforms, publish or route only the public listener unless you
  intentionally expose the admin listener on a private network path

## Container Reload / Rolling Update

Graceful process reload inside a container should be handled as a platform
rollout, not as in-container reexec.

- keep readiness pointed at the public listener
- for replicated frontends, start the new task/pod before removing the old
  one; the single-instance topology stops the old one first, because revisions
  must not overlap
- let the ingress or load balancer stop sending new connections to the old
  task/pod
- keep the old task/pod alive for at least `server.graceful_shutdown_timeout_sec`, plus 5 seconds when the supervisor runs in the container (`runtime.process_model` `supervised`), and raise the platform stop timeout (for example `stop_grace_period` in Compose) to match, because the platform ends the container when that timeout runs out
- do not rely on systemd socket activation inside ordinary Docker/Kubernetes
  containers
- HTTP/3 clients may reconnect during a task/pod replacement because QUIC
  connection continuity is not preserved across process replacement

## Replicated Immutable Shape

When you intentionally move toward replicated immutable frontends, split the
roles explicitly instead of copying the single-instance sidecar model.

Frontend replica role:

- serves HTTP only
- may run multiple replicas behind the platform ingress
- sets `admin.read_only=true`
- does not own scheduled-task execution

Dedicated scheduler role:

- stays singleton
- runs the same `run-scheduled-tasks` loop
- has no public ingress
- mounts the same source-of-truth paths as the frontend for:
  - `/app/conf`
  - `/app/data/scheduled-tasks`
  - `/app/audit`
  - `/app/data/persistent` when using local `persistent_storage`
  - `/app/data/php-fpm` when bundled runtimes are used

The frontends and the scheduler run on different hosts, so they need the same
MySQL or PostgreSQL database.

This does not imply distributed mutable runtime support. It only makes
scheduler ownership explicit when the frontend is replicated.

## Build Choices

There are two practical choices.

### 1. Use the repository Dockerfile directly

Refresh the embedded Gateway and Center UI first:

```bash
make build
docker build -f server/Dockerfile -t tukuyomi:local server
```

This path uses the repository Dockerfile and the prepared
`server/internal/handler/admin_ui_dist` and
`server/internal/center/center_ui_dist` trees.

### 2. Use a deployment Dockerfile that builds UI and binary from scratch

Sample:

- [Dockerfile.example](Dockerfile.example)

First set `admin.session_secret` in
`data/conf/config.json` to a random string of 16 or more characters. The
repository does not ship one, and the server does not start without it. The value ends up
in the image; in production, replace it with a `config.json` rendered at deploy
time.

Build:

```bash
docker build -f docs/build/Dockerfile.example -t tukuyomi:deploy .
```

This path builds the Gateway and Center UI in-image, builds the Go binary, copies runtime config, and installs CRS (the default version) during the image build. To pin another CRS version, add it as the second argument of the `stage_waf_rule_assets.sh` line in the Dockerfile. To update an existing deployment, see [Updating the OWASP CRS](binary-deployment.md#updating-the-owasp-crs).

## Deployment Artifact Render

For cloud/container platforms, render manifests for review instead of using the
host-mutating `make install` path:

```bash
make deploy-render TARGET=container-image IMAGE_URI=registry.example.com/tukuyomi:1.1.0
make deploy-render TARGET=ecs IMAGE_URI=registry.example.com/tukuyomi:1.1.0
make deploy-render TARGET=kubernetes IMAGE_URI=registry.example.com/tukuyomi:1.1.0
make deploy-render TARGET=azure-container-apps IMAGE_URI=registry.example.com/tukuyomi:1.1.0
```

Output goes to `dist/deploy/<target>/` by default.

- `container-image` writes the deployment Dockerfile plus a local build helper; it does not push to a registry
- `ecs` writes single-instance task/service artifacts plus replicated scheduler artifacts; it does not call AWS APIs
- `kubernetes` writes single-instance and dedicated scheduler YAML; it does not run `kubectl apply`
- `azure-container-apps` writes single-instance and scheduler singleton YAML; it does not call Azure APIs
- set `DEPLOY_RENDER_OVERWRITE=1` to replace an existing output directory

## Shared Writable Paths

Minimum writable paths for the official mutable single-instance path:

- `/app/conf`
- `/app/data/scheduled-tasks`
- `/app/audit`
- `/app/data/persistent` when `persistent_storage.backend=local`
- `/app/db` when `storage.db_driver=sqlite` (the default)

### Database

`/app/db/tukuyomi.db` is created inside the image. Without a volume on `/app/db` and
without MySQL / PostgreSQL, every replacement of the task or Pod returns the admin
users, the proxy settings, and your WAF rule changes to the state of the image
build, and `scheduled-task-runner` reads another database than `coraza`.

- **SQLite** needs a local disk or a block volume. It does not work reliably on
  a network file system such as EFS or Azure Files. A new Docker volume
  (`-v tukuyomi-db:/app/db`) starts with the database of the image. In Kubernetes
  and with a host directory the volume starts empty: the Kubernetes sample copies
  the database of the image into it with the init container `prepare-db`.
- **MySQL / PostgreSQL** is what the ECS and Azure Container Apps samples use. Set
  `WAF_STORAGE_DB_DRIVER` (`mysql` or `pgsql`) and `WAF_STORAGE_DB_DSN` for both
  containers. Prepare an empty database once, before the first start:

```bash
docker run --rm \
  -v "$PWD/conf/config.json:/app/conf/config.json:ro" \
  -e WAF_STORAGE_DB_DRIVER=pgsql \
  -e WAF_STORAGE_DB_DSN='postgres://user:password@db.example.internal:5432/tukuyomi' \
  tukuyomi:deploy sh -c '
    /app/scripts/stage_waf_rule_assets.sh /app/data/tmp/waf-import &&
    /app/tukuyomi db-migrate &&
    WAF_RULE_ASSET_FS_ROOT=/app/data/tmp/waf-import /app/tukuyomi db-import-waf-rule-assets &&
    /app/tukuyomi db-import'
```

  `db-import` replaces the settings in the database, so do not run it again for
  an update. The server brings the schema up to date when it starts.

### User of the container

The images run as the user and group `10001`, not as root. Directories that you
mount need that owner:

- host directory: `chown -R 10001:10001 <directory>`, or start the container with
  `--user <uid>:<gid>` of the owner. The Compose files of the repository use
  `PUID` and `GUID`
- Kubernetes: `securityContext.fsGroup: 10001`, as in the sample
- ECS with EFS: create the directories with owner `10001:10001`, or use an access
  point with that POSIX user
- Azure Files: `mountOptions` with `uid=10001,gid=10001`, as in the sample

Images before 1.8.0 ran as root. When you update such a deployment, change the
owner of the existing files first; otherwise the server stops because it cannot
write to its database.

To listen on a port below 1024, map it outside the container (for example
`-p 443:9443`), or allow it for the container
(`net.ipv4.ip_unprivileged_port_start=0`, which Docker sets by default).

Mount those from your platform unless you intentionally accept ephemeral local
state.

When you also use bundled PHP runtimes for `/options`, `/runtime-apps`, or scheduled
PHP CLI jobs, mount `/app/data/php-fpm` as well.
If internal response cache contents must survive node replacement, mount the
path configured by `cache_store.store_dir`, such as `/app/cache/response`. That
path is cache data, not runtime authority.

WAF/CRS import material is staged under `/app/data/tmp` and imported into DB
`waf_rule_assets`. Runtime loads active WAF/CRS assets from DB, not from a
mounted rules directory. Importing again replaces every WAF rule asset in the
DB, including rules edited in the UI; see
[Updating the OWASP CRS](binary-deployment.md#updating-the-owasp-crs) before
changing the CRS version of a running deployment.

## Config and Secrets

`tukuyomi` uses `conf/config.json` for DB connection bootstrap, then reads
operator-managed app/proxy config from normalized DB tables.

The deployment image built from [Dockerfile.example](Dockerfile.example) contains
no development admin account. For the first start with a DB that has no admin
users, supply `TUKUYOMI_ADMIN_BOOTSTRAP_USERNAME` and
`TUKUYOMI_ADMIN_BOOTSTRAP_PASSWORD` through your platform's runtime secret
injection. `TUKUYOMI_ADMIN_BOOTSTRAP_EMAIL` is optional. These settings create the
initial owner; they do not overwrite admin users already stored in an existing
DB. Build the image without owner credentials and supply them only at runtime.

Typical production pattern:

- render `conf/config.json` from your secret manager or config-management layer for `storage.db_driver`, `storage.db_path`, and `storage.db_dsn`
- mount or bake `seeds/conf/config-bundle.json` as the bundled empty-DB seed; configured files such as `conf/proxy.json` and policy files still override it
- run `make db-migrate`, then `make crs-install` to install/import WAF rule assets, then `make db-import` for the remaining seed material before first start. `db-import` does not re-import WAF rule assets
- treat `conf/sites.json`, `conf/scheduled-tasks.json`, and `conf/upstream-runtime.json` as empty-DB seed/export files; normalized DB rows are authoritative after bootstrap
- use runtime env injection only for:
  - `WAF_CONFIG_FILE`
  - `WAF_PROXY_AUDIT_FILE`
  - `TUKUYOMI_ADMIN_BOOTSTRAP_USERNAME`, `TUKUYOMI_ADMIN_BOOTSTRAP_PASSWORD`, and optional `TUKUYOMI_ADMIN_BOOTSTRAP_EMAIL` for the initial owner
  - `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, and `AWS_REGION` / `AWS_DEFAULT_REGION` only when `persistent_storage.backend=s3`
  - security-audit key env overrides when `security_audit.key_source=env`
- the embedded `Settings` page edits DB `app_config`; recreate/restart the container to apply listener/runtime/storage policy/observability updates

ACME is configured on the `TLS` page with a TLS binding using `mode=acme`.
ACME cache data lives in the `acme/` namespace of
`persistent_storage`. For a single-instance local backend, mount
`/app/data/persistent`; for replicated or node-replacement deployments, use the
S3 backend or an operator-managed shared mount. Azure Blob Storage and Google
Cloud Storage backends fail closed until their provider adapters are
implemented.
WAF log archives use the `log-archives/waf/` namespace in the same
`persistent_storage` backend.

Proxy engine selection is part of the same restart-required config surface:

```json
{
  "proxy": {
    "engine": {
      "mode": "tukuyomi_proxy"
    }
  }
}
```

- `tukuyomi_proxy` is the built-in engine and uses Tukuyomi's own response bridge while preserving the same parser, transport, routing, health, retry, TLS, cache, route response headers, 1xx informational responses, trailers, streaming flush behavior, native Upgrade/WebSocket tunnel, and response-sanitize pipeline
- the legacy `net_http` bridge has been removed; config validation rejects any engine value other than `tukuyomi_proxy`
- HTTP/1.1 and explicit upstream HTTP/2 modes use Tukuyomi native upstream transports; HTTPS `force_attempt` falls back to native HTTP/1.1 only when ALPN does not select `h2`
- Upgrade/WebSocket handshake requests stay inside `tukuyomi_proxy`; WebSocket frame payloads after `101 Switching Protocols` are tunnel data
- rebuild/restart the container and benchmark real traffic before production rollout
- `waf.engine.mode` currently accepts only the available `coraza` engine; `mod_security` is recognized as an unavailable future adapter and is rejected fail-closed until an adapter is compiled in

Keep these server-side:

- `admin.session_secret`
- initial owner bootstrap credentials, when you use `TUKUYOMI_ADMIN_BOOTSTRAP_USERNAME` / `TUKUYOMI_ADMIN_BOOTSTRAP_PASSWORD`
- optional security-audit encryption and HMAC keys
- when you intentionally prototype immutable replicated rollouts, set
  `admin.read_only=true` on the frontend replicas and move scheduled-task
  execution to a dedicated singleton role
- default `tukuyomi` posture is `admin.external_mode=api_only_external`; use `deny_external` when remote admin API access is unnecessary
- if you override to `full_external` on a non-loopback listener, treat front-side allowlists/auth as mandatory
- the default `admin.trusted_cidrs` trust every private address, so other hosts and containers of the same network reach the admin UI; see "Admin Surface Hardening" in the [operator reference](../operations/operator-reference.md#admin-surface-hardening) to narrow it, above all behind a load balancer
- widening `admin.trusted_cidrs` to public or catch-all networks also re-exposes the embedded admin UI/API to those sources and only triggers a warning
- base WAF and CRS assets are DB `waf_rule_assets` after import; image-baked files are seed material, not runtime authority
- managed bypass override rules are DB `waf_rule_assets` of kind `bypass_extra_rule`, and re-importing WAF rule assets replaces them; `extra_rule` values remain logical compatibility references

## Platform Mapping

All samples below assume the deployment image built from
[Dockerfile.example](Dockerfile.example), which installs the binary at
`/app/tukuyomi`.

If you instead use `server/Dockerfile`, replace scheduler-side
`PROXY_BIN=/app/tukuyomi` with `PROXY_BIN=/app/server`.

### ECS / Fargate

Use one task with two containers:

- `coraza`
- `scheduled-task-runner`

Keep the ECS service single-instance too:

- `desiredCount=1`
- no overlapping rollout
  - for example `minimumHealthyPercent=0`
  - and `maximumPercent=100`

Sample artifacts:

- [ecs-single-instance.task-definition.example.json](ecs-single-instance.task-definition.example.json)
- [ecs-single-instance.service.example.json](ecs-single-instance.service.example.json)

These samples use a PostgreSQL database (`WAF_STORAGE_DB_DSN` from a secret, see
[Database](#database)) and separate EFS-backed mounts for:

- `/app/conf`
- `/app/data/scheduled-tasks`
- `/app/audit`
- `/app/data/persistent`
- `/app/data/php-fpm`

The task-definition sample also declares `9091/tcp` for `admin.listen_addr`.
Keep the ECS service load balancer pointed at `9090` unless you intentionally
add a private admin target group or internal service path for `9091`.

If you later split to replicated immutable frontends:

- keep the public frontend service read-only with `admin.read_only=true`
- keep scheduler ownership out of the frontend task set
- run scheduled tasks from one dedicated scheduler task instead of every
  replica

Dedicated scheduler artifacts:

- [ecs-replicated-frontend-scheduler.task-definition.example.json](ecs-replicated-frontend-scheduler.task-definition.example.json)
- [ecs-replicated-frontend-scheduler.service.example.json](ecs-replicated-frontend-scheduler.service.example.json)

### AKS / GKE / generic Kubernetes

Use one Deployment with:

- `replicas: 1`
- `strategy: Recreate`
- two containers in one Pod

`Recreate` matters here because the mutable single-instance model should not
briefly overlap two frontend Pods during rollout.

Sample artifact:

- [kubernetes-single-instance.example.yaml](kubernetes-single-instance.example.yaml)

The sample uses separate PVCs for:

- `tukuyomi-conf`
- `tukuyomi-db` (block storage, `ReadWriteOnce`)
- `tukuyomi-scheduled-tasks`
- `tukuyomi-audit`
- `tukuyomi-persistent`
- `tukuyomi-php-fpm`

The sample now includes:

- a public Service on `9090`
- an internal `tukuyomi-admin` Service on `9091`

Use the admin Service only on a private cluster network or behind a separate
internal ingress/LB path.

If you later introduce multiple frontend Pods:

- keep frontend Pods read-only with `admin.read_only=true`
- keep config changes rollout-driven
- move `scheduled-task-runner` to one dedicated singleton workload instead of
  colocating it in every replica

Dedicated scheduler artifact:

- [kubernetes-replicated-frontend-scheduler.example.yaml](kubernetes-replicated-frontend-scheduler.example.yaml)

### Azure Container Apps

Use one container app revision with:

- `activeRevisionsMode: Single`
- `minReplicas: 1`
- `maxReplicas: 1`
- two containers in the same revision

Sample artifact:

- [azure-container-apps-single-instance.example.yaml](azure-container-apps-single-instance.example.yaml)

The sample expects a PostgreSQL database whose DSN is a Key Vault secret (see
[Database](#database)), and Azure Files storage definitions already present in the
Container Apps environment for:

- `proxyconf`
- `proxyscheduledtasks`
- `proxyaudit`
- `proxypersistent`
- `proxyphpfpm`

Azure Container Apps still has one primary ingress target in the sample. When
you enable `admin.listen_addr`, keep that admin port private unless you add a
separate internal exposure path for it outside this first slice.

If you later experiment with multiple frontend instances:

- turn on `admin.read_only=true`
- keep only one scheduler owner
- do not let every frontend replica run scheduled tasks

Dedicated scheduler artifact:

- [azure-container-apps-scheduler-singleton.example.yaml](azure-container-apps-scheduler-singleton.example.yaml)

### Generic local or operator validation path

The repository compose path remains the local runnable reference for the same
topology. Set `admin.session_secret` in `data/conf/config.json` first, as for the
image build:

```bash
make compose-up
```

Use it to validate the topology locally before turning it into a platform
manifest.

## Typical Traffic Shape

Typical cloud path:

`client -> ALB/nginx/ingress -> tukuyomi container -> app container/service`

If a front layer exists, restrict the trusted proxy ranges in DB `app_config` to only that layer.

If `tukuyomi` itself is the direct public entrypoint and built-in HTTP/3 is enabled, open the listener port for both TCP and UDP.

## Notes

- the embedded Gateway and Center UI are produced during image build, not at runtime
- `scripts/install_crs.sh` can be run at image build time or startup time depending on your policy; it installs the default CRS version unless you pass another tag as its first argument
- to supply initial policy files without putting them in the image, mount `/app/conf`; they are read only when `db-import` runs, which replaces the DB contents with the values in the JSON. Change a running deployment through the admin UI or the API. WAF/CRS assets are imported from `/app/data/tmp` staging into DB
- the repository `docker-compose.yml` now provides a real scheduler sidecar service named `scheduled-task-runner` behind the `scheduled-tasks` profile
- the current sidecar model is explicit: a shell loop runs the image's proxy binary with `run-scheduled-tasks`, then sleeps until the next minute boundary
- failure policy is explicit too: if `run-scheduled-tasks` returns non-zero, the sidecar exits non-zero and relies on container restart policy instead of hiding the fault
- the `coraza` image ships MaxMind `geoipupdate` under `/app/bin/geoipupdate`
- for image-first managed country refresh, the direct command is `/app/server update-country-db`
- local compose path for proxy-owned commands only:

```bash
make compose-up
```

- The supplied `docker-compose.yml` rotates each container’s standard output and error logs with the `json-file` driver at 10 MiB and keeps up to three files. WAF events in the DB have separate retention settings.
- `make compose-up` starts `scheduled-task-runner` together with `coraza`. Before it starts them, it registers the built-in archive task once (`bootstrap-scheduled-task-defaults`), so run `make db-import` first, the first time only (every run replaces the DB settings with the seed contents). The raw commands keep that order: `coraza` reads the scheduled tasks when it starts, so register the task before the services start, not while they run.
- equivalent raw compose commands:

```bash
PUID="$(id -u)" GUID="$(id -g)" docker compose build coraza
PUID="$(id -u)" GUID="$(id -g)" docker compose --profile scheduled-tasks stop coraza scheduled-task-runner
PUID="$(id -u)" GUID="$(id -g)" docker compose run --rm --no-deps coraza /app/server bootstrap-scheduled-task-defaults
PUID="$(id -u)" GUID="$(id -g)" docker compose --profile scheduled-tasks up -d --build coraza scheduled-task-runner
```

- application commands such as `artisan schedule:run` need the application tree mounted into both `coraza` and `scheduled-task-runner`
- use an override file such as [docker-compose.scheduled-tasks.app.example.yml](docker-compose.scheduled-tasks.app.example.yml)
- example with an app tree:

```bash
SCHEDULED_TASK_APP_ROOT=/srv/myapp \
SCHEDULED_TASK_APP_MOUNT=/app/workloads/myapp \
docker compose \
  -f docker-compose.yml \
  -f docs/build/docker-compose.scheduled-tasks.app.example.yml \
  --profile scheduled-tasks up -d --build coraza scheduled-task-runner
```

- `make gateway-preview-up` starts the preview-scoped scheduler sidecar too
- default preview behavior is reset-on-start:
  `gateway-preview-up` recreates the isolated preview SQLite DB on each start, so old preview tasks, listener changes, and DB rows do not carry over
- opt into retained preview DB state with:

```bash
GATEWAY_PREVIEW_PERSIST=1 make gateway-preview-up
GATEWAY_PREVIEW_PERSIST=1 make gateway-preview-down
```

- when `GATEWAY_PREVIEW_PERSIST=1` is set, `gateway-preview-up/down` keeps:
  - `data/<dirname(storage.db_path)>/tukuyomi-gateway-preview.db`
  - for example, when `storage.db_path` is `db/tukuyomi.db`, the preview DB is `data/db/tukuyomi-gateway-preview.db`
- `gateway-preview-up` derives published ports from the active preview `app_config` stored in the preview DB
  - on first boot, preview starts from `conf/config.json` plus optional `GATEWAY_PREVIEW_PUBLIC_ADDR` / `GATEWAY_PREVIEW_ADMIN_ADDR` overrides
  - single listener preview publishes the public listener port
  - split listener preview publishes both public and admin listener ports
  - healthcheck follows the admin listener in split mode
- example split preview bootstrap:

```bash
GATEWAY_PREVIEW_PERSIST=1 \
GATEWAY_PREVIEW_PUBLIC_ADDR=:80 \
GATEWAY_PREVIEW_ADMIN_ADDR=:9090 \
make gateway-preview-up
```

- that yields:
  - public proxy: `http://127.0.0.1:80`
  - admin UI: `http://127.0.0.1:9090/tukuyomi-ui`
  - admin API: `http://127.0.0.1:9090/tukuyomi-api`
- do not use loopback listener binds such as `localhost:80`, `127.0.0.1:80`, or `[::1]:9090` in preview listener settings
  - preview rejects them because container-local loopback bind does not match host-published ports
- when you save listener changes through `Settings`, use `GATEWAY_PREVIEW_PERSIST=1 make gateway-preview-down` then `GATEWAY_PREVIEW_PERSIST=1 make gateway-preview-up`
  - preview persists those listener changes in the preview DB, but plain `docker compose restart` does not recreate changed published ports
- operational signal for scheduler faults is container exit/restart plus sidecar logs; persistent faults should show up as restart churn
- if a scheduled task command line points at a bundled PHP path such as `/app/data/php-fpm/binaries/php85/php`, mount `/app/data/php-fpm` into that scheduler container too
- the platform health endpoint is `/healthz` on port `9090`
- release tarballs already include `testenv/release-binary/` when you want a quick packaged-binary smoke instead of a custom container path
- to validate this sample container path locally before rollout, run `make container-deployment-smoke`
- to validate the wider container-platform contract before rollout, run `make container-platform-smoke`
  this also checks scheduled-task ownership, replicated read-only prerequisites, and sample platform artifacts
- to validate preview persistence and split-port parity locally, run `make gateway-preview-smoke`
