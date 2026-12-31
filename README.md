# tukuyomi

Coraza + CRS WAF reverse proxy / API gateway

[English](README.md) | [Japanese](README.ja.md)

![Admin Top](docs/images/ui-samples/01-status.png)

## Overview

`tukuyomi` is a single-binary application-edge control plane. It combines
Coraza WAF + OWASP CRS, reverse proxy routing, request security controls,
optional Runtime Apps, scheduled jobs, Center mode, and IoT / Edge device
enrollment in one product.

It is designed for operators who want one product to cover:

- reverse proxy and route management
- WAF and false-positive tuning
- rate, country, bot, semantic, and IP reputation controls
- built-in admin UI/API
- optional static hosting, PHP-FPM, and scheduled jobs
- optional IoT / Edge device identity enrollment with Center approval
- optional allow-list WAF rules generated in Center from OpenAPI descriptions
- single-binary or Docker deployment

## Operator Guide

The tukuyomi Operation Guide takes you from a first local preview to production
in 19 chapters: deployment, routing, WAF false-positive tuning, HTTP/3 and TLS,
Runtime Apps, database operations, IoT / Edge device enrollment, and more.

- Read it free on GitHub:
  - [docs/guide/en/index.md](docs/guide/en/index.md)
  - PDF and EPUB editions are attached to each
    [release](https://github.com/vril-dev/tukuyomi/releases/latest).
- Kindle edition (paid):
  - [tukuyomi Operation Guide on Amazon](https://www.amazon.com/dp/B0HWQ5KGS7)
  - Built from the same guide and formatted for Kindle. Buying it helps support
    the project.

## AI-Assisted False-Positive Tuning

FP Tuner turns a request that the WAF blocked by mistake into a narrow exclusion.
Choose OpenAI or Claude on the `Settings` screen and enter an API key, or connect a
system of your own.

- The AI judges whether the block is a false positive. It never writes a rule:
  the Gateway builds the exclusion for one host, path and argument.
- Before you approve, the Gateway tries the exclusion on the current rules. You see
  whether the request passes, and which sample attacks would pass with it.
- By default, nothing is applied without your approval. Proposals and changes are in
  the audit log.
- Applied exclusions stay in a list where you can give them an expiry or remove them.
  Updates of CRS and of tukuyomi leave them in place, and Center sends the same
  exclusion to several Gateways. When you allow it on a Gateway, you can also look at
  its blocks in Center, and propose and approve exclusions there.
- Common forms of tokens, email addresses and card numbers are masked before the event
  is sent. The value of a field named like a credential, such as `password`, is never
  sent.

![FP Tuner](docs/images/ui-samples/10-fp-tuner.png)

See [docs/operations/fp-tuner-api.md](docs/operations/fp-tuner-api.md) for the
settings and for test results by model.

## IoT / Edge Device Enrollment

The Gateway includes an optional IoT / Edge mode for deployments that need a
local device identity approved by a Tukuyomi Center. Center issues an enrollment
token, Gateway generates an Ed25519 device identity and sends a signed
enrollment request, and Center records the request for operator approval. In IoT
/ Edge mode, public proxy traffic stays locked until the Gateway refreshes an
`approved` Center device status. After approval, Gateway also publishes a signed
redacted configuration snapshot to Center on the next status refresh whenever
the snapshot revision changes.

Web/VPS deployments should leave IoT / Edge mode off. For the operator flow,
preview URL caveats, and public key fingerprint format, see
[docs/operations/device-auth-enrollment.md](docs/operations/device-auth-enrollment.md).

## Rule Files and First Setup

This repository intentionally does **not** bundle the full OWASP CRS files.
It ships a minimal bootstrappable base rule seed under `seeds/waf/rules/`.

Set `admin.session_secret` in `data/conf/config.json` to a random string of 16
or more characters; the repository does not ship one, and the server does
not start without it. `make install` and `make gateway-preview-up` generate it for
you.

Prepare the DB first, then install CRS seed files and import WAF rule assets:

```bash
make db-migrate
make crs-install
```

`make crs-install` stages OWASP CRS `v4.25.3` by default. Each import replaces
all WAF rule assets in the DB, including rules edited in the UI. To choose
another version or to update an existing installation, see
[Updating the OWASP CRS](docs/build/binary-deployment.md#updating-the-owasp-crs).

Use a prepared baseline if you want a copy-ready preset for the embedded admin UI and
default upstream wiring:

```bash
make preset-apply PRESET=minimal
make preset-check PRESET=minimal
```

The bundled `minimal` preset stages only `.env` and `data/conf/config.json`.
When `conf/proxy.json` / `conf/sites.json` are absent, `make db-import` seeds
from `seeds/conf/` before falling back to compatibility defaults.

Before first DB import, replace the sample values in any seed files you want to
bootstrap from:

- `data/conf/config.json` for DB connection bootstrap
- `seeds/conf/*.json` as the bundled production seed set for an empty DB
- `data/conf/proxy.json` as the initial proxy rules seed/import file
- `data/conf/sites.json` as the initial site seed/import file when site ownership / TLS is enabled
- `data/conf/scheduled-tasks.json` as the initial scheduled task seed/import file when scheduled tasks are enabled

Then run `make db-import` before starting production so the remaining config
seeds are stored in the DB. `make crs-install` already runs after
`make db-migrate` and imports WAF/CRS rule assets into DB. After import,
production startup requires `data/conf/config.json` for DB bootstrap plus the DB
rows; the other seed JSON/rule files are not runtime authority.

## Quick Start

### Install

For a direct Linux host install, start with the install target:

```bash
make install TARGET=linux-systemd
```

This is the Gateway install path. It builds the embedded Gateway/Center UI and
Go binary, creates the runtime tree, runs DB migration, imports WAF/CRS assets,
seeds first-run DB config, and installs systemd units for the local host. The
scheduled-task timer is enabled by default; set
`INSTALL_ENABLE_SCHEDULED_TASKS=0` if this host should not execute scheduled
tasks. Running the installer again on an existing installation imports the
WAF/CRS assets again, which replaces rules edited in the UI; on an installed
environment, set `INSTALL_REFRESH_WAF_ASSETS=0` to keep them (a first install
has no rule assets and cannot start without the import).

Install Center on a control-plane host with the same target and a different
role:

```bash
make install TARGET=linux-systemd INSTALL_ROLE=center
```

To place Center behind a same-host Gateway front, use the protected Center
role:

```bash
make install TARGET=linux-systemd INSTALL_ROLE=center-protected
```

This role enables Gateway IoT / Edge device authentication and locally
bootstraps the matching Center approval. The Gateway private key remains in the
Gateway DB; Center stores only the public identity.

Gateway installs use the supervisor/worker runtime internally: the supervisor
owns TCP listeners and activates the initial worker after readiness. Center is
installed as a separate control-plane role and does not use the Gateway
request-path supervisor. HTTP/3 UDP socket handoff is supported, but existing
QUIC connections do not survive process replacement.

For detailed install options such as `PREFIX`, `INSTALL_USER`, scheduled task
units, or container/platform deployment instead of host install, see:

- [docs/build/binary-deployment.md](docs/build/binary-deployment.md)
- [docs/build/container-deployment.md](docs/build/container-deployment.md)

### Local Test Preview

If you only want to test the Gateway UI and local runtime flow, use the preview
target:

```bash
make preset-apply PRESET=minimal
make gateway-preview-up
```

`make gateway-preview-up` creates the preview DB when it does not exist yet:
it stages CRS, imports WAF rule assets, and seeds the preview configuration.
Without `GATEWAY_PREVIEW_PERSIST=1` it recreates the preview DB on every run.
With `GATEWAY_PREVIEW_PERSIST=1`, an existing preview DB is kept and the import
is skipped.

Then open:

- Gateway UI: `http://localhost:9090/tukuyomi-ui`
- Gateway API: `http://localhost:9090/tukuyomi-api`

By default, `make gateway-preview-up` uses an isolated preview SQLite DB and resets
that DB plus preview config files on each start. If you use
`GATEWAY_PREVIEW_PERSIST=1`, preview-specific config and DB state are kept across
`gateway-preview-down` / `gateway-preview-up`.

For a local preview of the `INSTALL_ROLE=center-protected` topology, route
Center through the Gateway preview:

```bash
CENTER_PROTECTED_PREVIEW=1 \
GATEWAY_PREVIEW_PERSIST=1 \
CENTER_PREVIEW_PERSIST=1 \
make fleet-preview-up
```

Then open Center through Gateway at `http://localhost:9090/center-ui`.
If a persistent Gateway preview DB already exists, protected routes are not
reseeded; reset the Gateway preview DB or add the routes from `Proxy Rules`.
Protected routing separates operator traffic from device traffic: `/center-ui`
and `/center-manage-api` are operator-facing, while remote Gateways poll
through `/center-api/v1`.
Protected preview also bootstraps Gateway IoT / Edge mode and Center approval
against the preview Center DB.

### Runtime Config Model

`tukuyomi` keeps configuration split by responsibility:

- `.env`: Docker-only runtime wiring
- `data/conf/config.json`: DB connection bootstrap; bundled configs keep only the `storage` block
- DB `app_config_*`: global runtime, listener, admin, storage policy, and path config
- DB `proxy_*`: live proxy transport and routing config
- `seeds/conf/*`: bundled empty-DB production seeds used when configured seed files are absent
- `data/conf/proxy.json`: proxy rules seed/import/export material
- DB `proxy_backend_pools` / `proxy_backend_pool_members`: route-scoped balancing groups built from named upstream members
- `data/conf/upstream-runtime.json`: seed/import/export material for opt-in runtime overrides from `Proxy Rules > Upstreams`
- `data/conf/sites.json`: site ownership and TLS binding seed/import/export material
- DB `vhosts` / `vhost_*`: live Runtime Apps config; storage names remain `vhost` for compatibility
- DB `waf_rule_assets`: base WAF and CRS rule/data assets, and managed bypass `extra_rule` rule bodies (kind `bypass_extra_rule`)
- DB `php_runtime_inventory` / `php_runtime_modules`: PHP-FPM runtime inventory and module metadata
- DB `psgi_runtime_inventory` / `psgi_runtime_modules`: Perl/Starman runtime inventory and module metadata
- `data/php-fpm/inventory.json` and `data/php-fpm/vhosts.json`: PHP-FPM and Runtime Apps seed/import/export material
- `data/psgi/inventory.json`: PSGI runtime seed/import/export material
- `data/conf/scheduled-tasks.json`: scheduled task seed/import/export material

Base WAF/CRS assets and managed bypass overrides are DB-backed. `make crs-install`
stages rule import material under `data/tmp`, imports it, and removes the
staging directory.
The configured paths remain logical asset names and compatibility references;
runtime does not use `data/rules`, `data/conf/rules`, or `data/geoip` fallback
directories. The same applies to startup, policy, site, Runtime Apps, scheduled task,
upstream runtime, response cache, and PHP-FPM inventory domains after
`make db-import`.

For the detailed operator model, see:

- [docs/operations/operator-reference.md](docs/operations/operator-reference.md)
- [docs/operations/listener-topology.md](docs/operations/listener-topology.md)

`Proxy Rules > Upstreams` is the catalog for direct backend nodes outside
Runtime Apps. PHP-FPM/PSGI application backends that are owned by Tukuyomi
Runtime Apps are not configured there; move those listen host/docroot/runtime
settings to `Runtime Apps` instead.
`Proxy Rules > Backend Pools` groups direct routable upstream names into
route-scoped balancing sets, and routes normally bind to `action.backend_pool`.
`Backends` lists direct upstream backend objects used by routing and keeps
runtime operations on those direct named upstream nodes themselves.

In the structured `Proxy Rules` editor, the operator workflow is shown in this
order:

1. `Upstreams`
2. `Backend Pools`
3. `Routes` / `Default route`

Each `Upstreams` row provides its own `Probe` action so connectivity checks are
run against a specific configured upstream instead of a generic panel-wide
target.

Direct named upstreams from `Proxy Rules > Upstreams` can be drained, disabled,
or given a runtime weight override from `Backends` without editing
`proxy.json`. Proxy rule edits persist to DB `proxy_rules`; runtime-only backend
overrides live in DB `upstream_runtime` and use `data/conf/upstream-runtime.json`
only as seed/import/export material.

For route-scoped web balancing outside Runtime Apps, define backend nodes in
`upstreams[]`, group them in `backend_pools[]`, then bind routes to those pools
with `action.backend_pool`.

For Runtime Apps-owned applications, define the runtime listener in `Runtime Apps`.
The runtime creates a generated backend from the configured listen host and
port. To publish the app, add an upstream that points at that listen target
(`fcgi://` or `psgi://`) and a route that selects it in `Proxy Rules`; the
generated target itself cannot be selected from a route. Configured upstream URLs in `Proxy Rules > Upstreams` are never
rebound or rewritten by Runtime Apps. Runtime enable/drain/disable and runtime weight
override remain limited to direct named upstreams shown in `Backends`.

Standard `http://` and `https://` upstream proxying automatically adds:

- `X-Forwarded-For`
- `X-Forwarded-Host`
- `X-Forwarded-Proto`

Optional `emit_upstream_name_request_header=true` also adds:

- `X-Tukuyomi-Upstream-Name`

This internal observability header is emitted only when the final target is a
configured named upstream from `Proxy Rules > Upstreams`, or a target generated
from a site's `default_upstream` (named `site:<site name>`). Generated
Runtime Apps targets do not receive it, and route-level `request_headers`
cannot override it.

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

## Deployment Guides

Choose one of these deployment models:

- Single binary / systemd:
  - [docs/build/binary-deployment.md](docs/build/binary-deployment.md)
- Docker / container platforms:
  - [docs/build/container-deployment.md](docs/build/container-deployment.md)
- Split public/admin listener example:
  - [docs/build/config.split-listener.example.json](docs/build/config.split-listener.example.json)

Container platform examples:

- ECS single-instance:
  - [docs/build/ecs-single-instance.task-definition.example.json](docs/build/ecs-single-instance.task-definition.example.json)
  - [docs/build/ecs-single-instance.service.example.json](docs/build/ecs-single-instance.service.example.json)
- Kubernetes single-instance:
  - [docs/build/kubernetes-single-instance.example.yaml](docs/build/kubernetes-single-instance.example.yaml)
- Azure Container Apps single-instance:
  - [docs/build/azure-container-apps-single-instance.example.yaml](docs/build/azure-container-apps-single-instance.example.yaml)

## Documentation Map

### Core Operator Reference

- Operator reference:
  - [docs/operations/operator-reference.md](docs/operations/operator-reference.md)
- Admin API OpenAPI:
  - [docs/api/admin-openapi.yaml](docs/api/admin-openapi.yaml)
- Request security plugin model:
  - [docs/operations/request_security_plugins.md](docs/operations/request_security_plugins.md)

### Security and Tuning

- WAF tuning:
  - [docs/operations/waf-tuning.md](docs/operations/waf-tuning.md)
- FP Tuner API contract:
  - [docs/operations/fp-tuner-api.md](docs/operations/fp-tuner-api.md)
- Upstream HTTP/2 and h2c:
  - [docs/operations/upstream-http2.md](docs/operations/upstream-http2.md)
- Static fastpath evaluation:
  - [docs/operations/static-fastpath-evaluation.md](docs/operations/static-fastpath-evaluation.md)

### PHP, PSGI, and Scheduled Tasks

- PHP-FPM runtime and Runtime Apps:
  - [docs/operations/php-fpm-vhosts.md](docs/operations/php-fpm-vhosts.md)
- PSGI Runtime Apps and Movable Type:
  - [docs/operations/psgi-vhosts.md](docs/operations/psgi-vhosts.md)
- Scheduled tasks and scheduler deployment:
  - [docs/operations/php-scheduled-tasks.md](docs/operations/php-scheduled-tasks.md)

### Database, Metrics, and Regression

- DB operations:
  - [docs/operations/db-ops.md](docs/operations/db-ops.md)
- Benchmark baseline:
  - [docs/operations/benchmark-baseline.md](docs/operations/benchmark-baseline.md)
- Regression matrix:
  - [docs/operations/regression-matrix.md](docs/operations/regression-matrix.md)
- Release binary smoke:
  - [docs/operations/release-binary-smoke.md](docs/operations/release-binary-smoke.md)

## Quality Gates

Local verification:

```bash
make ci-local
```

`make ci-local` signs in to the local Compose stack with `WAF_ADMIN_PASSWORD`.
Set it first, as described in the
[regression matrix](docs/operations/regression-matrix.md#command-intent).

Extended local regression, including deployment-guide replay:

```bash
make ci-local-extended
```

Typical required checks in CI are:

- `ci / go-test`
- `ci / mysql-logstore-test`
- `ci / ui-test`
- `ci / compose-validate`
- `ci / waf-test (sqlite)`

The `go-test` job runs the race detector (`go test -race`) on every change.
Once a week, `scheduled-go-race` extends the check to the SQLite library
(`modernc.org/...`).

## License

tukuyomi is released under the BSD 2-Clause License, the same permissive license
family used by nginx. See [LICENSE](LICENSE).

Third-party dependency notices are listed in [NOTICE](NOTICE). Dependency
license metadata is available through `server/go.mod` / `server/go.sum`
and the `web/tukuyomi-admin` / `web/tukuyomi-center` package lock files.

## What Is tukuyomi?

**tukuyomi** evolves from **mamotama**, an OSS WAF built on nginx + Coraza WAF.

The name is inspired by **「護りたまえ」(mamoritamae)**, meaning *"grant protection"*.
While mamotama focused on protection as its core principle, tukuyomi represents a
more structured and operationally visible approach to web protection.
