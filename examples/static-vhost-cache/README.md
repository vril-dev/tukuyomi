[English](README.md) | [日本語](README.ja.md)

# tukuyomi example: Static Vhost Cache

This example verifies the direct static vhost path with the internal response
cache. It is meant to catch regressions where static vhost responses are marked
cacheable but never expose `X-Tukuyomi-Cache: MISS` followed by `HIT`.

## Start

```bash
cd examples/static-vhost-cache
./setup.sh
docker compose up -d --build
./smoke.sh
```

- App URL: `http://localhost:${CORAZA_PORT:-19094}/test.html`
- Coraza API: `http://localhost:${CORAZA_PORT:-19094}/tukuyomi-api/status`

## How it is wired

`data/php-fpm/vhosts.json` defines a static Runtime App whose generated target is
`static-vhost-cache`. `data/conf/proxy.json` sends every request to the
`static-site` upstream. Its `static://static-vhost-cache` URL makes the gateway
serve the files in `data/runtime-sites/static-site/public` itself, and
`linked_upstream_name` in `vhosts.json` ties the two together. An `http://` URL
would send the request to a server that does not exist.

## Smoke test

`./smoke.sh` enables and clears the internal cache store, then checks that
`/test.html` returns `MISS` on the first request and `HIT` on the second. It
also verifies cache-store stats progressed by at least one miss, store, and hit.

## Sign in

The admin UI is at `http://localhost:${CORAZA_PORT:-19094}/tukuyomi-ui`.
`docker-compose.yml` creates the administrator `admin` with the password
`static-vhost-cache-example-admin-password` from `TUKUYOMI_ADMIN_BOOTSTRAP_USERNAME` and
`TUKUYOMI_ADMIN_BOOTSTRAP_PASSWORD`. Sign in with it; the first sign-in does not
ask you to change the password. To use other credentials, set both variables in
`.env` or the shell before the first `docker compose up`. The administrator is
created only while the DB has none, so run `./setup.sh` again after a change.
Do not expose the example beyond localhost with the default password.
