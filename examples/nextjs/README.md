[English](README.md) | [日本語](README.ja.md)

# tukuyomi example: Next.js

This example places tukuyomi in front of a minimal Next.js app.

## Start

```bash
cd examples/nextjs
./setup.sh
docker compose up -d --build
```

`./setup.sh` seeds the runtime DB from the built-in `nextjs` import profile
before the stack starts. The proxy rules come from `data/conf/proxy.json`, which
sends every request to the Next.js app (`default_route`); the cache, rate limit
and semantic policies come from the profile.

- App URL: `http://localhost:${CORAZA_PORT:-19091}`
- Coraza API: `http://localhost:${CORAZA_PORT:-19091}/tukuyomi-api/status`

## Sign in

The admin UI is at `http://localhost:${CORAZA_PORT:-19091}/tukuyomi-ui`.
`docker-compose.yml` creates the administrator `admin` with the password
`nextjs-example-admin-password` from `TUKUYOMI_ADMIN_BOOTSTRAP_USERNAME` and
`TUKUYOMI_ADMIN_BOOTSTRAP_PASSWORD`. Sign in with it; the first sign-in does not
ask you to change the password. To use other credentials, set both variables in
`.env` or the shell before the first `docker compose up`. The administrator is
created only while the DB has none, so run `./setup.sh` again after a change.
Do not expose the example beyond localhost with the default password.

## Smoke tests

```bash
./smoke.sh
```

`./smoke.sh` verifies that the app is reachable and that the internal response
cache returns `X-Tukuyomi-Cache: MISS` followed by `HIT` for a static fixture.
The script signs in as the administrator described above so it can enable and
clear the internal cache store before probing. Override the credentials only
when the example runtime was started with different bootstrap credentials:

```bash
ADMIN_USERNAME='admin' ADMIN_PASSWORD='your-admin-password' ./smoke.sh
```

You can still run a manual WAF block check:

```bash
curl -i "http://localhost:19091/?q=<script>alert(1)</script>"
```

The request should be blocked by WAF (`403`).
