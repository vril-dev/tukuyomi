[English](README.md) | [日本語](README.ja.md)

# tukuyomi example: WordPress (High Paranoia)

This example puts tukuyomi in front of WordPress and enables CRS with higher paranoia.

## Start

```bash
cd examples/wordpress
./setup.sh
docker compose up -d --build
```

`./setup.sh` seeds the runtime DB from the built-in `wordpress` import profile
before the stack starts. The proxy rules come from `data/conf/proxy.json`, which
sends every request to WordPress (`default_route`); the cache, bypass, rate limit
and semantic policies come from the profile.

- WordPress URL: `http://localhost:${CORAZA_PORT:-19092}`
- Coraza API: `http://localhost:${CORAZA_PORT:-19092}/tukuyomi-api/status`

## Notes

- `./setup.sh` installs the high-paranoia CRS setup as the DB-imported CRS setup asset.
- `tx.blocking_paranoia_level` and `tx.detection_paranoia_level` are set to `2`.
- Login endpoint `/wp-login.php` has stricter rate limits.

## Sign in

The admin UI is at `http://localhost:${CORAZA_PORT:-19092}/tukuyomi-ui`.
`docker-compose.yml` creates the administrator `admin` with the password
`wordpress-example-admin-password` from `TUKUYOMI_ADMIN_BOOTSTRAP_USERNAME` and
`TUKUYOMI_ADMIN_BOOTSTRAP_PASSWORD`. Sign in with it; the first sign-in does not
ask you to change the password. To use other credentials, set both variables in
`.env` or the shell before the first `docker compose up`. The administrator is
created only while the DB has none, so run `./setup.sh` again after a change.
Do not expose the example beyond localhost with the default password.

## Smoke tests

```bash
./smoke.sh
```

`./smoke.sh` verifies that WordPress is reachable, the admin status endpoint is
available, and an XSS probe is blocked by WAF (`403`).
The status check signs in as the administrator described above.
