[English](README.md) | [日本語](README.ja.md)

# tukuyomi example: Static Vhost Cache

この example は、direct static vhost 経路と internal response cache を検証します。
static vhost response が cacheable なのに `X-Tukuyomi-Cache: MISS`、次に
`HIT` を返さない regression を検出するためのものです。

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

`data/php-fpm/vhosts.json` は、generated target が `static-vhost-cache` の static の
Runtime App を定義します。`data/conf/proxy.json` は、すべての request を upstream
`static-site` へ送ります。この upstream の URL `static://static-vhost-cache` により、
gateway が `data/runtime-sites/static-site/public` のファイルを自分で返します。
`vhosts.json` の `linked_upstream_name` が両者を結び付けます。`http://` の URL にすると、
存在しないサーバーへ request を送ってしまいます。

## Smoke test

`./smoke.sh` は internal cache store を有効化して clear したあと、`/test.html`
への 1 回目の request が `MISS`、2 回目が `HIT` になることを確認します。
cache-store stats でも miss / store / hit がそれぞれ 1 以上進むことを確認します。

## Sign in

admin UI は `http://localhost:${CORAZA_PORT:-19094}/tukuyomi-ui` です。
`docker-compose.yml` が、`TUKUYOMI_ADMIN_BOOTSTRAP_USERNAME` と
`TUKUYOMI_ADMIN_BOOTSTRAP_PASSWORD` から管理者 `admin`（パスワード
`static-vhost-cache-example-admin-password`）を作成します。このユーザーでサインインしてください。初回サインインで
パスワードの変更は求められません。別の認証情報を使うときは、最初の
`docker compose up` の前に、この 2 つの変数を `.env` またはシェルで設定してください。
管理者は DB に管理者がいないときだけ作成されるため、変更後は `./setup.sh` を再実行してください。
既定のパスワードのまま localhost の外へ公開しないでください。
