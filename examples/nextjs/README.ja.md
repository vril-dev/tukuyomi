[English](README.md) | [日本語](README.ja.md)

# tukuyomi example: Next.js

この example は、最小構成の Next.js app の front に tukuyomi を置きます。

## Start

```bash
cd examples/nextjs
./setup.sh
docker compose up -d --build
```

`./setup.sh` は stack 起動前に built-in の `nextjs` import profile から
runtime DB を seed します。proxy rules は `data/conf/proxy.json` から読み込み、
すべての request を Next.js app へ送ります（`default_route`）。cache、rate limit、
semantic の policy は profile から読み込みます。

- App URL: `http://localhost:${CORAZA_PORT:-19091}`
- Coraza API: `http://localhost:${CORAZA_PORT:-19091}/tukuyomi-api/status`

## Sign in

admin UI は `http://localhost:${CORAZA_PORT:-19091}/tukuyomi-ui` です。
`docker-compose.yml` が、`TUKUYOMI_ADMIN_BOOTSTRAP_USERNAME` と
`TUKUYOMI_ADMIN_BOOTSTRAP_PASSWORD` から管理者 `admin`（パスワード
`nextjs-example-admin-password`）を作成します。このユーザーでサインインしてください。初回サインインで
パスワードの変更は求められません。別の認証情報を使うときは、最初の
`docker compose up` の前に、この 2 つの変数を `.env` またはシェルで設定してください。
管理者は DB に管理者がいないときだけ作成されるため、変更後は `./setup.sh` を再実行してください。
既定のパスワードのまま localhost の外へ公開しないでください。

## Smoke tests

```bash
./smoke.sh
```

`./smoke.sh` は app の到達性に加え、static fixture に対して internal response
cache が `X-Tukuyomi-Cache: MISS`、次に `HIT` を返すことを確認します。
script は上で説明した管理者でサインインして、internal cache store を有効化して
clear してから確認します。runtime を別の bootstrap credential で起動した場合だけ
credential を上書きしてください。

```bash
ADMIN_USERNAME='admin' ADMIN_PASSWORD='your-admin-password' ./smoke.sh
```

WAF block は手動でも確認できます。

```bash
curl -i "http://localhost:19091/?q=<script>alert(1)</script>"
```

この request は WAF により `403` で block されるはずです。
