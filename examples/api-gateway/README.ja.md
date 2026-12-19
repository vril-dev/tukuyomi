[English](README.md) | [日本語](README.ja.md)

# tukuyomi example: API Gateway（rate-limit 重視）

この example は JSON API を保護し、auth endpoint に対してより strict な limit を適用します。
`./setup.sh` は stack 起動前に built-in の `api-gateway` import profile から
example DB を構築します。

## Start

```bash
cd examples/api-gateway
./setup.sh
docker compose up -d --build
```

- API base URL: `http://localhost:${CORAZA_PORT:-19093}/v1`
- Coraza API: `http://localhost:${CORAZA_PORT:-19093}/tukuyomi-api/status`

## Sign in

admin UI は `http://localhost:${CORAZA_PORT:-19093}/tukuyomi-ui` です。
`docker-compose.yml` が、`TUKUYOMI_ADMIN_BOOTSTRAP_USERNAME` と
`TUKUYOMI_ADMIN_BOOTSTRAP_PASSWORD` から管理者 `admin`（パスワード
`api-gateway-example-admin-password`）を作成します。このユーザーでサインインしてください。初回サインインで
パスワードの変更は求められません。別の認証情報を使うときは、最初の
`docker compose up` の前に、この 2 つの変数を `.env` またはシェルで設定してください。
管理者は DB に管理者がいないときだけ作成されるため、変更後は `./setup.sh` を再実行してください。
既定のパスワードのまま localhost の外へ公開しないでください。

## Smoke tests

```bash
curl -i "http://localhost:19093/v1/health"
curl -i -X POST "http://localhost:19093/v1/auth/login" -H 'content-type: application/json' -d '{"username":"demo","password":"demo"}'
```

Protected host smoke:

```bash
PROTECTED_HOST=protected.example.test ./smoke.sh
```

これは `Host: protected.example.test` を付けて traffic を送り、protected-host route が match することを確認した上で、簡単な XSS probe が `403` で block されることを検証します。

別の upstream に向けたい場合は、stack を起動し、上の手順でサインインして、admin UI / API から
proxy rules を更新してください。変更は `./setup.sh` を再実行するまで DB に残ります。
`PROTECTED_HOST` を変える場合も、protected-host route を同じ場所で更新して
route の match を維持してください。

Rate-limit check（繰り返すと `429` を期待）:

```bash
for i in $(seq 1 12); do
  curl -s -o /dev/null -w "%{http_code}\n" -X POST "http://localhost:19093/v1/auth/login" -H 'content-type: application/json' -d '{"username":"demo","password":"demo"}'
done
```
