[English](README.md) | [日本語](README.ja.md)

# tukuyomi example: WordPress（High Paranoia）

この example は WordPress の front に tukuyomi を置き、より高い paranoia で CRS を有効にします。

## Start

```bash
cd examples/wordpress
./setup.sh
docker compose up -d --build
```

`./setup.sh` は stack 起動前に built-in の `wordpress` import profile から
runtime DB を seed します。proxy rules は `data/conf/proxy.json` から読み込み、
すべての request を WordPress へ送ります（`default_route`）。cache、bypass、rate limit、
semantic の policy は profile から読み込みます。

- WordPress URL: `http://localhost:${CORAZA_PORT:-19092}`
- Coraza API: `http://localhost:${CORAZA_PORT:-19092}/tukuyomi-api/status`

## Notes

- `./setup.sh` が high-paranoia CRS setup を DB import される CRS setup asset として配置します。
- `tx.blocking_paranoia_level` と `tx.detection_paranoia_level` は `2` に設定しています。
- login endpoint `/wp-login.php` にはより strict な rate limit を適用しています。

## Sign in

admin UI は `http://localhost:${CORAZA_PORT:-19092}/tukuyomi-ui` です。
`docker-compose.yml` が、`TUKUYOMI_ADMIN_BOOTSTRAP_USERNAME` と
`TUKUYOMI_ADMIN_BOOTSTRAP_PASSWORD` から管理者 `admin`（パスワード
`wordpress-example-admin-password`）を作成します。このユーザーでサインインしてください。初回サインインで
パスワードの変更は求められません。別の認証情報を使うときは、最初の
`docker compose up` の前に、この 2 つの変数を `.env` またはシェルで設定してください。
管理者は DB に管理者がいないときだけ作成されるため、変更後は `./setup.sh` を再実行してください。
既定のパスワードのまま localhost の外へ公開しないでください。

## Smoke tests

```bash
./smoke.sh
```

`./smoke.sh` は WordPress の到達性、admin status endpoint、XSS probe が WAF により
`403` で block されることを確認します。
status check は、上で説明した管理者でサインインして行います。
