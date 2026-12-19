[English](README.md) | [日本語](README.ja.md)

# tukuyomi examples

以下の example は、tukuyomi を front gateway / WAF layer として使う実運用寄りの構成パターンを示します。

| Example | 対象ユースケース | Path |
| --- | --- | --- |
| Next.js | embedded gateway 直下での frontend app protection | `examples/nextjs` |
| WordPress (High Paranoia) | より strict な CRS 設定での CMS protection | `examples/wordpress` |
| API Gateway | route rule と rate limit を組み合わせる REST API protection | `examples/api-gateway` |
| Static Vhost Cache | direct static vhost と internal response cache の検証 | `examples/static-vhost-cache` |
| Daemon MQTT Broker Skeleton | IoT broker 風 process を Runtime Apps daemon として package 化する例 | `examples/daemon-mqtt-broker` |

## Common flow

```bash
cd examples/<name>
./setup.sh
docker compose up -d --build
```

`setup.sh` は OWASP CRS を `data/tmp` 配下へ一時 stage し、WAF rule asset を DB へ import してから stage を削除します。`.env` が無い場合は `.env.example` から生成します。

どの example も、`docker-compose.yml` の `TUKUYOMI_ADMIN_BOOTSTRAP_USERNAME` と `TUKUYOMI_ADMIN_BOOTSTRAP_PASSWORD` から管理者 `admin` を作成します。パスワードは各 example の README（`Sign in`）に書いてあります。初回サインインでパスワードの変更は求められません。

一部の example には `./smoke.sh` もあります。host-based な確認をしたい場合は、protected host fixture を付けて実行します。

```bash
PROTECTED_HOST=protected.example.test ./smoke.sh
```
