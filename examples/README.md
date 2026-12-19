[English](README.md) | [日本語](README.ja.md)

# tukuyomi examples

The examples below show practical deployment patterns with tukuyomi as the front WAF layer.

| Example | Target use case | Path |
| --- | --- | --- |
| Next.js | Frontend app protection with static-asset cache rules | `examples/nextjs` |
| WordPress (High Paranoia) | CMS protection with stricter CRS setup | `examples/wordpress` |
| API Gateway | REST API protection with rate-limit-first policy | `examples/api-gateway` |
| Static Vhost Cache | Direct static vhost protection with internal response cache verification | `examples/static-vhost-cache` |
| Daemon MQTT Broker Skeleton | Runtime Apps daemon packaging for an IoT broker-style process | `examples/daemon-mqtt-broker` |

## Common flow

```bash
cd examples/<name>
./setup.sh
docker compose up -d --build
```

`setup.sh` stages OWASP CRS under `data/tmp`, imports WAF rule assets into DB, removes the stage, and creates `.env` from `.env.example` when missing.

Each example creates the administrator `admin` from `TUKUYOMI_ADMIN_BOOTSTRAP_USERNAME` and `TUKUYOMI_ADMIN_BOOTSTRAP_PASSWORD` in its `docker-compose.yml`. The password is named in the README of the example (`Sign in`); the first sign-in does not ask you to change it.

Some examples also include `./smoke.sh`. For host-based confidence checks, run it with a protected host fixture:

```bash
PROTECTED_HOST=protected.example.test ./smoke.sh
```
