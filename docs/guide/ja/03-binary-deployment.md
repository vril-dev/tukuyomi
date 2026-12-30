# 第3章　バイナリ配備（systemd）

本章では、Linux ホスト上で tukuyomi を **single binary + systemd 管理** で動かす
配備手順を扱います。想定環境はオンプレ Linux サーバー、VPS、各種クラウド VM
（EC2 / GCE / Azure VM など）です。コンテナ配備は次の第4章で扱います。

第2章の preview と違い、本章で扱うのは **本番運用に耐える形での配備** です。
service ユーザーの作成、`/opt/tukuyomi` 以下の実行レイアウト、systemd ユニット、
socket activation、PHP-FPM bundle、env file での secret 受け渡し、overload
backpressure のチューニングまで、ひととおり押さえます。

## 3.1　配備の全体像

systemd 配備は、大きく次の流れで進みます。

1. ソースから tukuyomi バイナリを build する
2. `make install TARGET=linux-systemd` で、build 〜 systemd ユニット配置までを
   一括実行する
3. 必要に応じて split listener、PHP-FPM bundle、socket activation を追加する
4. env file と DB `app_config` を、本番値で上書きする
5. service を起動・有効化する

`make install` を使えば 1 〜 5 の主要部分はほぼ自動で進みます。本章ではまず
`make install` の挙動を理解し、その後で「`make install` で何が決まり、何を
あとから手で調整するか」を 1 つずつ確認していきます。

## 3.2　Build

まず、build host または作業端末で tukuyomi バイナリを build します。

必要なものは、`make`、Go toolchain 1.26.12 以上、そして Gateway / Center UI
を build するための Node.js 24 LTS + npm 11+ です。Node.js 24 LTS + npm 11+
がローカルに無い場合、既定の `tools/npm-node24.sh` は Docker イメージ
`node:24-alpine` を使います。そのため、最小構成の VPS では Docker を入れるだけでなく、
インストール実行ユーザーが Docker API にアクセスできる状態にしてください。

Ubuntu VPS では、たとえば次のように準備します。

```bash
sudo apt update
sudo apt install -y make curl ca-certificates git docker.io
sudo usermod -aG docker "$USER"
```

`docker` グループの反映には再ログインが必要です。再ログイン後に `docker ps` が
通ることを確認してください。ディストリビューションの Go パッケージが古い場合は、
Go 公式 tarball から 1.26.12 以上を導入します。

`data/conf/config.json` の `admin.session_secret` に
16 文字以上の乱数を設定してください。リポジトリにはこの値が無く、無いままだと
サーバーは起動しません。バイナリを作るだけなら `make build` で
足り、`make setup` は不要です。`make install` は、この値を自動で作ります。

```bash
make setup
make build
```

生成物は `bin/tukuyomi` です。Gateway / Center の管理 UI はバイナリに埋め込み
build されます。

UI をすでに更新済みで、Go バイナリだけ作り直したい場合は次のコマンドを使います。

```bash
make go-build
```

再現性のある release artifact を作るときは次を使います。

```bash
make release-linux-all
```

`VERSION` は現在の Git tag またはリリースブランチから自動判定されます。
明示的に上書きする場合だけ `VERSION=vX.Y.Z` を指定します。

## 3.3　One-shot install: `make install TARGET=linux-systemd`

Linux ホストへ直接インストールする場合は、次の 1 行で **build → runtime tree
作成 → DB migrate → WAF/CRS asset import → 初回 DB seed → systemd ユニット
配置** までが一括で実行されます。

```bash
make install TARGET=linux-systemd
```

`INSTALL_ROLE` を省略した場合、role は `gateway` です。Center を control plane
ホストに入れるときは、明示的に指定します。

```bash
make install TARGET=linux-systemd INSTALL_ROLE=center
```

Center を同じホスト上の Gateway security front 経由で公開したい場合は、
protected Center role を使います。

```bash
make install TARGET=linux-systemd INSTALL_ROLE=center-protected
```

主な override は次のように渡します。

```bash
make install TARGET=linux-systemd \
  INSTALL_ROLE=gateway \
  PREFIX=/opt/tukuyomi \
  INSTALL_ENABLE_SCHEDULED_TASKS=0 \
  INSTALL_DB_SEED=auto
```

初回ログイン用の owner を明示したい場合は、次のようにインストール時に渡します。
省略した場合は、インストーラーがランダムな初期パスワードを生成し、インストールログの最後に 1 回だけ表示します。

```bash
TUKUYOMI_ADMIN_BOOTSTRAP_USERNAME=admin \
TUKUYOMI_ADMIN_BOOTSTRAP_PASSWORD='replace-with-a-long-random-password' \
make install TARGET=linux-systemd INSTALL_ROLE=center-protected
```

それぞれの挙動を順に確認していきます。

### 3.3.1　PREFIX と runtime user

- `PREFIX` の既定は `/opt/tukuyomi` です。
- `PREFIX` がインストール実行ユーザーの home 配下にある場合、`INSTALL_CREATE_USER=auto`
  はそのユーザーを runtime user として使い、`useradd` を実行しません。
- home 配下に置いた runtime tree は、その login user / primary group が所有者に
  なります。
- `/opt/tukuyomi` のような system path にインストールする場合、既定では
  `tukuyomi` という system user / group を作成（または再利用）します。
- system path に service account 運用で配置すると、deployment root と `bin/`、
  `scripts/`、`conf/` は **root 管理**、`db/`、`audit/`、`cache/`、`data/` は
  **runtime user 書き込み可** という権限分離になります。

build そのものは通常の user で実行できます。`sudo` が必要になるのは、host
install のうち権限を要する操作（system user 作成、`/opt/tukuyomi` への書き込み、
systemd ユニット配置）だけです。

### 3.3.2　role ごとの挙動

`INSTALL_ROLE` で、ホストに入る形が変わります。

| 対象 | gateway | center | center-protected |
|---|---|---|---|
| service unit | `tukuyomi.service` | `tukuyomi-center.service` | 両方 |
| env file | `tukuyomi.env` | `tukuyomi-center.env` | 両方 |
| config | `conf/config.json` | `conf/config.center.json` | 両方 |
| WAF/CRS import | 実行する | 実行しない | Gateway front 用に実行する |
| 初回 gateway DB seed | 実行する | 実行しない | Center route 入りで実行する |
| scheduled-task timer | 実行する | 実行しない | Gateway front 用に実行する |
| DB migration | 実行する | 実行する | 両方の DB に実行する |
| 初期 owner bootstrap | 実行する | 実行する | 両方の DB に実行する |

Center 側は WAF/CRS import や scheduled tasks を持たない点がポイントです。
Center は Gateway を承認・管理する control plane なので、edge データプレーンの
資産は持ちません。

`center-protected` は、Center を同一ホストの Gateway front の背後に置くための
パッケージ済み role です。Center は loopback listener のまま動かし、Gateway
front の初期 seed には `/center-ui`、operator 向けの `/center-manage-api`、
Gateway/device 向けの `/center-api` path を `http://127.0.0.1:9092` へ転送する
path-scoped route を入れます。remote Gateway は `/center-api/v1` 配下をポーリングします。導入時には
Gateway の IoT / Edge device authentication も有効化し、同じホスト上で Center
承認済みの device として bootstrap します。Gateway の private key は Gateway DB
にのみ残り、Center には public key identity だけが入ります。既存 DB に異なる
device trust がある場合は、黙って置き換えず bootstrap を失敗させます。
再インストールするときは、デバイス ID の表記を登録済みのものとそろえてください。
表記が異なる ID を MySQL が同じとみなす場合も、初期登録に失敗します。

`center-protected` でも、Gateway の `admin.external_mode` の既定は
`api_only_external` です。管理 UI を開けるのは、`admin.trusted_cidrs`（既定は
loopback と private アドレス）からだけです。
`admin.external_mode` が空文字でも、初期設定ではこの既定の動作を保ちます。それ以外の場所のブラウザーで TLS /
Let's Encrypt、リスナーポート、Gateway front の初回設定をする場合は、
`INSTALL_CENTER_PROTECTED_GATEWAY_ADMIN_EXTERNAL_MODE=full_external` を付けて
インストールします。設定が終わったら、Gateway Settings で `admin.external_mode` を
`api_only_external` または `deny_external` に戻し、Gateway 管理 UI の露出を
閉じてください。

`INSTALL_CENTER_API_BASE_PATH` は Center UI が使う管理 API path で、既定値は
`/center-manage-api` です。`INSTALL_CENTER_GATEWAY_API_BASE_PATH` は
Gateway/device 向けに公開する API path で、既定値は `/center-api` です。

center-protected host では、operator が触る Center path は Gateway の route 単位で
制限します。たとえば `/center-ui` と `/center-manage-api` の管理用 route に
`access.allow_cidrs` を設定し、remote Gateway がポーリングする `/center-api/v1`
route は制限しない、という分け方にします。

tukuyomi Gateway を前段に置かず Center を直接公開する場合は、送信元 IP allowlist
を明示的に設定してください。Center UI client と Gateway/device API は既定では
任意の送信元を許可します。管理 API は既定で loopback と private/local CIDR を
許可します。この制御は `X-Forwarded-For` ではなく socket の送信元アドレスで判定します。

### 3.3.3　DB seed の挙動

- `INSTALL_DB_SEED=auto`（既定）は、SQLite DB がまだ存在しない初回だけ
  `db-import` を実行します。
- 初回 DB seed では、`primary` という名前の default upstream が作成されます。
  proxy に traffic を流す前に、これを実際の backend endpoint に向けて調整して
  ください。
- 既存 DB がある状態で再実行した場合は、DB migrate と WAF/CRS asset の再 import
  だけを行います。この再 import は、UI で編集した rule を含め、**すべての WAF
  rule asset を置き換えます**。導入済みの環境では、現在の asset を保持する
  ために `INSTALL_REFRESH_WAF_ASSETS=0` を指定できます（初回の install には
  asset が無く、import しないと起動できません）。CRS のバージョンを指定する
  には `CRS_VERSION=<tag>` を指定します。第13章 13.8 節を参照してください。
- MySQL / PostgreSQL の空 DB を初期投入する場合は、`INSTALL_DB_SEED=always` を
  明示的に指定してください。
- migration 後、host install は導入対象 role ごとの DB に初期 owner bootstrap を実行します。`TUKUYOMI_ADMIN_BOOTSTRAP_PASSWORD` が未指定、または開発用プレースホルダーのままの場合は、ランダムな初期パスワードを生成してインストールログの最後に 1 回だけ表示します。既存の管理ユーザーはリセットしません。

### 3.3.4　scheduled tasks の有効化

scheduled-task timer は既定で有効化されます。このホストで scheduled tasks を
実行しない（たとえば replicated frontend で別の singleton scheduler ホスト側で
だけ走らせる）場合は、次のように指定します。

```bash
make install TARGET=linux-systemd INSTALL_ENABLE_SCHEDULED_TASKS=0
```

scheduled tasks の配備 pattern については第12章で改めて扱います。

### 3.3.5　secret 入りファイルの権限

- role の config file は root 所有・`0640` で配置されます。service group には
  読み取りだけを渡します。
- env file は secret を含める前提で、root 所有・`0640` のまま保持します。
- SQLite の DB file（`storage.db_path`）と、その `-wal` / `-shm` /
  `-journal` file は、runtime user の所有・`0600` です。runtime は起動の
  たびにこの mode にし、できなければ起動しません。backup などで DB を読む
  ときは runtime user として実行します。
- 既存の env file / config file がある場合、`make install` は **既定では上書き
  しません**。ただし config file のうち、`runtime.process_model` は role に合う値へ、
  旧名の `storage.db_retention_days` は `storage.hot_log_retention_days` へ、必要に
  応じて書き換えます。

### 3.3.6　package staging / smoke 用途

CI のパッケージ staging や smoke 用に、systemd 連携を切ったまま staged tree を
作りたいことがあります。その場合は次のように指定します。

```bash
DESTDIR=<tmp> INSTALL_ENABLE_SYSTEMD=0 make install TARGET=linux-systemd
```

### 3.3.7　login user で動かす

system user を作らず、自分の login user で `$HOME/tukuyomi` 配下に動かしたい場合
の例です。

```bash
make install TARGET=linux-systemd \
  PREFIX="$HOME/tukuyomi" \
  INSTALL_USER="$(id -un)" \
  INSTALL_GROUP="$(id -gn)" \
  INSTALL_CREATE_USER=0
```

なお、ECS / Kubernetes / Azure Container Apps 向けは、host install ではなく
`make deploy-render` を使います。詳しくは次章「コンテナ配備」を参照して
ください。

## 3.4　実行レイアウト

`make install` は、`PREFIX` 配下に次のような runtime tree を作ります。

```text
/opt/tukuyomi/bin/tukuyomi
/opt/tukuyomi/conf/
/opt/tukuyomi/db/
/opt/tukuyomi/audit/
/opt/tukuyomi/cache/
/opt/tukuyomi/data/persistent/
/opt/tukuyomi/data/tmp/
```

bundle 同梱の bootstrap / example は次のとおりです。

- `conf/config.json`
- `conf/crs-disabled.conf`
- `scripts/update_country_db.sh`

初回 DB import 前に、必要に応じて operator が配置する seed / import file は
次のとおりです。

- `conf/cache-rules.json`
- `conf/waf-bypass.json`
- `conf/waf-bypass.sample.json`
- `conf/country-block.json`
- `conf/rate-limit.json`
- `conf/bot-defense.json`
- `conf/semantic.json`
- `conf/notifications.json`
- `conf/ip-reputation.json`
- `conf/scheduled-tasks.json`
- `conf/upstream-runtime.json`
- `make crs-install` で `data/tmp/...` 以下に stage する WAF/CRS の import material

ここで強く意識しておきたいのが、第1章でも触れた **「DB が runtime authority、
JSON は seed / import / export 素材」** というルールです。これらの JSON は
**初期投入と import / export の I/O 用** であり、対応する DB row が入った
あとは、runtime は file の存在を起動条件にしません。**import 後の本番起動で
runtime が必要とするのは、`conf/config.json` と DB row だけ** です。

### 3.4.1　PHP-FPM 関連の初期物

PHP-FPM Runtime Apps を使う場合、初回 DB import 前に次を配置します。

- `data/php-fpm/binaries/<runtime_id>/`
- `data/php-fpm/inventory.json`
- `data/php-fpm/vhosts.json`

import 後は、`inventory.json` と `vhosts.json` は runtime authority ではなくなります
（DB を正(SoT)として保持します）。bundled PHP-FPM を使う場合、
`data/php-fpm/binaries/<runtime_id>/` は引き続き必要です。中の `runtime.json` と
`modules.json` も削除しないでください。`modules.json` が無いと runtime は使えなく
なり、`runtime.json` が無いと version が表示されなくなります。

### 3.4.2　Scheduled tasks 用ディレクトリ

scheduled-task の実行状態は次に置かれます。

- `data/scheduled-tasks/`

GeoIP country DB の managed 自動更新を使う場合は、追加で次を配置します。

- `scripts/update_country_db.sh`

### 3.4.3　手動配置の例

通常は `make install` を使ってください。手で配置する場合、file の配置はたとえば
次のようになります。`-g tukuyomi` を使うので、先に group と user を作ります。

```bash
sudo groupadd --system tukuyomi
sudo useradd --system --home /opt/tukuyomi --shell /usr/sbin/nologin --gid tukuyomi tukuyomi

sudo install -d -m 755 \
  /opt/tukuyomi/bin \
  /opt/tukuyomi/conf \
  /opt/tukuyomi/db \
  /opt/tukuyomi/audit \
  /opt/tukuyomi/cache/response \
  /opt/tukuyomi/data/persistent \
  /opt/tukuyomi/data/tmp \
  /opt/tukuyomi/seeds/conf \
  /opt/tukuyomi/scripts

sudo install -m 755 bin/tukuyomi /opt/tukuyomi/bin/tukuyomi
sudo install -m 755 scripts/update_country_db.sh /opt/tukuyomi/scripts/update_country_db.sh
sudo cp -R seeds/conf/. /opt/tukuyomi/seeds/conf/

sudo install -o root -g tukuyomi -m 640 data/conf/config.json /opt/tukuyomi/conf/config.json
sudo install -o root -g tukuyomi -m 640 /dev/null /opt/tukuyomi/conf/crs-disabled.conf
```

この後、`make install` なら自動で済む次の 3 つを、自分で行います。

1. 配置した `/opt/tukuyomi/conf/config.json` の `admin.session_secret` に、16 文字
   以上の乱数を設定します。
2. DB を配置先に作ります。`make db-migrate` / `make crs-install` / `make db-import`
   を、この順に、root で `DB_MIGRATE_WORKDIR=/opt/tukuyomi` を付けて実行します
   （例: `sudo env "PATH=$PATH" make db-migrate DB_MIGRATE_WORKDIR=/opt/tukuyomi`）。
   付けないと、DB は作業中のリポジトリの `data/db/` に作られます。
3. 最後に、`/opt/tukuyomi` の `db/` / `audit/` / `cache/` / `data/` の所有者を
   `tukuyomi:tukuyomi` にします。

### 3.4.4　配置時の注意点

- `data/conf/*.bak` を本番に持ち込まないでください。
- `config.json` は **DB 接続 bootstrap** です。release sample は `storage` block
  だけを保持します。
- `conf/proxy.json` は DB `proxy_rules` の任意 seed / import / export material
  です。
- `conf/sites.json` は DB `sites` の任意 seed / import / export material です。
- public release bundle は、`conf/config.json` と空 DB 向け runtime seed の
  `seeds/conf/config-bundle.json` を同梱します。
- `conf/proxy.json` や policy JSON など configured file が無いときは、
  `make db-import` は `seeds/conf/config-bundle.json` を読み、それも無ければ built-in 互換
  default に fallback します。
- 既定の base WAF rule seed は、`make crs-install` が
  `seeds/waf/rules/tukuyomi.conf` から一時 stage して DB へ import します。
- CRS file は DB `waf_rule_assets` 向けの一時 import material です。
  `make crs-install` が既定のバージョンの CRS をダウンロードして `data/tmp` で
  staging し、import 後に削除します。別のバージョンを使う場合は第13章
  13.8 節を参照してください。
- `sites.json` / `scheduled-tasks.json` / `upstream-runtime.json`、policy JSON、
  cache-rules JSON、WAF bypass JSON、PHP-FPM JSON manifest は、DB bootstrap
  以後はすべて DB seed / export artifact です。
- 本番では、`storage.db_driver` / `storage.db_path` / `storage.db_dsn` 用に
  `config.json` を **secret manager または config management から render / mount**
  してください。
- 初回起動前に `make db-migrate` → `make crs-install` の順で WAF rule asset を
  install / import し、その後で残りの seed material 用に `make db-import` を
  実行します。`db-import` は WAF rule asset を再 import しません。
- 埋め込み `Settings` 画面は DB `app_config` を編集します。listener / runtime /
  storage policy / observability 系の変更後は、service を restart してください。
- public release bundle には `Options → GeoIP Update → Update now` 用の
  companion `bin/geoipupdate` が同梱されます。`GEOIPUPDATE_BIN` で bundled
  updater path を override できます。
- managed country refresh の official wrapper は `./scripts/update_country_db.sh`
  です。
- managed GeoIP country DB、`GeoIP.conf`、update status はすべて DB-backed
  です。`data/geoip` fallback directory は配備しません。
- managed bypass override rule は DB `waf_rule_assets` に種別
  `bypass_extra_rule` として保存し、WAF rule asset を再 import すると置き換わり
  ます。`conf/rules` fallback directory は配備しません。
- WAF / access event は DB `waf_events` へ直接書き込みます。`paths.log_file` は
  古い `waf-events.ndjson` を明示的に取り込むときだけの legacy import source
  です。
- `extra_rule` の値は DB-managed override rule への logical compatibility
  reference として残ります。

## 3.5　永続 byte storage

DB ではなく file / object として保持する runtime artifact は、`persistent_storage`
block で管理します。現在の主用途は **TLS binding ACME の account key、challenge
token、証明書 cache** です。

既定は local backend です。

```json
{
  "persistent_storage": {
    "backend": "local",
    "local": {
      "base_dir": "data/persistent"
    }
  }
}
```

- single-node のオンプレ / VPS では、`/opt/tukuyomi/data/persistent` をバック
  アップ対象にしてください。
- scale-out や node replacement を前提にする場合は、local backend ではなく
  **S3 backend か共有 mount** を使います。
- S3 backend では、bucket / region / endpoint / prefix などの **非秘密情報
  だけ** を DB `app_config` に保存します。
- `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN` は env
  または platform の secret injection で渡します。
- Azure Blob Storage / Google Cloud Storage は、provider adapter が入るまで
  fail-closed のままで、local への暗黙 fallback は行いません。

ACME は、`TLS` 画面で TLS binding の `mode=acme` を選びます。
`production` / `staging` は Let's Encrypt の本番 CA / staging CA の選択で、
account email は任意です。HTTP-01 challenge を使うため、DNS 名がこのホストを
指し、外部から TCP/80 と TCP/443 に到達できる必要があります。

VPS / bare metal で初期設定ポートから `:80` / `:443` へ移行する場合は、
ブラウザーで次の順に進めます。

1. `Settings` の `Listener & Network` で、`Public listener rows` に `:80`
   の HTTP listener と `:443` の HTTPS listener を用意します。初期設定中は
   `:80` の `HTTP behavior` を `serve` のままにしておくと、TLS 設定前でも
   管理 UI へ戻る経路を残せます。
2. 同じ画面で `Enable built-in TLS on the public listener` を有効にし、
   `Save config only` を押します。
3. `systemctl restart tukuyomi` で Gateway を再起動します。
4. `TLS` 画面で TLS binding を追加し、`TLS mode=acme`、`Hosts=<DNS 名>` を
   設定します。最初は `staging` で HTTP-01 challenge と HTTPS 到達性を
   確認します。
5. `https://<DNS 名>/tukuyomi-ui/` にアクセスできることを確認してから、
   `ACME environment` を `production` に変更して `Apply` します。

`https://<IP アドレス>/...` でアクセスすると、証明書のホスト名と一致しないため
警告が出ます。必ず TLS binding の `Hosts` に設定した DNS 名で確認してください。
`staging` 証明書で確認したブラウザーは警告状態を保持することがあるため、
`production` へ切り替えた後は新しいタブやシークレットウィンドウでも確認します。

proxy engine 設定は、現在 DB `app_config` 上で `tukuyomi_proxy` 固定です。

```json
{
  "proxy": {
    "engine": {
      "mode": "tukuyomi_proxy"
    }
  }
}
```

- `tukuyomi_proxy` は built-in engine で、parser / transport / routing / health
  / retry / TLS / cache / route response headers / 1xx informational responses
  / trailers / streaming flush behavior / native Upgrade / WebSocket tunnel /
  response-sanitize pipeline を維持したまま、Tukuyomi 独自の response bridge を
  使います。
- legacy `net_http` bridge は削除済みです。`tukuyomi_proxy` 以外の engine 値は
  config validation で拒否されます。
- HTTP/1.1 と明示的な upstream HTTP/2 mode は、Tukuyomi native upstream
  transport を使います。HTTPS `force_attempt` は、ALPN で `h2` が選ばれない
  場合だけ native HTTP/1.1 へ fallback します。
- Upgrade / WebSocket handshake request は `tukuyomi_proxy` 内で処理します。
  `101 Switching Protocols` 後の WebSocket frame payload は tunnel data です。
- 本番展開前には、実 workload で benchmark してください（第18章）。
- `waf.engine.mode` は現在、`coraza` engine だけを受け付けます。`mod_security`
  は将来 adapter 用の既知 mode ですが、adapter が compile されるまでは
  fail-closed で拒否されます。
- request body は既定で検査します（`waf.request_body.mode = enforce`、
  1 request あたり最大 16 KiB）。benchmark には body の多い traffic も含め、
  誤検知への対処は第7章を参照してください。

## 3.6　public/admin listener 分離

public proxy を `:80` / `:443` に置きつつ、埋め込み admin UI / API を別の high
port に分けたい場合は、`admin.listen_addr` を設定します。typical は次のような
構成です。

```json
{
  "server": {
    "listen_addr": ":443",
    "tls": {
      "enabled": true,
      "redirect_http": true,
      "http_redirect_addr": ":80"
    }
  },
  "admin": {
    "listen_addr": ":9091",
    "external_mode": "deny_external"
  }
}
```

サンプル全体は `docs/build/config.split-listener.example.json` を参照してください。

この JSON は、DB `app_config` に入る値の例です。初回の `make db-import` より前なら、
`conf/config.json` に書いておくと DB へ取り込まれます。DB を作った後は
`conf/config.json` を書き換えても反映されないので、`Settings` 画面で保存して
service を restart します。

operator contract は次のとおりです。

- `server.listen_addr` は public listener のままです。
- `admin.listen_addr` を入れると、admin UI / API / auth は public listener から
  外れます。
- `server.public_listeners` を設定した場合は、その行が単一の public listener
  の代わりに使われます。`:9090` を残したまま `:80` の HTTP 行と `:443` の
  HTTPS 行を追加する段階移行に使います。
- `admin.external_mode` と `admin.trusted_cidrs` は admin listener 上でも継続
  して効きます。
- built-in TLS / HTTP redirect / HTTP/3 は、現在の実装では public listener
  専用です。
- 明示的な `server.public_listeners` を使う場合、ACME 用に `:80` の HTTP 行を
  残します。HTTPS 確認後に HTTP から HTTPS へ redirect したい場合は、
  `http_behavior=redirect` の HTTP listener 行として表現します。legacy の
  `server.tls.redirect_http` とは併用しません。
- `admin.listen_addr` は `server.listen_addr` および
  `server.tls.http_redirect_addr` と衝突できません。

## 3.7　Optional PHP-FPM Runtime Bundle

binary 配備先で `/options` と `/runtime-apps` を使いたい場合は、PHP-FPM の
runtime bundle を build して配置します。

標準レイアウト `/opt/tukuyomi` の場合:

```bash
make php-fpm-build RUNTIME=php85
sudo make php-fpm-copy RUNTIME=php85
```

service が書き込むため、`sudo make php-fpm-copy` は、新しく作る directory を配備先の
`data/` と同じ所有者にします。1.8.0 以前の版でコピーして `data/php-fpm/runtime/` が
root の所有のまま残っている場合は、`chown -R` で実行 user に変えてください。
`php-fpm-copy` には `rsync` が必要です。

別の配備先に stage する場合:

```bash
make php-fpm-build RUNTIME=php85
sudo make php-fpm-copy RUNTIME=php85 DEST=/srv/tukuyomi
```

`make install PREFIX="$HOME/tukuyomi"` などで login user の home 配下に入れた
場合は、copy 側も同じ配備先を指定します。この場合は通常 `sudo` は不要です。

```bash
make php-fpm-build RUNTIME=php85
make php-fpm-copy RUNTIME=php85 DEST="$HOME/tukuyomi"
```

PHP-FPM bundle を扱うときの補足は次のとおりです。

- `php-fpm-copy` は `data/php-fpm/binaries/<runtime_id>/` を、binary 配備ツリー
  へ同期します。
- `make db-import` は、実行するたびに proxy、`sites`、各 policy など DB の設定を seed の
  内容で置き換えます。空の DB への初回の import にだけ使い、稼働中の DB には実行
  しないでください。
- 配置後は Options の Runtime Inventory で Refresh するか、必要に応じて
  `tukuyomi` を restart してください。
- 不要になった staged runtime bundle は、`sudo make php-fpm-prune RUNTIME=php85`
  で削除できます。`binaries/<runtime_id>` を消します。その runtime を使う Runtime App
  が保存されている間は、`runtime/<runtime_id>` があるため、削除を断ります。
- `data/php-fpm/runtime/` はコピー対象ではなく、`tukuyomi` 起動後に Runtime
  App 定義から生成されます。
- Docker が必要なのは `php-fpm-build` の build 時だけです。bundle 配置後の
  `tukuyomi` 実行時には Docker は不要です。build のたびに公式 PHP base
  image の最新版を取得する（`docker build --pull`）ため、build host から
  container registry（既定では Docker Hub）へ接続できる必要があります。
- PHP / base image library / PECL extension の security update は、bundle を
  rebuild して再配置する必要があります。rebuild 後は
  `data/php-fpm/binaries/<runtime_id>/runtime.json` の `detected_version` で
  PHP のバージョンを確認してください。

## 3.8　Environment File

`/etc/tukuyomi/tukuyomi.env` のような env file を使います。テンプレートは
`docs/build/tukuyomi.env.example` です。

主に見直す値は次のとおりです。

- `WAF_CONFIG_FILE`
- `WAF_PROXY_AUDIT_FILE`
- `WAF_SECURITY_AUDIT_FILE`
- `WAF_SECURITY_AUDIT_BLOB_DIR`

必要な場合だけ使う security-audit key の override:

- `WAF_SECURITY_AUDIT_ENCRYPTION_KEY`
- `WAF_SECURITY_AUDIT_ENCRYPTION_KEY_ID`
- `WAF_SECURITY_AUDIT_HMAC_KEY`
- `WAF_SECURITY_AUDIT_HMAC_KEY_ID`

`persistent_storage.backend=s3` を使う場合だけ必要な S3 credential:

- `AWS_ACCESS_KEY_ID`
- `AWS_SECRET_ACCESS_KEY`
- `AWS_SESSION_TOKEN`
- `AWS_REGION` / `AWS_DEFAULT_REGION`

## 3.9　Overload Tuning

overload backpressure は DB `app_config` の `server` block で調整します。

- `max_concurrent_requests` は process-wide guard です。
- `max_concurrent_proxy_requests` は data-plane guard です。
- queue 設定は、対応する `max_concurrent_*` が `0` より大きい場合のみ有効です。
- `max_queued_proxy_requests` と `queued_proxy_request_timeout_ms` を使うと、
  proxy burst を unbounded wait にせず、短く吸収できます。
- `max_queued_requests` の既定値は `0` です。admin / API request を待たせたい
  意図がない限り、`0` か very small な値に保ってください。
- proxy saturation 中も admin / API の headroom を残したい場合は、
  `max_concurrent_requests` を `max_concurrent_proxy_requests` より大きく
  しておきます。
- 監視は `/tukuyomi-api/status` の `server_overload_global` /
  `server_overload_proxy` と、`/tukuyomi-api/metrics` の `tukuyomi_overload_*`
  を使います。

## 3.10　Secret Handling

tukuyomi の secret 取り扱いに関する原則は次のとおりです。

- `admin.session_secret` は managed app config に置き、ブラウザーに露出させない
  ように扱います。
- `TUKUYOMI_ADMIN_BOOTSTRAP_USERNAME` / `TUKUYOMI_ADMIN_BOOTSTRAP_PASSWORD` は、
  admin user table が空の **初回 owner bootstrap だけ** に使います。
- `/auth/login` の POST が HTTP 401 を返す場合は、入力した認証情報が既存の
  管理ユーザーと一致していません。HTTP でアクセスしていること自体が 401 の
  原因ではありません。ただし本番公開前には HTTPS、または前段の TLS 終端を必ず
  用意してください。
- ブラウザー operator は username / password で sign in し、same-origin の
  DB-backed session cookie を受け取ります。
- CLI / 自動化は、shared admin API key ではなく **user ごとの personal access
  token** を使います。
- `tukuyomi` の既定 posture は `admin.external_mode=api_only_external` です。
  remote admin API が不要なら `deny_external` に絞ってください。
  `INSTALL_ROLE=center-protected` で、初回ホスト設定のために `full_external` を指定した
  場合（3.3.2 節）は、TLS とリスナー設定が終わったら Gateway Settings で再度絞って
  ください。
- non-loopback listener で `admin.external_mode=full_external` を使う場合は、
  起動時 warning だけに頼らず、front-side の allowlist / auth を必ず追加して
  ください。
- `admin.trusted_cidrs` を public / catch-all network まで広げた場合も、
  埋め込み管理 UI / API は trusted source へ再露出されます。起動時は warning
  のみで止まらない、という点に注意してください。
- `security_audit.key_source=env` を使うときだけ、暗号鍵と HMAC 鍵を env file
  に置きます。

## 3.11　systemd ユニット

systemd 配備で使う sample ユニットは、`docs/build/` 以下に揃っています。

- `tukuyomi.service.example`
- `tukuyomi-center.service.example`
- `tukuyomi.socket.example`
- `tukuyomi-admin.socket.example`
- `tukuyomi-redirect.socket.example`
- `tukuyomi-http3.socket.example`
- `tukuyomi-scheduled-tasks.service.example`
- `tukuyomi-scheduled-tasks.timer.example`
- `tukuyomi.env.example`
- `tukuyomi-center.env.example`

gateway sample ユニットは、`User=tukuyomi` のまま `AmbientCapabilities=CAP_NET_BIND_SERVICE`
を付け、`:80` / `:443` のような low port bind を **root 常駐なし** で行う前提
です。Center ユニットは `tukuyomi center` を起動し、既定では low port bind
capability を必要としません。

Center 単体 listener の初期値は `tukuyomi-center.env` に置き、初回起動後は
Center の `Settings` から編集できます。対象は Center listen address、API/UI
base path、manual TLS の証明書／鍵 path です。listener と TLS の変更は
`tukuyomi-center` の再起動後に反映されます。

graceful binary replacement が必要な場合は、systemd の **socket activation**
を推奨します。socket unit が public / admin / redirect / HTTP3 listener を
保持するため、service process の shutdown / restart と、listener bind race を
分離できます。

### 3.11.1　gateway の登録例

```bash
sudo install -d -m 755 /etc/tukuyomi
sudo install -m 640 docs/build/tukuyomi.env.example /etc/tukuyomi/tukuyomi.env
sudo install -m 644 docs/build/tukuyomi.service.example /etc/systemd/system/tukuyomi.service
sudo install -m 644 docs/build/tukuyomi-scheduled-tasks.service.example /etc/systemd/system/tukuyomi-scheduled-tasks.service
sudo install -m 644 docs/build/tukuyomi-scheduled-tasks.timer.example /etc/systemd/system/tukuyomi-scheduled-tasks.timer
sudo systemctl daemon-reload
sudo systemctl enable --now tukuyomi
sudo systemctl enable --now tukuyomi-scheduled-tasks.timer
sudo systemctl status tukuyomi
```

### 3.11.2　Center の登録例

```bash
sudo install -d -m 755 /etc/tukuyomi
sudo install -m 640 docs/build/tukuyomi-center.env.example /etc/tukuyomi/tukuyomi-center.env
sudo install -m 644 docs/build/tukuyomi-center.service.example /etc/systemd/system/tukuyomi-center.service
sudo systemctl daemon-reload
sudo systemctl enable --now tukuyomi-center
sudo systemctl status tukuyomi-center
```

### 3.11.3　socket activation の登録例

```bash
sudo install -m 644 docs/build/tukuyomi.socket.example /etc/systemd/system/tukuyomi.socket
sudo install -m 644 docs/build/tukuyomi-admin.socket.example /etc/systemd/system/tukuyomi-admin.socket
sudo install -m 644 docs/build/tukuyomi-redirect.socket.example /etc/systemd/system/tukuyomi-redirect.socket
sudo install -m 644 docs/build/tukuyomi-http3.socket.example /etc/systemd/system/tukuyomi-http3.socket
sudo mkdir -p /etc/systemd/system/tukuyomi.service.d
sudo install -m 644 docs/build/tukuyomi.service.socket-activation.conf.example /etc/systemd/system/tukuyomi.service.d/socket-activation.conf
sudo systemctl daemon-reload
sudo systemctl enable --now tukuyomi.socket
sudo systemctl enable --now tukuyomi.service
```

socket activation を有効化するときの注意点は次のとおりです。

- 有効化する socket unit は、**effective DB `app_config` と一致するもの
  だけ** にしてください。
- `ListenStream` / `ListenDatagram` は `server.listen_addr` /
  `admin.listen_addr` / `server.tls.http_redirect_addr` / HTTP/3 UDP port と
  一致している必要があります。
- process は inherited socket address を検証し、不一致なら fail-closed します。
- admin / redirect / HTTP/3 の socket unit を有効化する場合、service drop-in の
  対応する `Sockets=` 行を uncomment してください。これにより
  `systemctl restart tukuyomi.service` でも、同じ inherited descriptor を使い、
  direct bind に戻らないようにできます。

### 3.11.4　Graceful replacement

```bash
sudo install -m 755 bin/tukuyomi /opt/tukuyomi/bin/tukuyomi
sudo systemctl restart tukuyomi.service
```

socket activation 有効時は、systemd が listening socket を保持するので、restart の
間に届いた接続は拒否されず、新 process が起動するまで待たされます。旧 process は
受け付け済みの HTTP request を drain して終了し、その後に新 process が同じ descriptor
で起動します。`SIGTERM` / `SIGINT` / `SIGHUP` はすべて graceful shutdown を起動します。
Gateway は公開側の HTTP/2 接続に GOAWAY を送り、処理中のストリームが終わるまで待ちます。
Upgrade / WebSocket のような long-lived connection も tracking して、
`server.graceful_shutdown_timeout_sec` まで待ち、timeout 後に force close
します。HTTP/3 UDP socket handoff には対応しますが、既存 QUIC connection は
process replacement をまたいでは維持されません。

Runtime App の起動中に停止シグナルを送ると、Gateway は起動処理を終えてから
停止します。それより前（データベースの応答を待っている間など）は、すぐに終了します。停止処理に入ると、リクエストの完了を待っている間も Runtime App を
自動で起動し直しません。

`supervised` でワーカーの入れ替え中に停止すると、切り替え前なら
スーパーバイザーは新しいワーカーの起動を取り消します。切り替え後なら、
処理中のリクエストが残る旧ワーカーの終了も待ちます。
スーパーバイザーが強制終了すると、ワーカーは新しい接続の受け付けをやめ、
処理中のリクエストの完了を待って終了します。

Linux では、Runtime App を起動した Gateway プロセスが強制終了すると、
カーネルは、Gateway が直接起動した PHP-FPM と Starman のマスター、daemon に
`SIGTERM` を送ります。その先の子プロセスには届きません。ラッパースクリプトで
daemon を起動するときは `exec` を使うか、シグナルを転送してください。

## 3.12　補足メモ

- sample ユニットは `WorkingDirectory=/opt/tukuyomi` を使うため、相対 `conf/`
  / `audit/` / `data/tmp/` は deployment root 内に収まります。
- `server.graceful_shutdown_timeout_sec` の既定値は `30` です。deploy 中も
  WebSocket を長時間維持する運用なら、値を引き上げてください。
  `runtime.process_model` が `supervised` のとき、supervisor は worker が drain
  し終わるまで、この時間に 5 秒を足した時間（最短 10 秒）だけ待ち、それを過ぎると
  worker を kill します。supervisor は、worker が終わった後に Runtime App を
  1 つずつ止めます。service ユニットの `TimeoutStopSec` には、この時間に
  Runtime App の停止にかかる時間（daemon では最長で `graceful_stop_sec`）を
  足した値を設定してください。Gateway の sample ユニットは `90` で、Runtime App
  の停止に 55 秒を見込んでいます。sample ユニットには `KillMode=mixed` も入れて
  あります。systemd の既定のままだと、PHP-FPM、Starman、daemon にも Gateway と
  同時に停止シグナルが届き、処理中の request が `502` で失敗します。自分で用意した
  ユニットにも、この 2 行を足してください。`tukuyomi release-activate` は worker を入れ替える
  コマンドで、最長 90 秒で終わるため、graceful shutdown の時間がそれより長い
  ときは、収まるように短くします。supervisor は入れ替わりません。1.7.3 以前から
  更新したときは、service を一度再起動してください。古い supervisor は、設定に
  かかわらず 10 秒しか待たないためです。
- scheduled-task service も同じ working directory と env file を使うため、
  `run-scheduled-tasks` から main service と同じ `conf/` / `data/scheduled-tasks/`
  を参照できます。
- sample ユニットは `CAP_NET_BIND_SERVICE` を付けるので、`server.listen_addr=:443`
  や `server.tls.http_redirect_addr=:80` の direct bind に対応します。
- split-listener deployment では、`admin.listen_addr=:9091` のような high port
  を使うのが通例なので、admin listener 用の追加 capability は不要です。
- `admin.listen_addr` は port 分離だけを行います。到達可否は引き続き
  `admin.external_mode` と `admin.trusted_cidrs` で制御してください。
- Gateway の split listener では、`admin.listen_addr` 側に built-in TLS
  はありません。trusted private network か、front proxy 側で TLS を terminate
  する前提で運用してください。Center 単体には Center `Settings` 側に
  manual TLS listener 設定があります。
- `CAP_NET_BIND_SERVICE` は **low port bind 用だけ** の capability です。
  `php-fpm` を `www-data` など `tukuyomi` 以外の UID/GID へ切り替えるには、
  引き続き root 起動が必要です。
- `tukuyomi` を直接公開し、built-in HTTP/3 を有効化する場合は、listener port の
  TCP / UDP を両方開けてください。
- 展開済みの release bundle では、`testenv/release-binary/` が最短の smoke 導線
  です。
- rollout 前にこの staged-runtime 導線をローカルで検証するなら、
  `make binary-deployment-smoke` を使います。

## 3.13　次章への橋渡し

ここまでで、Linux ホストへの systemd 配備の全体像、`make install` の挙動、
実行レイアウト、永続 byte storage、split listener、PHP-FPM bundle、env file、
overload tuning、secret 取り扱い、systemd unit の登録と socket activation を
ひととおり押さえました。

次章では、同じ tukuyomi をコンテナとして運用する場合の Tier 区分、
Tier ごとの推奨 topology、ECS / Kubernetes / Azure Container Apps の deploy
artifact、共有 writable path、config と secret の供給経路、を扱います。
