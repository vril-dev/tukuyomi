# Binary Deployment

この手順は、Linux ホスト上で `tukuyomi` をシングルバイナリとして `systemd` 管理で動かす前提です。

想定環境:

- オンプレ Linux サーバー
- VPS
- VM
- EC2

## ビルド

作業端末またはビルドホストで実行します。

事前に必要なもの:

- `make`
- Go toolchain 1.26.12 以上
- Gateway ／ Center UI をビルドするための Node.js 24 LTS + npm 11+、または Docker

Node.js 24 LTS + npm 11+ がローカルに無い場合、既定の `tools/npm-node24.sh` は
Docker イメージ `node:24-alpine` を使います。この場合、インストール実行ユーザーが
Docker API にアクセスできる必要があります。Docker をインストールしただけでは足りず、
通常は `docker` グループへの追加後に再ログインが必要です。

最小構成の Ubuntu VPS では、たとえば次のように準備します。

```bash
sudo apt update
sudo apt install -y make curl ca-certificates git docker.io
sudo usermod -aG docker "$USER"
```

いったんログアウトして再ログインした後、`docker ps` が通ることを確認してください。
Go はディストリビューションのパッケージが古い場合があるため、Go 公式 tarball から
1.26.12 以上を入れてください。

`data/conf/config.json` の `admin.session_secret` に
16 文字以上の乱数を設定してください。リポジトリにはこの値が無く、無いままだと
サーバーは起動しません。バイナリを作るだけなら `make build` で
足ります。`make install` は、この値を自動で作ります。

```bash
make setup
make build
```

生成物は `bin/tukuyomi` です。

Gateway ／ Center UI のビルドには Node.js 24 LTS と npm 11+ が必要です。Makefile は既定で `tools/npm-node24.sh` を使うため、ローカルに Node 24／npm 11 があればそれを使い、無ければ Docker イメージ `node:24-alpine` にフォールバックします。このラッパーを意図的に差し替える場合のみ `NPM=/path/to/npm` を指定してください。

埋め込みの Gateway ／ Center UI を更新済みで、Go バイナリだけを再ビルドしたい場合は次を使います。

```bash
make go-build
```

再現性のあるリリースアーティファクトを作る場合は次を使います。

```bash
make release-linux-all
```

`VERSION` は現在の Git tag またはリリースブランチから自動判定されます。
意図して上書きする場合だけ `VERSION=vX.Y.Z` を指定します。

## One-shot install

Linux ホストへ直接導入する場合は、次の 1 コマンドでビルド、ランタイムツリーの作成、DB マイグレーション、WAF／CRS アセットのインポート、初回 DB シード投入、systemd ユニットの配置までを実行できます。
`INSTALL_ROLE` を省略した場合は `gateway` です。

```bash
make install TARGET=linux-systemd
```

Center をコントロールプレーンホストへ導入する場合は次を使います。

```bash
make install TARGET=linux-systemd INSTALL_ROLE=center
```

同じホスト上の Gateway front の背後に Center を置く場合は、protected Center role を使います。

```bash
make install TARGET=linux-systemd INSTALL_ROLE=center-protected
```

主なオーバーライド:

```bash
make install TARGET=linux-systemd \
  INSTALL_ROLE=gateway \
  PREFIX=/opt/tukuyomi \
  INSTALL_ENABLE_SCHEDULED_TASKS=0 \
  INSTALL_DB_SEED=auto
```

初回ログイン用の owner を明示したい場合は、インストール時に次のように渡します。
省略した場合、インストーラーがランダムな初期パスワードを生成し、インストールログの最後に 1 回だけ表示します。

```bash
TUKUYOMI_ADMIN_BOOTSTRAP_USERNAME=admin \
TUKUYOMI_ADMIN_BOOTSTRAP_PASSWORD='replace-with-a-long-random-password' \
make install TARGET=linux-systemd INSTALL_ROLE=center-protected
```

挙動:

- `PREFIX` の既定値は `/opt/tukuyomi`
- `INSTALL_ROLE=gateway` は `tukuyomi.service`、`tukuyomi.env`、`conf/config.json`、WAF／CRS アセットのインポート、Gateway 用初回 DB シード、スケジュールタスク用タイマーを対象にします
- Gateway インストールは `runtime.process_model=supervised` を書き込みます。スーパーバイザーが TCP リスナーを所有し、レディネス確認後に初期ワーカーをアクティブ化します。既存 Gateway 設定に対しては、インストール時に `runtime.process_model` のみをピンポイントで更新します。レガシーなシングルプロセス Gateway からの初回移行は、リスナーの所有者が変わるため通常のサービス再起動が必要です。HTTP/3 UDP ソケットのハンドオフには対応しますが、既存の QUIC 接続はプロセス入れ替えをまたいで維持されません
- `INSTALL_ROLE=center` は `tukuyomi-center.service`、`tukuyomi-center.env`、`conf/config.center.json` を対象とし、DB マイグレーションのみを実行します。WAF／CRS インポート、Gateway シード、スケジュールタスクは実行しません
- `INSTALL_ROLE=center-protected` は `tukuyomi.service` と `tukuyomi-center.service` の両方を導入します。Center は loopback で待ち受け、Gateway seed は `/center-ui`、operator 向けの `/center-manage-api`、Gateway/device 向けの `/center-api` path を `http://127.0.0.1:9092` へ転送します。remote Gateway は `/center-api/v1` 配下をポーリングします。Gateway の IoT / Edge device authentication を有効化し、対応する Center 承認もローカルで bootstrap します。Gateway 管理 UI は既定の `admin.external_mode=api_only_external` のままで、開けるのは `admin.trusted_cidrs`（既定はループバックとプライベートアドレス）からだけです。`admin.external_mode` が空文字でも、初期設定ではこの既定の動作を保ちます。それ以外の場所のブラウザーで TLS / Let's Encrypt、リスナーポート、Gateway front の初回設定をする場合は、`INSTALL_CENTER_PROTECTED_GATEWAY_ADMIN_EXTERNAL_MODE=full_external` を付けてインストールします。設定後は Gateway Settings で `admin.external_mode` を `api_only_external` または `deny_external` に戻してください。この role は同一ホスト上の Gateway も含むため、スケジュールタスク用タイマーも既定で導入します
- `center-protected` を再インストールするときは、デバイス ID の表記を登録済みのものとそろえてください。表記が異なる ID を MySQL が同じとみなす場合、Center は初期登録を拒否します。登録済みのデバイスに変更はありません
- `INSTALL_CENTER_API_BASE_PATH` は Center UI が使う管理 API path です。既定値は `/center-manage-api` です。`INSTALL_CENTER_GATEWAY_API_BASE_PATH` は Gateway/device 向けに公開する API path で、既定値は `/center-api` です
- `center-protected` では、`/center-ui` と `/center-manage-api` の管理用 route を Proxy Rules の `access.allow_cidrs` で制限します。remote Gateway がポーリングする `/center-api/v1` の Gateway/device API route は開けたままにします
- Center を直接公開する場合の送信元 IP allowlist は 3 種類あります。`TUKUYOMI_CENTER_CLIENT_ALLOW_CIDRS` は Center UI client、`TUKUYOMI_CENTER_MANAGE_API_ALLOW_CIDRS` は管理 API、`TUKUYOMI_CENTER_API_ALLOW_CIDRS` は Gateway/device API に適用します。client と Gateway/device は空欄なら任意の送信元を許可し、管理 API は既定で loopback と private/local CIDR を許可します
- Center は、リクエストヘッダーで署名されていないデバイスのアップロードを拒否します。1.6.7 より前の Gateway はこのヘッダーを送りません。そのような Gateway が残っている間は `TUKUYOMI_CENTER_REQUIRE_SIGNED_DEVICE_UPLOAD_HEADERS=false` を設定し、すべて更新したら設定を外してください。1.8.0 から、既定値は `true` です。以前のバージョンがインストールした環境ファイルには `false` の行があり、`make install` はその行を残します。その場合、Center は起動時に警告を出します
- `PREFIX` が実行ユーザーのホーム配下にある場合、`INSTALL_CREATE_USER=auto` は実行ユーザーをそのままランタイムユーザーとし、`useradd` は実行しません
- ホーム配下にインストールしたランタイムツリーは、その login ユーザーとプライマリグループの所有になります
- `/opt/tukuyomi` などのシステムパスの場合、既定では `tukuyomi` システムユーザー／グループを作成または再利用します
- システムパスへのサービスアカウント運用では、配備ルートと `bin/`、`scripts/`、`conf/` は root 管理、`db/`、`audit/`、`cache/`、`data/` はランタイムユーザーが書き込み可能になります
- ロールごとの設定／env ファイルは既定では上書きしません
- ホストインストールで権限が必要な操作のみ `sudo` を使用します。ビルドは通常ユーザーのまま実行できます
- 初回作成する env ファイルと systemd ユニットは `PREFIX` に合わせて生成されます
- ロール用の設定ファイルは root 所有 `0640` とし、サービスグループに読み取りのみを与えます
- env ファイルはシークレットを含む前提で root 所有 `0640` のまま保持します
- SQLite の DB ファイルと、その `-wal` ／ `-shm` ／ `-journal` ファイルはランタイムユーザー所有の `0600` とします。ランタイムは起動のたびにこのモードにし、できなければ起動しません。バックアップなどで DB を読むときはランタイムユーザーとして実行します
- DB マイグレーション後、ホストインストールは導入対象 role ごとの DB に初期 owner bootstrap を実行します。bootstrap password が未指定、または開発用プレースホルダーのままの場合は、ランダムな初期パスワードを生成してインストールログの最後に 1 回だけ表示します。既存の管理ユーザーはリセットしません
- `INSTALL_DB_SEED=auto` は SQLite DB がまだ存在しない初回のみ `db-import` を実行します
- 初回 DB シードでは `primary` という既定アップストリームが作成されます。プロキシにトラフィックを流す前に、実際のバックエンドエンドポイントへ調整してください
- 既存 DB がある状態での再実行時は、DB マイグレーションを行い、WAF／CRS アセットを再インポートします。再インポートでは、UI で編集したルールを含め、すべての WAF ルールアセットが置き換わります。導入済みの環境では、現在のアセットを保持するために `INSTALL_REFRESH_WAF_ASSETS=0` を指定できます（初回のインストールにはアセットが無く、インポートしないと起動できません）。CRS のバージョンを指定するには `CRS_VERSION=<tag>` を指定します。[OWASP CRS の更新](#owasp-crs-の更新) を参照してください
- MySQL ／ PostgreSQL の空 DB を初期投入する場合は `INSTALL_DB_SEED=always` を明示してください
- スケジュールタスク用タイマーは既定で有効化します。このホストでスケジュールタスクを実行しない場合は `INSTALL_ENABLE_SCHEDULED_TASKS=0` を指定してください
- スモーク／パッケージステージング用に `DESTDIR=<tmp> INSTALL_ENABLE_SYSTEMD=0` が利用できます

ログインユーザーで明示的に動作させる場合の例:

```bash
make install TARGET=linux-systemd \
  PREFIX="$HOME/tukuyomi" \
  INSTALL_USER="$(id -un)" \
  INSTALL_GROUP="$(id -gn)" \
  INSTALL_CREATE_USER=0
```

ECS ／ Kubernetes ／ Azure Container Apps 向けは、ホストインストールではなく `make deploy-render` を使います。詳細は [container-deployment.ja.md](container-deployment.ja.md) を参照してください。

## 実行レイアウト

バイナリは、作業ディレクトリ配下に次のレイアウトを前提としています。

```text
/opt/tukuyomi/bin/tukuyomi
/opt/tukuyomi/conf/
/opt/tukuyomi/db/
/opt/tukuyomi/audit/
/opt/tukuyomi/cache/
/opt/tukuyomi/data/persistent/
/opt/tukuyomi/data/tmp/
```

バンドルに同梱されるブートストラップ／サンプル:

- `conf/config.json`
- `conf/crs-disabled.conf`
- `scripts/update_country_db.sh`

初回 DB インポート前に、必要に応じてオペレーターが配置するシード／インポートファイル:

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
- `make crs-install` で `data/tmp/...` 配下にステージングする WAF／CRS インポート素材

これらは空 DB の初期投入や、インポート／エクスポート用の素材です。対応する正規化済み DB レコードが存在するようになった後は、ランタイムは正規化済みドメインを DB から直接読み込み、ファイルの復元を起動条件にしません。インポート後の本番起動で必要なのは、DB ブートストラップ用 `conf/config.json` と DB レコードのみです。

初回 DB インポート前に使う PHP-FPM 関連の追加物:

- `data/php-fpm/binaries/<runtime_id>/`
- `data/php-fpm/inventory.json`
- `data/php-fpm/vhosts.json`

インポート後、同梱の PHP-FPM を使う場合は実行ファイル本体のバンドルは必要ですが、`inventory.json`、`vhosts.json`、`runtime.json`、`modules.json` はランタイムの参照元ではありません。

スケジュールタスクの実行状態は次を使用します。

- `data/scheduled-tasks/`

マネージド GeoIP 国別データベース更新も使う場合の追加物:

- `scripts/update_country_db.sh`

通常は `make install` を使ってください。手で配置する場合の例:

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

1. 配置した `/opt/tukuyomi/conf/config.json` の `admin.session_secret` に、16 文字以上の乱数を設定します。
2. DB を配置先に作ります。`make db-migrate`、`make crs-install`、`make db-import` を、この順に、root で `DB_MIGRATE_WORKDIR=/opt/tukuyomi` を付けて実行します（例: `sudo env "PATH=$PATH" make db-migrate DB_MIGRATE_WORKDIR=/opt/tukuyomi`）。付けないと、DB は作業中のリポジトリの `data/db/` に作られます。
3. 最後に、`/opt/tukuyomi` の `db/`、`audit/`、`cache/`、`data/` の所有者を `tukuyomi:tukuyomi` にします。

注意:

- `data/conf/*.bak` は本番へ持ち込まないでください
- `config.json` は DB 接続のブートストラップ用です。リリースサンプルは `storage` ブロックのみを保持しています
- `conf/proxy.json` は DB `proxy_rules` の任意のシード／インポート／エクスポート素材です
- `conf/sites.json` は DB `sites` の任意のシード／インポート／エクスポート素材です
- 公開リリースバンドルには `conf/config.json` と、空 DB 向けランタイムシードである `seeds/conf/config-bundle.json` が同梱されます
- `conf/proxy.json` やポリシー JSON など設定済みファイルが存在しない場合、`make db-import` は `seeds/conf/config-bundle.json` を読み込み、その後ビルトインの互換デフォルトへフォールバックします
- 既定のベース WAF ルールシードは、`make crs-install` が `seeds/waf/rules/tukuyomi.conf` から一時ステージングして DB へインポートします
- CRS ファイルは DB `waf_rule_assets` 向けの一時インポート素材であり、`make crs-install` が既定のバージョンの CRS をダウンロードして `data/tmp` にステージングし、インポート後に削除します。別のバージョンを使う場合は [OWASP CRS の更新](#owasp-crs-の更新) を参照してください
- config bundle 内の sites、scheduled tasks、upstream runtime、policy、cache rules、WAF bypass、PHP-FPM/PSGI マニフェストは、DB ブートストラップ後は DB のシード／エクスポート用アーティファクトです
- 本番では `storage.db_driver`、`storage.db_path`、`storage.db_dsn` 用の `config.json` を、シークレットマネージャー／構成管理から生成・マウントしてください
- 初回起動前に `make db-migrate`、`make crs-install` の順で WAF ルールアセットをインストール／インポートし、その後に残りのシード素材用として `make db-import` を実行します。`db-import` は WAF ルールアセットを再インポートしません
- 埋め込みの `Settings` 画面は DB `app_config` を編集します。リスナー／ランタイム／ストレージポリシー／オブザーバビリティ系の変更後はサービスを再起動してください
- 公開リリースバンドルには、`Options -> GeoIP Update -> Update now` 用の同梱バイナリ `bin/geoipupdate` が含まれます
- `GEOIPUPDATE_BIN` を使うと、同梱アップデータのパスをオーバーライドできます
- マネージド国別データベース更新の公式ラッパーは `./scripts/update_country_db.sh` です
- マネージド GeoIP 国別 DB、`GeoIP.conf`、更新ステータスは DB を正として保持します。`data/geoip` フォールバックディレクトリは配備しません
- マネージドなバイパスのオーバーライドルール（`extra_rule` の本体）は、DB `waf_rule_assets` の種別 `bypass_extra_rule` として保存されます。`conf/rules` フォールバックディレクトリは配備しません。WAF ルールアセットを再インポートすると置き換わります
- WAF ／アクセスイベントは DB `waf_events` へ直接書き込みます。`paths.log_file` は古い `waf-events.ndjson` を明示的に取り込む場合のみ使用するレガシーインポート元です
- `extra_rule` の値は、DB マネージドなオーバーライドルールへの論理的な互換参照として残ります

## 永続バイトストレージ

DB ではなくファイル／オブジェクトとして保持するランタイムアーティファクトは `persistent_storage` で管理します。
現在の用途には、サイト管理 ACME のアカウント鍵、チャレンジトークン、証明書キャッシュ、および WAF log archive が含まれます。

既定はローカルバックエンドです。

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

- シングルノードのオンプレ／VPS では、`/opt/tukuyomi/data/persistent` をバックアップ対象にしてください
- スケールアウトやノード入れ替えを前提にする場合は、ローカルバックエンドではなく S3 バックエンドか共有マウントを使用してください
- S3 バックエンドでは、バケット／リージョン／エンドポイント／プレフィックスなどの非機密情報のみを DB `app_config` に保存します
- `AWS_ACCESS_KEY_ID`、`AWS_SECRET_ACCESS_KEY`、`AWS_SESSION_TOKEN` は env ／プラットフォームのシークレット注入経由で渡します
- Azure Blob Storage ／ Google Cloud Storage は、プロバイダーアダプタが導入されるまでフェイルクローズし、ローカルへ暗黙にフォールバックすることはありません

ACME は、`TLS` 画面で TLS binding の `mode=acme` を選択して設定します。
`production` ／ `staging` は Let's Encrypt の本番 CA ／ステージング CA の選択で、アカウントメールは任意です。
HTTP-01 チャレンジを使うため、DNS 名がこのホストを指し、外部から TCP/80 と TCP/443 に到達できる必要があります。

VPS や bare metal で初期設定ポートから `:80` / `:443` へ移行する場合は、次の順で進めます。

1. `Settings` の `Listener & Network` で、`Public listener rows` に `:80` の HTTP listener と `:443` の HTTPS listener を用意します。初期設定中は `:80` の `HTTP behavior` を `serve` のままにしておくと、管理 UI に戻る経路を残しやすくなります。
2. 同じ画面で `Enable built-in TLS on the public listener` を有効にし、`Save config only` を押します。
3. `systemctl restart tukuyomi` で Gateway を再起動します。
4. `TLS` 画面で TLS binding を追加し、`TLS mode=acme`、`Hosts=<DNS 名>` を設定します。最初は `staging` で HTTP-01 チャレンジと HTTPS 到達性を確認します。
5. `https://<DNS 名>/tukuyomi-ui/` にアクセスできることを確認してから、`ACME environment` を `production` に変更して `Apply` します。

`https://<IP アドレス>/...` でアクセスすると、証明書のホスト名と一致しないため警告が出ます。必ず TLS binding の `Hosts` に設定した DNS 名で確認してください。`staging` 証明書で確認したブラウザーは警告状態を保持することがあるため、`production` へ切り替えた後は新しいタブやシークレットウィンドウでも確認します。

プロキシエンジン設定は、現在 DB `app_config` 上で `tukuyomi_proxy` 固定です。

```json
{
  "proxy": {
    "engine": {
      "mode": "tukuyomi_proxy"
    }
  }
}
```

- `tukuyomi_proxy` は組み込みエンジンで、同一のパーサー、トランスポート、ルーティング、ヘルスチェック、リトライ、TLS、キャッシュ、ルートのレスポンスヘッダー、1xx 情報レスポンス、トレーラー、ストリーミングフラッシュ挙動、ネイティブ Upgrade／WebSocket トンネル、レスポンスサニタイズパイプラインを保持したまま、Tukuyomi 独自のレスポンスブリッジを使用します
- レガシーな `net_http` ブリッジは削除済みです。`tukuyomi_proxy` 以外のエンジン値は設定検証で拒否されます
- HTTP/1.1 と明示的なアップストリーム HTTP/2 モードは、Tukuyomi ネイティブのアップストリームトランスポートを使用します。HTTPS の `force_attempt` は、ALPN で `h2` が選ばれなかった場合のみネイティブ HTTP/1.1 へフォールバックします
- Upgrade ／ WebSocket のハンドシェイクリクエストは `tukuyomi_proxy` 内で処理します。`101 Switching Protocols` 後の WebSocket フレームペイロードはトンネルデータです
- 本番展開前に、実ワークロードでベンチマークを取ってください
- `waf.engine.mode` は現状、利用可能な `coraza` エンジンのみを受け付けます。`mod_security` は将来のアダプタ用に予約された既知のモードですが、アダプタが組み込まれるまではフェイルクローズで拒否されます
- リクエストボディは既定で検査します（`waf.request_body.mode=enforce`、1 リクエストあたり最大 16 KiB）。ベンチマークにはボディの多いトラフィックも含めてください

## 公開／管理リスナー分離

公開プロキシを `:80` ／ `:443` で公開しつつ、埋め込みの管理 UI／API を別の高位ポートに分離したい場合は、`admin.listen_addr` を設定します。

サンプル:

- [config.split-listener.example.json](config.split-listener.example.json)

典型例:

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

オペレーターコントラクト:

- `server.listen_addr` は引き続き公開リスナー
- `admin.listen_addr` を設定すると、管理 UI／API／認証は公開リスナーから分離されます
- `admin.external_mode` と `admin.trusted_cidrs` は、管理リスナー上でも引き続き機能します
- 組み込み TLS ／ HTTP リダイレクト ／ HTTP/3 は、現バージョンでは公開リスナー専用です
- `admin.listen_addr` は `server.listen_addr` および `server.tls.http_redirect_addr` と衝突できません

## オプションの PHP-FPM ランタイムバンドル

バイナリ配備先で `/options` と `/runtime-apps` を使いたい場合は、ランタイムバンドルをビルドして配置します。

標準レイアウト `/opt/tukuyomi` を使用する場合:

```bash
make php-fpm-build RUNTIME=php85
sudo make php-fpm-copy RUNTIME=php85
```

サービスが書き込むため、`sudo make php-fpm-copy` は、新しく作るディレクトリを配備先の `data/` と同じ所有者にします。1.8.0 以前の版でコピーして `data/php-fpm/runtime/` が root の所有のまま残っている場合は、`chown -R` で実行ユーザーに変えてください。`php-fpm-copy` には `rsync` が必要です。

別の配備先にステージングする場合:

```bash
make php-fpm-build RUNTIME=php85
sudo make php-fpm-copy RUNTIME=php85 DEST=/srv/tukuyomi
```

`make install PREFIX="$HOME/tukuyomi"` などでログインユーザーのホーム配下にインストールした場合は、コピー先にも同じ配備先を指定します。この場合は通常 `sudo` は不要です。

```bash
make php-fpm-build RUNTIME=php85
make php-fpm-copy RUNTIME=php85 DEST="$HOME/tukuyomi"
```

補足:

- `php-fpm-copy` は `data/php-fpm/binaries/<runtime_id>/` をバイナリ配備ツリーへ同期します
- `make db-import` は、実行するたびに proxy、`sites`、各ポリシーなど DB の設定をシードの内容で置き換えます。空の DB への初回のインポートにだけ使い、稼働中の DB には実行しないでください
- 配置後は、Options の Runtime Inventory で Refresh するか、必要に応じて `tukuyomi` を再起動してください
- 不要になったステージング済みランタイムバンドルは、`sudo make php-fpm-prune RUNTIME=php85` で削除できます。`binaries/<runtime_id>` を削除します。そのランタイムを使う Runtime App が保存されている間は、`runtime/<runtime_id>` があるため、削除を断ります
- `data/php-fpm/runtime/` はコピー対象ではなく、`tukuyomi` 起動後に Runtime App 定義から生成されます
- Docker が必要なのは `php-fpm-build` のビルド時のみです。バンドル配置後の `tukuyomi` 実行時には Docker は不要です。ビルドのたびに公式 PHP ベースイメージの最新版を取得する（`docker build --pull`）ため、ビルドするホストからコンテナーレジストリ（既定では Docker Hub）へ接続できる必要があります
- PHP ／ベースイメージライブラリ ／ PECL 拡張のセキュリティ更新は、バンドルを再ビルドしたうえで再配置する必要があります。再ビルド後は `data/php-fpm/binaries/<runtime_id>/runtime.json` の `detected_version` で PHP のバージョンを確認してください

## env ファイル

`/etc/tukuyomi/tukuyomi.env` のような env ファイルを使用します。

テンプレート:

- [tukuyomi.env.example](tukuyomi.env.example)

主に見直す値:

- `WAF_CONFIG_FILE`
- `WAF_PROXY_AUDIT_FILE`
- `WAF_SECURITY_AUDIT_FILE`
- `WAF_SECURITY_AUDIT_BLOB_DIR`

必要な場合のみ使用するセキュリティ監査鍵のオーバーライド:

- `WAF_SECURITY_AUDIT_ENCRYPTION_KEY`
- `WAF_SECURITY_AUDIT_ENCRYPTION_KEY_ID`
- `WAF_SECURITY_AUDIT_HMAC_KEY`
- `WAF_SECURITY_AUDIT_HMAC_KEY_ID`

`persistent_storage.backend=s3` の場合のみ必要となる S3 認証情報:

- `AWS_ACCESS_KEY_ID`
- `AWS_SECRET_ACCESS_KEY`
- `AWS_SESSION_TOKEN`
- `AWS_REGION` ／ `AWS_DEFAULT_REGION`

## 過負荷チューニング

過負荷制御は DB `app_config` の `server` 配下で調整します。

- `max_concurrent_requests` はプロセス全体のガードです
- `max_concurrent_proxy_requests` はデータプレーンのガードです
- キュー設定は、対応する `max_concurrent_*` が `0` より大きい場合のみ有効になります
- `max_queued_proxy_requests` と `queued_proxy_request_timeout_ms` を使うと、プロキシ側のバーストを無制限の待ちにせず短時間で吸収できます
- `max_queued_requests` の既定値は `0` です。管理／API リクエストを待たせる意図がない限り、`0` か十分小さな値に保ってください
- プロキシが飽和している間も管理／API のヘッドルームを残したい場合は、`max_concurrent_requests` を `max_concurrent_proxy_requests` より大きく設定してください
- `/tukuyomi-api/status` の `server_overload_global` ／ `server_overload_proxy` と、`/tukuyomi-api/metrics` の `tukuyomi_overload_*` を監視してください

## シークレットの取り扱い

- `admin.session_secret` は管理対象のアプリケーション設定に保持し、ブラウザーへ露出しないでください
- `TUKUYOMI_ADMIN_BOOTSTRAP_USERNAME` ／ `TUKUYOMI_ADMIN_BOOTSTRAP_PASSWORD` は、管理ユーザーテーブルが空の状態での初回オーナーブートストラップにのみ使用してください
- `/auth/login` の POST が HTTP 401 を返す場合は、入力した認証情報が既存の管理ユーザーと一致していません。HTTP でアクセスしていること自体が 401 の原因ではありません。ただし本番公開前には HTTPS、または前段の TLS 終端を必ず用意してください
- ブラウザー操作するオペレーターはユーザー名／パスワードでサインインし、同一オリジンの DB ベースセッションクッキーを受け取ります
- CLI ／自動化処理では、共有の管理 API キーではなくユーザー単位の個人アクセストークンを使用してください
- `tukuyomi` の既定方針は `admin.external_mode=api_only_external` です。リモート管理 API が不要であれば `deny_external` にしてください。`INSTALL_ROLE=center-protected` で、ブラウザーから初回の TLS とリスナーの設定をするために `full_external` を指定した場合は、設定後に Gateway Settings で再度絞ってください
- 非ループバックリスナー上で `admin.external_mode=full_external` を使う場合は、起動時の警告だけに頼らず、フロント側で許可リスト／認証を追加してください
- `admin.trusted_cidrs` を公開／包括的なネットワークまで広げた場合、埋め込みの管理 UI／API はその信頼ソースに対しても再公開され、起動時には警告が出るのみです
- `security_audit.key_source=env` を使用する場合に限り、暗号鍵と HMAC 鍵を env ファイル側に置いてください

## systemd

サンプルユニット:

- [tukuyomi.service.example](tukuyomi.service.example)
- [tukuyomi-center.service.example](tukuyomi-center.service.example)
- [tukuyomi.socket.example](tukuyomi.socket.example)
- [tukuyomi-admin.socket.example](tukuyomi-admin.socket.example)
- [tukuyomi-redirect.socket.example](tukuyomi-redirect.socket.example)
- [tukuyomi-http3.socket.example](tukuyomi-http3.socket.example)
- [tukuyomi-scheduled-tasks.service.example](tukuyomi-scheduled-tasks.service.example)
- [tukuyomi-scheduled-tasks.timer.example](tukuyomi-scheduled-tasks.timer.example)
- [tukuyomi.env.example](tukuyomi.env.example)
- [tukuyomi-center.env.example](tukuyomi-center.env.example)

Gateway 用のサンプルユニットは、`User=tukuyomi` のまま `AmbientCapabilities=CAP_NET_BIND_SERVICE` を付与し、`:80` ／ `:443` のような低位ポートのバインドを root 常駐なしで行う前提です。
Center 用のユニットは `tukuyomi center` を起動し、既定では低位ポートのバインドケーパビリティを必要としません。
`server.public_listeners` を使う場合も、有効な低位ポートリスナーは同じケーパビリティ要件を持ちます。
無停止のバイナリ入れ替えが必要な場合は、systemd のソケットアクティベーションを推奨します。
ソケットユニットが公開／管理／リダイレクト／HTTP/3 リスナーを保持するため、サービスプロセスのシャットダウン／再起動とリスナーバインドのレースを切り離せます。

登録例:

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

Center の登録例:

```bash
sudo install -d -m 755 /etc/tukuyomi
sudo install -m 640 docs/build/tukuyomi-center.env.example /etc/tukuyomi/tukuyomi-center.env
sudo install -m 644 docs/build/tukuyomi-center.service.example /etc/systemd/system/tukuyomi-center.service
sudo systemctl daemon-reload
sudo systemctl enable --now tukuyomi-center
sudo systemctl status tukuyomi-center
```

初回起動後は、Center `Settings` から単体 listen address、API/UI base path、
manual TLS の証明書／鍵設定を永続化できます。listener と TLS の変更は
`tukuyomi-center` の再起動後に反映されます。

ソケットアクティベーションの登録例:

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

有効化するソケットユニットは、実効値の DB `app_config` と一致するものだけにしてください。
`ListenStream` ／ `ListenDatagram` は、`server.listen_addr`、`admin.listen_addr`、`server.tls.http_redirect_addr`、HTTP/3 UDP ポートと一致している必要があります。
プロセスは継承したソケットアドレスを検証し、不一致の場合はフェイルクローズします。

admin、redirect、HTTP/3 のソケットユニットを有効化する場合は、サービスのドロップインで対応する `Sockets=` 行のコメントアウトを外してください。これにより、`systemctl restart tukuyomi.service` の際にも同じ継承ディスクリプタを使用し、直接バインドへ戻ることを防ぎます。

無停止入れ替え:

```bash
sudo install -m 755 bin/tukuyomi /opt/tukuyomi/bin/tukuyomi
sudo systemctl restart tukuyomi.service
```

ソケットアクティベーションが有効な場合、systemd が待ち受けソケットを保持するため、再起動の間に届いた接続は拒否されず、新プロセスが起動するまで待たされます。旧プロセスは受け付け済みの HTTP リクエストをドレインして終了し、その後に新プロセスが同じディスクリプタで起動します。
`SIGTERM`、`SIGINT`、`SIGHUP` のいずれもグレースフルシャットダウンを開始します。
Upgrade ／ WebSocket のような長期接続もトラッキングし、`server.graceful_shutdown_timeout_sec` まで待機したうえで、タイムアウト後に強制クローズします。
HTTP/3 UDP ソケットのハンドオフには対応しますが、既存の QUIC 接続はプロセス入れ替えをまたいで維持されません。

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

## OWASP CRS の更新

OWASP CRS はバイナリには含まれません。ステージング用スクリプトがダウンロードし、稼働中のサービスは DB `waf_rule_assets` から読み込みます。導入済みの環境で別の CRS バージョンへ移る場合や、同じバージョンを入れ直す場合は、その環境の DB へ WAF ルールアセットをもう一度インポートします。

- 既定のバージョンは `v4.25.3` です。CRS の長期サポート版の系列です
- `make install` は `CRS_VERSION=<tag>` でバージョンを指定します。`scripts/stage_waf_rule_assets.sh <stage-root> [crs-version]` と `scripts/install_crs.sh [crs-version]` は引数で指定します
- `make crs-install` と `make crs-ensure` は、常に既定のバージョンをステージングします
- ステージングは GitHub から CRS のアーカイブをダウンロードします。実行するホストには `curl`、`tar`、外向きの HTTPS が必要です

### CRS v4.25.3 で変わること

tukuyomi 1.8.0 以前は、CRS `v4.23.0` を入れていました。`v4.25.3` のルールは、`X-Filename` などのヘッダーに書かれた `shell.php::$DATA` のようなファイル名や、テンプレートと文字コードを使った攻撃も止めます。サイトを更新する前に、既定のパラノイアレベル 1 で変わる次の 2 点を確かめてください。

- JSON のキーが `whoami`、`mysqldump`、`python3` のようなコマンドの名前とまったく同じ場合、ルール 932260 が拒否します。`date`、`set`、`env` のように普段使う名前には影響しません
- `[` と `]` を含むパス（`%5B` と `%5D` も同じ）は、ルール 932130 が拒否します。`/_next/static/` の下にある Next.js のファイルは、ステージングのときに対象から外しています

アプリケーションに要る項目やパスは、[FP Tuner](../guide/ja/08-fp-tuner-api.md) か独自のルールで除外してください。`CRS_VERSION=<tag>` で別のバージョンを使い続けることもできます。`v4.25.3` より前のバージョンには、CRS が 2026-12-22 に公開したセキュリティ修正が入っていません。

### インポートで置き換わるものと残るもの

インポート（`tukuyomi db-import-waf-rule-assets`。`make crs-install`、`make crs-ensure`、`make install`、[Dockerfile.example](Dockerfile.example) のイメージビルドがすべて実行します）は、既存の内容とマージしません。ステージングしたファイルだけから、**すべて**の WAF ルールアセットを新しく作り直して有効にします。対象は、ベースルールのシード `tukuyomi.conf`、CRS のルールとデータ、`crs-setup.conf` です。CRS のバージョンが同じでも同様です。

ステージングしたファイルで置き換わるもの:

- `Rules` 画面で編集したベースルール。`tukuyomi.conf` はシードの内容に戻り、`Rules` 画面で無効にしていた場合も有効に戻ります
- `Rules` 画面で追加したベースルールファイル（有効／無効の状態と順序を含みます）
- バイパススニペット（`Rules` > Advanced > `Bypass snippets`）。種別 `bypass_extra_rule` のルールアセットとして保存されています
- `crs-setup.conf` への追記。ステージング時に `WAF_RULE_SEED_CRS_SETUP_OVERRIDE=<file>` を指定すると、そのファイルの内容が `crs-setup.conf` の末尾に追記されます。前回と同じファイルを指定し直してください

残るもの:

- CRS ルールセットの選択。無効にした CRS ルールファイル名の一覧（DB `crs_disabled_rules`）は、インポート後も残ります。新しいバージョンで増えたファイルは有効で始まり、名前が消えた、または変わったものは反映されません。更新後に `Rules` 画面で確かめてください
- バイパスのエントリ。ただしスニペットは消えます。インポートの直後から、スニペットが無くなったパスはデフォルトのルールで検査され、ログに `[BYPASS][RULE][WARN] ... (fallback=default-rules)` が出ます
- FP Tuner で適用した除外。v1.9.0 以前のバージョンが `tukuyomi.conf` に書き込んだ除外は、インポートのときに、適用範囲を変えずに除外の一覧へ移ります。手で編集した除外は移らず、消えます。インポートの前に、`FP Tuner` 画面の「適用した除外」で確かめてください
- プロキシ、サイト、TLS、管理の設定、管理ユーザー、WAF イベント

インポートしたベースルールと CRS は、サービスを再起動した後に使われます。

ルールアセットの旧版は DB に残りますが、管理 UI と API から参照・復元する手段はありません。そのため、UI や API からインポートを元に戻すことはできません。先に DB をバックアップしてください。

### `make install` の場合

`make install` は `INSTALL_REFRESH_WAF_ASSETS` の既定値が `1` のため、実行のたびにこのインポートを行います。バイナリの更新のためにインストーラーを再実行すると、ローカルで編集したルールも置き換わります。

```bash
# 現在の WAF ルールアセットを保持する（ルールアセットがすでにある導入済みの環境のみ）
make install TARGET=linux-systemd INSTALL_REFRESH_WAF_ASSETS=0

# CRS のバージョンを明示する
make install TARGET=linux-systemd CRS_VERSION=<crs-version>
```

- `INSTALL_REFRESH_WAF_ASSETS=0` は導入済みの環境でだけ使います。初回のインストールではルールアセットがまだ無く、サービスを起動できません
- 既定では、インストーラーは最後に稼働中のサービスを再起動するため、インポートしたルールが読み込まれます
- `INSTALL_ROLE=center` は WAF ルールアセットをインポートしません
- インストーラーが `sudo` で権限を昇格する場合、`sudo` は既定で環境変数を引き継がないため、`WAF_RULE_SEED_CRS_SETUP_OVERRIDE` のファイルはステージング用スクリプトに届きません。インストーラーを root で実行するか、次の手順を使ってください

### ローカルでルールを編集していない場合

導入済みのツリー（既定では `/opt/tukuyomi`）には、`install_crs.sh`、`stage_waf_rule_assets.sh`、`seeds/waf/` がありません。展開したリリース tarball の `scripts/` と `seeds/waf/rules/` を使い、そのディレクトリで次のコマンドを実行してください。

最初に DB をバックアップします。SQLite の場合は、`storage.db_path` のファイル（既定では配備ルート配下の `db/tukuyomi.db`）をオンラインでバックアップします。`sqlite3` コマンドラインツールが必要です。`umask 077` により、コピーは他のユーザーから読めなくなります。

```bash
sudo -u tukuyomi sh -c 'umask 077; sqlite3 /opt/tukuyomi/db/tukuyomi.db ".backup /opt/tukuyomi/db/tukuyomi.db.bak.$(date +%Y%m%d%H%M%S)"'
```

または、サービスを止めてから `tukuyomi.db` を、存在する場合は `tukuyomi.db-wal` と `tukuyomi.db-shm` とあわせてコピーします。MySQL ／ PostgreSQL では通常のダンプを使います。

続けて、ステージング、インポート、再起動を行います。インポートは、インストーラーと同じく、ランタイムユーザーとして配備ルートで実行します。途中で失敗したら後の手順に進まないよう `&&` でつないであり、サブシェルにより `cd` が後続に影響しないようにしています。

```bash
ROOT=/opt/tukuyomi
STAGE="$ROOT/data/tmp/waf-rule-assets"

sudo rm -rf "$STAGE" &&
sudo install -d -m 755 "$STAGE" &&
sudo ./scripts/stage_waf_rule_assets.sh "$STAGE" <crs-version> &&
sudo chown -R tukuyomi:tukuyomi "$STAGE" &&
(cd "$ROOT" && sudo -H -u tukuyomi env \
  WAF_CONFIG_FILE=conf/config.json \
  WAF_RULE_ASSET_FS_ROOT=data/tmp/waf-rule-assets \
  ./bin/tukuyomi db-import-waf-rule-assets) &&
sudo rm -rf "$STAGE" &&
sudo systemctl restart tukuyomi
```

途中で失敗するとステージング用ディレクトリが残ります。次回の実行では、先頭の行が削除します。

`WAF_RULE_SEED_CRS_SETUP_OVERRIDE` のファイルを引き継ぐ場合は、ステージングの行を `sudo env WAF_RULE_SEED_CRS_SETUP_OVERRIDE=<file> ./scripts/stage_waf_rule_assets.sh "$STAGE" <crs-version>` として実行します。`sudo` の前に置いた変数は、スクリプトには届きません。

配備ルートがログインユーザーのホームディレクトリ配下にある場合、ランタイムユーザーはそのユーザー自身です。ステージングとインポートのコマンドから `sudo` と `chown` を外せます。サービスの再起動には、引き続き `sudo` が必要です。

### ローカルでルールを編集している場合

UI で直したルール（`tukuyomi.conf` の編集、追加したベースルールファイル、バイパススニペット）は DB にしかないため、インポートで置き換わります。インポートの前に、`GET <admin.api_base_path>/rules`（既定は `/tukuyomi-api/rules`）のレスポンスを、内容ごと保存してください。`files` 配列に、各ファイルの `path`、`kind`、`raw`、`enabled` が順序つきで入っています。管理 UI にサインインしたブラウザーで URL を開いて JSON を保存します。管理 API は `admin:read` を持つ個人アクセストークン（管理 UI の `User` ページの Personal access tokens で作成します）でも呼べますが、トークンを他の人から見えるコマンドラインに載せないでください。

インポートの後で、`Rules` 画面から、または `PUT <admin.api_base_path>/rules`（`{path, kind, raw}`。ベースルールでは `enabled` も）で、ルールを入れ直します。ベースルールファイルの順序は `PUT .../rules:order` で戻します。バイパススニペットを先に戻してください。バイパスのエントリが参照するスニペットが無い間は、そのエントリを含むバイパス設定を UI や API から保存できないためです。そのあと、サービスを再起動します。

保存したベースルールは、新しいリリースのシード `tukuyomi.conf` を上書きします。先に、保存したファイルをそのシードと比べ、シードに変更があれば手で取り込んでください。`PUT .../rules` はインポートした CRS に対して各ファイルを検証するため、新しいバージョンで読み込めないルールは拒否されます。

### コンテナーの場合

- DB が、[Dockerfile.example](Dockerfile.example) のようにビルド時にイメージへベイクした SQLite ファイルである場合は、イメージを再ビルドしてコンテナーを入れ替えます。イメージのビルドは既定の CRS バージョンをステージングします。別のバージョンに固定するには、`stage_waf_rule_assets.sh` の行にバージョンを 2 番目の引数として追加します。コンテナーを入れ替えると、ルール以外の DB の内容（管理ユーザー、設定、イベント）も消えます。
- DB がイメージの外（ボリューム、MySQL、PostgreSQL）にある場合は、新しいイメージで 1 回だけインポートしてから、コンテナーを作り直します。リリース tarball のスクリプトでホスト上にステージングし、ステージング用ディレクトリを読み取り専用でマウントした使い捨てコンテナーを起動します。コンテナーはサービスと同じ `conf/config.json` と DB への接続を持たせ、`WAF_RULE_ASSET_FS_ROOT` にそのディレクトリを指定して `db-import-waf-rule-assets` を実行します。

  ```bash
  STAGE="$(mktemp -d)" &&
  ./scripts/stage_waf_rule_assets.sh "$STAGE" <crs-version> &&
  chmod -R a+rX "$STAGE" &&
  docker run --rm \
    -v "$STAGE:/waf-rule-assets:ro" \
    -e WAF_RULE_ASSET_FS_ROOT=/waf-rule-assets \
    -e WAF_CONFIG_FILE=/app/conf/config.json \
    <サービスと同じ -v / -e / network のオプション> \
    <image> /app/tukuyomi db-import-waf-rule-assets &&
  rm -rf "$STAGE"
  ```

  バイナリは、`Dockerfile.example` から作ったイメージでは `/app/tukuyomi`、リポジトリの `server/Dockerfile` のイメージでは `/app/server` です。
- 同じ DB を共有するレプリカは、再起動したときに、インポートしたルールを読み込みます。

### 開発ツリーの場合

開発ツリーでは、次を実行してからプロセスを再起動します。

```bash
make crs-install
```

別のバージョンを使う場合は、手でステージングし、`data` 作業ディレクトリからインポートします。

```bash
./scripts/stage_waf_rule_assets.sh data/tmp/waf-rule-assets <crs-version> &&
WAF_RULE_ASSET_FS_ROOT=tmp/waf-rule-assets make db-import-waf-rule-assets &&
rm -rf data/tmp/waf-rule-assets
```

`make db-import-waf-rule-assets` が行うのは、`WAF_RULE_ASSET_FS_ROOT` 配下にステージング済みのファイルのインポートだけです。CRS のダウンロードはしないため、ステージングされていないと失敗します。

### Center がルールを割り当てる Gateway の場合

Gateway 上でインポートせず、Center でルールバンドルを更新して、もう一度割り当ててください。割り当ての後で Gateway のルールが変わると、その割り当ては適用されず、`local WAF rules changed after assignment` で `blocked` になります。Gateway が新しいルールを Center へ送った後に、割り当て直してください。

### 有効なバージョンの確認

`Rules` 画面で、`crs-setup.conf` の先頭にある `OWASP CRS ver.` の行を確認します。これは DB に保存された内容なので、再起動の後に確認してください。ログの `[WAF] Reloaded base rules (N files)` はファイル数を数えるだけで、CRS のバージョンは分かりません。

### ロールバック

管理 UI と API から、ルールアセットの旧版を復元することはできません。インポート前に取ったバックアップから DB を復元するか（サービスを止めて復元し、起動します。バックアップより後の設定変更と WAF イベントも失われます。`.backup` で取ったファイルを戻すときは、先に `tukuyomi.db-wal` と `tukuyomi.db-shm` を削除してください。残っていると、古い WAL がその上に適用されることがあります。サービスを止めて取ったコピーは、3 つのファイルをそろえて戻します）、前の CRS バージョンを上の手順でもう一度インポートします。後者でもローカルで編集したルールは同じように置き換わります。

## 補足

- サンプルユニットは `WorkingDirectory=/opt/tukuyomi` を使用するため、相対パスの `conf/`、`audit/`、`data/tmp/` は配備ルート内に収まります
- `server.graceful_shutdown_timeout_sec` の既定値は `30` です。デプロイ中も WebSocket を長く維持する運用であれば、値を引き上げてください。`runtime.process_model` が `supervised` のとき、supervisor は worker のドレインを、この時間に 5 秒を足した時間（最短 10 秒）だけ待ち、過ぎると worker を kill します。supervisor は、worker が終わった後に Runtime App を 1 つずつ止めます。サービスユニットの `TimeoutStopSec` には、この時間に Runtime App の停止にかかる時間（daemon では最長で `graceful_stop_sec`）を足した値を設定してください。Gateway のサンプルユニットは `90` で、Runtime App の停止に 55 秒を見込んでいます。サンプルユニットには `KillMode=mixed` も入れてあります。systemd の既定のままだと、PHP-FPM、Starman、daemon にも Gateway と同時に停止シグナルが届き、処理中のリクエストが `502` で失敗します。自分で用意したユニットにも、この 2 行を足してください。`tukuyomi release-activate` は worker を入れ替えるコマンドで、最長 90 秒で終わるため、graceful shutdown の時間がそれより長いときは、収まるように短くします。supervisor は入れ替わりません。1.7.3 以前から更新したときは、サービスを一度再起動してください。古い supervisor は、設定にかかわらず 10 秒しか待たないためです
- スケジュールタスク用サービスも同じ作業ディレクトリと env ファイルを使用するため、`run-scheduled-tasks` から本体サービスと同じ `conf/` ／ `data/scheduled-tasks/` を参照できます
- サンプルユニットは `CAP_NET_BIND_SERVICE` を付与しているため、`server.listen_addr=:443` や `server.tls.http_redirect_addr=:80` の直接バインドに対応します
- リスナー分離配備では `admin.listen_addr=:9091` のような高位ポートを使うのが一般的なため、管理リスナー用に追加のケーパビリティは不要です
- `admin.listen_addr` はあくまでポート分離のみで、到達可否は引き続き `admin.external_mode` と `admin.trusted_cidrs` で制御します
- 現バージョンのリスナー分離では、`admin.listen_addr` 側に組み込み TLS はありません。信頼できるプライベートネットワーク、またはフロントプロキシでの TLS 終端を前提にしてください
- このケーパビリティは低位ポートのバインド用に限られます。`php-fpm` を `www-data` など `tukuyomi` 以外の UID／GID へ切り替える場合は、引き続き root 起動が必要です
- `tukuyomi` を直接公開し、組み込み HTTP/3 を有効にする場合は、リスナーポートの TCP／UDP を両方開放してください
- 展開済みのリリースバンドルでは、`testenv/release-binary/` が最短のスモーク導線です
- ロールアウト前にこのステージングランタイム導線をローカル検証する場合は、`make binary-deployment-smoke` を使用してください
