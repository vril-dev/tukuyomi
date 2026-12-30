[English](db-ops.md) | [日本語](db-ops.ja.md)

# DB 運用（SQLite ／ MySQL ／ PostgreSQL）

ランタイムストレージは DB のみです。tukuyomi は起動時に DB ストアを開き、スキーマブートストラップを実行し、DB が利用不能または不正な状態であれば起動を失敗させます。
ファイルストレージへのランタイムでのフォールバックはありません。

配備済みのランタイムを起動する前に、スキーママイグレーションを明示的に実行します。
リポジトリの `data/conf/config.json` には `admin.session_secret` が含まれていません。`make db-migrate` と `make db-import` はこの値が無くても動きますが、サーバーは 16 文字以上のランダムな文字列を設定するまで起動しません（`make install` はこの値を自動で生成します）。

```bash
make db-migrate
```

このターゲットはローカルバイナリをビルドし、通常起動と同じ `config.json` を読み込み、設定済みドライバ用の組み込み SQL マイグレーションを golang-migrate で適用します。
現在のスキーマバージョンと dirty フラグは `schema_migrations` に記録され、リスナーやランタイムの同期ループは起動しません。

MySQL でも名前の大文字と小文字やアクセント記号の有無を区別できます。たとえば
環境変数の `PATH` と `Path` を別々に保存できます。
起動時と `make db-migrate` の実行時に、サイト、Runtime App、定期タスクの名前、
PHP の設定名、環境変数名の列を確認し、必要なら照合順序を `utf8mb4_bin` に
変更します。この変更には `ALTER TABLE` を実行できる権限が必要です。
スキーマのバージョンは 47 のままです。定期タスクの名前は小文字に統一します。
PSGI 同士、daemon 同士では大文字と小文字だけが違う名前は使えません。

マイグレーション後に CRS をインストール／更新し、WAF ルールアセットを DB へインポートします。

```bash
make crs-install
```

`make crs-install` は `db-migrate` 後に動作し、CRS（既定のバージョン）をダウンロードして、ベースルールのシードとともに作業ディレクトリ（既定は `data`）配下の `tmp/waf-rule-assets` にステージングし、ベース WAF と CRS の `.conf` ／ `.data` アセットを DB `waf_rule_assets` へインポートし、その後 `tmp/waf-rule-assets` を削除します。`make crs-ensure` も同じ動作です。インポートのたびに、UI で編集したルールやバイパススニペットを含め、DB 上のすべての WAF ルールアセットが置き換わります。すでに使っている DB へインポートする前に、[OWASP CRS の更新](../build/binary-deployment.ja.md#owasp-crs-の更新) を参照してください。

`make crs-install` は常に既定のバージョンをステージングします。別のバージョンをインポートする場合は、`scripts/stage_waf_rule_assets.sh <stage-root> <crs-version>` でステージングし、そのファイルをインポートします。

```bash
./scripts/stage_waf_rule_assets.sh data/tmp/waf-rule-assets <crs-version> &&
WAF_RULE_ASSET_FS_ROOT=tmp/waf-rule-assets make db-import-waf-rule-assets &&
rm -rf data/tmp/waf-rule-assets
```

`make db-import-waf-rule-assets` は CRS をダウンロードしません。`WAF_RULE_ASSET_FS_ROOT`（作業ディレクトリからの相対パス）配下にステージングされたファイルをインポートします。この変数を指定しないと作業ディレクトリの直下を探すため、失敗します。

既存のブートストラップ／エクスポートファイルから DB を準備する場合は、マイグレーション後にインポートします。

```bash
make db-import
```

`make db-import` は先に `db-migrate` を実行し、その後にシード／エクスポート素材をバージョン管理された正規化済み DB テーブルへインポートします。`config.json` は組み込みデフォルト適用後の `app_config` シードとして読み込まれますが、同梱設定は意図的に `storage` のブートストラップブロックのみを保持します。`conf/proxy.json` などの設定済みランタイムファイルがあればそちらが優先され、無い場合は `seeds/conf/config-bundle.json` の同梱本番シードを読み込んだうえで、互換デフォルトへフォールバックします。`sites`、`vhosts`、`scheduled_tasks`、`upstream_runtime`、PHP-FPM/PSGI ランタイムインベントリなどのランタイムドメインは、それぞれの機能テーブルへインポートされます。インポート後は、それらの DB レコードを正として扱います。

取り込む前に `vhosts` を確認してください。`runtime_id` を指定する場合は
`mode` も必要です。PSGI 同士、daemon 同士で、大文字と小文字だけが違う
名前があれば、一方の名前を変えてください。`vhosts` の検証で止まっても、
それまでに取り込んだ設定は DB に残ります。

バンドルルート以外からインポートコマンドを実行する場合は、`WAF_DB_IMPORT_SEED_BUNDLE_FILE` に config bundle のパスを指定してください。

Gateway Status の `Download config` は、この seed／restore 用 bundle format を出力します。この export は、署名付きステータスポーリングで Center へ送る config snapshot とは意図的に分けています。Center snapshot は fleet status payload であり、import seed ではありません。

このファイルでは、秘密の値は `[redacted]` になります。対象は、[通知](operator-reference.ja.md#通知)に挙げた値、ボット防御の `challenge_secret`、プロキシとサイトの URL・ヘッダー・クエリ書き換えに含まれる認証情報、IP レピュテーションのフィード URL に含まれる認証情報、Runtime App とスケジュールタスクの `env` の値、アプリ設定の秘密の値です。コマンド、引数、PHP の値、Basic 認証のハッシュは、復元に要るため残ります。ファイルは機密として扱ってください。インポートする前に、`[redacted]` をすべて実際の値に置き換えます。残っていると `make db-import` は取り込まず、残っている場所を一覧で示します。

## ドライバの選択

DB 接続のブートストラップは、`data/conf/config.json` の `storage` で設定します。

- `db_driver`: `sqlite`、`mysql`、`pgsql`
- `db_path`: SQLite データベースのパス
- `db_dsn`: MySQL ／ PostgreSQL の DSN
- `hot_log_retention_days`: DB 内に hot データとして残す WAF イベントの保持期間
- `db_sync_interval_sec`: DB からランタイムへの定期的な再同期ループ間隔

`hot_log_retention_days` は旧 `db_retention_days` から名前を変更した設定です。
host の `make install` は、保持している `config.json` を新バイナリ実行前に
書き換えます。container / cloud manifest や構成管理で生成する入力は、
deployment 前に新キーへ更新してください。現在の設定検証では旧キーを拒否します。

`storage.backend` は非推奨です。設定しないでください。
`storage.backend=file` は設定検証で拒否されます。

`db_driver`、`db_path`、`db_dsn` は、DB を開く前に必ずブートストラップ用の `config.json` から読み込みます。`app_config` の DB 上の値が、接続済みプロセスを別の DB へ移動させるような循環を作らないためです。

SQLite のパス既定値:

- `db/tukuyomi.db`

`db_path` にはファイルのパスを指定します。`?` の後にドライバーのオプションを続けられます（例: `db/tukuyomi.db?_pragma=busy_timeout(10000)`。ビジータイムアウトの既定は 5000 ミリ秒）。`:memory:`、`file:` で始まる URI、ファイル部分が空のパス、`vfs` オプションは起動時に拒否します。

SQLite の DB ファイルと、その `-wal` ／ `-shm` ／ `-journal` ファイルは、所有者だけが読み書きできる `0600` です。tukuyomi は DB ファイルをこのモードで作成し、既存のファイルも起動のたびに `0600` にします。他のユーザーが所有している、ファイルシステムが `chmod` を受け付けないなどの理由で変更できない場合は、起動に失敗します。バックアップや監視など DB を読む作業は、ランタイムユーザーとして実行してください。

DB とそのバックアップは、MySQL や PostgreSQL の場合も含めて機密として扱ってください。DB には、Gateway のデバイス秘密鍵、Center の Remote SSH 署名鍵、TOTP のシークレット、設定に含まれる秘密の値（`admin.session_secret`、SMTP のパスワード、Runtime App の `env` など）が、元の値に戻せる形で入っています。tukuyomi はこれらを暗号化しません。暗号化しても、その鍵を同じホストに置くことになるためです。ディスクやボリュームの暗号化と、暗号化したバックアップを使ってください。パスワード、セッション、API トークン、リカバリーコードは、ハッシュだけを保存します。

DSN の要件:

- `mysql`: `db_dsn` が必須
- `pgsql`: `db_dsn` が必須。例:
  `postgres://user:pass@postgres:5432/tukuyomi?sslmode=disable`

## 何が保存されるか

### 1. `waf_events`

次のエンドポイントで使用する WAF ／アクセス／リクエストセキュリティのイベントレコードです。

- `/tukuyomi-api/logs/stats`
- `/tukuyomi-api/logs/read?src=waf`
- `/tukuyomi-api/logs/download?src=waf`
- 誤検知チューナーの最新イベントルックアップ

現在のランタイムは、これらのイベントを DB へ直接書き込みます。`waf-events.ndjson` は、古いファイルログをオペレーターが明示的に取り込む場合のみ使用するレガシーなインポート元です。

クライアントが決める文字列は、イベントを保存するときに上限で切ります。イベントのパス、クエリ、ホスト、メソッド、一致した変数は 2048 バイト、`req_id` は 128 バイトまでで、文字の途中では切りません。NUL は U+FFFD として保存します。`req_id` での検索も同じ上限で切ります。

### 2. バージョン管理されたランタイム設定テーブル

オペレーターが所有するランタイム設定は、イミュータブルなバージョン管理で保持されます。

- `config_domains`
- `config_versions`
- `config_rollbacks`

機能側のレコードは `version_id` を持ちます。現在の正規化済みドメインは次のとおりです。

- `app_config_values`、`app_config_lists`、`app_config_list_values`
- `proxy_*`
- `sites`、`site_hosts`、`site_tls`
- `vhosts`、`vhost_*`
- `scheduled_tasks`、`scheduled_task_env`、`scheduled_task_args`
- `upstream_runtime_overrides`
- `cache_rule_scopes`、`cache_rules`、`cache_rule_methods`、`cache_rule_vary_headers`
- `bypass_scopes`、`bypass_entries`
- `country_block_scopes`、`country_block_countries`
- `rate_limit_scopes`、`rate_limit_scope_values`、`rate_limit_rules`、`rate_limit_rule_methods`
- `bot_defense_scopes`、`bot_defense_scope_values`、`bot_defense_path_policies`、`bot_defense_path_policy_prefixes`
- `semantic_scopes`、`semantic_scope_values`
- `notification_settings`、`notification_triggers`、`notification_security_sources`、`notification_sinks`、`notification_sink_headers`、`notification_sink_recipients`
- `ip_reputation_scopes`、`ip_reputation_scope_values`
- `response_cache_config`
- `crs_disabled_rules`
- `override_rules`、`override_rule_versions`（v1.0.x の DB のレガシーテーブルです。中のルールは一度だけ `waf_rule_assets` へ移し、すでにある snippet は上書きせず、その後は空の世代で閉じます。マネージドなバイパスの `extra_rule` の本体は、`waf_rule_assets` に種別 `bypass_extra_rule` として保存されます）
- `php_runtime_inventory`、`php_runtime_modules`、`php_runtime_default_disabled_modules`
- `psgi_runtime_inventory`、`psgi_runtime_modules`

このほかに、管理ユーザーとセッション（`admin_*`）、GeoIP のアセット、`log_archives` などのテーブルがあります。

### 3. `config_blobs`

`config_blobs` は、正規化済みのランタイム／ポリシー設定ドメインの正となる保存先ではありません。レガシーインポートとの互換、および設定として正にしないコンテンツアーティファクトのためにのみ残しています。

現在 `config_blobs` に入るのは、スケジュールタスクの初期登録を済ませた目印と、Center の設定・署名鍵だけです。WAF ルールアセット（ベース WAF と CRS のルール／データアセット、およびマネージドなバイパスの `extra_rule` の本体）は、`config_blobs` ではなく `waf_rule_assets` と `waf_rule_asset_contents` に保存されます。

インポート後の本番起動で必要なファイルは次のみです。

- `config.json`: DB 接続のブートストラップ（`storage.db_driver`、`storage.db_path`、`storage.db_dsn`）と、ストレージの保持期間／同期間隔のブートストラップ値

これは「設定として何を正とするか」に関する話です。ランタイムのバイトアーティファクトは別扱いです。
サイト管理 ACME をローカルバックエンドで使う場合は、`persistent_storage.local.base_dir`（既定 `data/persistent`）を維持してください。内部レスポンスキャッシュを有効化した場合の `cache_store.store_dir`、セキュリティ ／誤検知チューナー ／プロキシルールの監査、スケジュールタスクのログ、PHP-FPM ランタイムのログ／ソケットは、DB の設定ではなくランタイムのアーティファクトです。
`storage.log_archive.enabled=true` の場合、WAF log archive も
`persistent_storage` 配下に保存されます。

その他のシード／エクスポートファイルはオペレーターのワークフロー用に残しても構いませんが、対応する正規化済みの DB レコードが存在するようになった後は、ランタイムの参照元ではありません。
`make db-migrate`、`make crs-install`、`make db-import` 後の本番ランタイムでは、`data/conf/config.json` 以外の `data/conf/*.json`、および `data/php-fpm/inventory.json` と `data/php-fpm/vhosts.json` は削除できます。`data/php-fpm/binaries/<runtime_id>/` の `runtime.json` と `modules.json`（PSGI は `data/psgi/binaries/<runtime_id>/`）は、削除しないでください。`modules.json` が無いとランタイムは使えなくなり、`runtime.json` が無いとバージョンが表示されなくなります。GeoIP のマネージドアセットも、インポート後は DB を正として保持します。

### 4. `schema_migrations`

golang-migrate のスキーマバージョン管理テーブルです。`make db-migrate` および起動時の防御的なスキーマチェック用に、現在のマイグレーション `version` と `dirty` 状態を保持します。

スキーマを変更するリリースは `version` を上げます。古いリリースは、自分より新しい `version` の DB を開けず、起動時に `no migration found for version <N>` で停止します。アップグレードの前に DB のバックアップを取り、元に戻すときはそのバックアップをリストアしてください。

その他の設定済み JSON ／テキストファイルは、ランタイムストレージのバックエンドではありません。あくまで初期シード／インポート／エクスポート用のアーティファクトです。

- `make db-import` が現在のシード／エクスポートファイルから DB レコードをインポートします（起動時にはインポートしません）。実行のたびに各ドメインの新しいバージョンを書き込み、既存の設定を置き換えます。設定済みファイルが存在しない場合は `seeds/conf/config-bundle.json` を使用します
- `app_config` が存在する場合は、初回 DB オープン後にそれを適用します。ただし DB 接続関連の項目は、ブートストラップ `config.json` の値を保持します
- プロキシ、サイト、vhosts、スケジュールタスク、アップストリームランタイム、ポリシードメイン、WAF アセット、レスポンスキャッシュ、PHP-FPM インベントリは、JSON ファイルへ書き戻さず、DB のコンテンツを直接ランタイム状態へ読み込みます
- 同期、パース、リロードに失敗した場合は、フォールバックせず起動を失敗させます

`db_sync_interval_sec >= 1` の場合、各ノードは DB からランタイムへの定期的な再同期も実行し、コンテンツに変更があった時のみリロードを発火します。
DB ネイティブのランタイムでは、DB からファイルへの復元ではなく、DB からメモリ／ランタイムへのリロードを行います。

## 保持期間 ／削除

`hot_log_retention_days` が効くのは、DB に hot データとして残す `waf_events`
行のみです。

- `30`（既定）: 直近 30 日を保持
- `0`: 削除を無効化

`storage.log_archive.enabled=true`（既定）の場合、期限を過ぎた完了済み UTC
日は、DB row を削除する前に gzip NDJSON archive として書き出します。既定の
保存先は次の形です。

```text
data/persistent/log-archives/waf/yyyy=<YYYY>/mm=<MM>/dd=<DD>/part-000001.ndjson.gz
```

`persistent_storage.backend=s3` の場合も、`persistent_storage.s3.prefix`
配下で同じ key layout を使います。`make install` は
`tukuyomi-waf-log-archive` という Scheduled Task を一度だけ bootstrap し、
既定では `03:17 UTC` に実行します。オペレーターが後でこの task を無効化、
変更、または削除した場合、以後の install では再作成しません。

アーカイブが有効なとき、期限を過ぎた row を DB から削除するのは
`tukuyomi-waf-log-archive` タスクだけです。Scheduled Tasks を動かしていない
環境では、期限を過ぎた row は削除されません。

`[WAF_EVENT][WARN]` に `tukuyomi-waf-log-archive` が出たら、タスクの実行状況と
保存先の空き容量を確認してください。保持期間の終了から 2 日を超えてイベントが
DB に残っていると、ログの取り込みや同期の際に、警告を 1 分に 1 回まで出します。
アーカイブが完了するまで、イベントは DB に残ります。

`storage.log_archive.enabled=false` の場合は、従来どおり DB row を直接削除
します。

`config_blobs` は保持期間による削除の対象外です。

## バックアップ

### SQLite

DB ファイルは `storage.db_path` で指定したパスです。既定の `db/tukuyomi.db` はランタイムの作業ディレクトリからの相対パスで、開発ツリーでは `data/db/tukuyomi.db`、`make install` で導入した環境では配備ルート（既定は `/opt/tukuyomi`）配下の `db/tukuyomi.db` です。

SQLite は WAL モードで動作するため、直近の書き込みが `tukuyomi.db-wal` にだけ残っていることがあります。サービスの稼働中に `tukuyomi.db` だけをコピーすると、それらを取りこぼすおそれがあります。ランタイムユーザーとして、`sqlite3` コマンドラインツールでオンラインバックアップを取ります（`umask 077` で、コピーを他のユーザーから読めなくします）。

```bash
sudo -u tukuyomi sh -c 'umask 077; sqlite3 /opt/tukuyomi/db/tukuyomi.db ".backup /opt/tukuyomi/db/tukuyomi.db.bak.$(date +%Y%m%d%H%M%S)"'
```

または、サービスを止めてから、DB ファイルを WAL ファイルとあわせてコピーします。開発ツリーでは次のとおりです。

```bash
cp data/db/tukuyomi.db data/db/tukuyomi.db.bak.$(date +%Y%m%d%H%M%S)
cp data/db/tukuyomi.db-wal data/db/tukuyomi.db-wal.bak.$(date +%Y%m%d%H%M%S) 2>/dev/null || true
cp data/db/tukuyomi.db-shm data/db/tukuyomi.db-shm.bak.$(date +%Y%m%d%H%M%S) 2>/dev/null || true
```

### MySQL

通常の DB バックアップ手順（例: `mysqldump`）でバックアップします。

### PostgreSQL

通常の DB バックアップ手順（例: `pg_dump`）でバックアップします。

## バキューム ／サイズメンテナンス（SQLite）

負荷の高いテストの後には、次を実行します。

```bash
sqlite3 data/db/tukuyomi.db "PRAGMA wal_checkpoint(TRUNCATE); VACUUM;"
```

## リカバリ

### SQLite

DB が紛失または破損した場合:

1. スタックを停止します（`docker compose down`）
2. DB バックアップから復元します。壊れた DB ファイルを退避し再シードする方法は、設定ファイルが既知の正常なシード／エクスポートである場合に限ります。復元したファイルの所有者はランタイムユーザーのままにします（次の起動で `0600` にするため、他のユーザーの所有だと起動に失敗します）
3. バックアップから復元せずに DB を作り直した場合は、起動の前に `make db-migrate`、`make crs-install`、`make db-import` の順に実行します。起動するだけでは、設定の取り込みも WAF ルールアセットの取り込みも行われず、起動に失敗します。UI で編集したルールはバックアップから戻してください。そのあとでスタックを起動します（`docker compose up -d coraza`）
4. サービスを起動します。新しい WAF ／アクセスイベントは `waf_events` へ直接書き込まれます。古い `waf-events.ndjson` を明示的に取り込む場合のみ、レガシーログファイルを設定したうえで `/tukuyomi-api/logs/stats` を呼び出します

### MySQL / PostgreSQL

DB がリセットされた場合:

1. 設定した DSN で DB へ接続できることを確認します
2. DB バックアップから復元するか、初期シード用の既知の正常な設定ファイルを用意します
3. バックアップから復元せずに DB を作り直した場合は、起動の前に `make db-migrate`、`make crs-install`、`make db-import` の順に実行します。起動するだけでは、設定の取り込みも WAF ルールアセットの取り込みも行われず、起動に失敗します。UI で編集したルールはバックアップから戻してください。そのあとで coraza を起動または再起動します
4. 新しい WAF ／アクセスイベントは `waf_events` へ直接書き込まれます。レガシーログファイルを明示的に取り込む場合のみ、logs エンドポイントを呼び出します
