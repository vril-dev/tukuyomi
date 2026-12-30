[English](php-fpm-vhosts.md) | [日本語](php-fpm-vhosts.ja.md)

# PHP-FPM ランタイム / Runtime App 運用

この文書では、`/options`、`/runtime-apps`、`/proxy-rules` を使って PHP-FPM をオプション機能として運用する手順を説明します。

## 管理範囲

- `/options`
  - ビルド済みランタイムの一覧表示
  - 生成状態とプロセス状態の確認
- `/runtime-apps`
  - 管理対象 Runtime App 定義の管理元
  - ランタイムの待ち受けホスト、FastCGI 待ち受けポート、ドキュメントルート、使用ランタイム、rewrite、アクセスルール、Basic 認証、PHP ini 上書き設定の管理
  - 監視対象のローカル常駐プロセス向けに、app root、command、引数、実行ユーザー、restart policy、environment を管理
  - web runtime app 向け生成バックエンドの管理
- `/proxy-rules`
  - Runtime Apps が管理しない直接接続バックエンド、バックエンドプール、明示的なルートの管理
  - PHP-FPM のプロセスや pool の設定は `/runtime-apps` 側で管理する
  - 設定済み upstream URL は `/runtime-apps` によって書き換えられない
  - Runtime App を公開するときだけ、その待ち受け先を指す upstream（`fcgi://` や `psgi://`）を追加する（[Runtime App の公開](#runtime-app-の公開)を参照）

## データ配置

PHP-FPM の運用データは `data/php-fpm/` 配下に集約されます。

- `inventory.json`
  - ランタイム一覧のローカルメタデータ
- `vhosts.json`
  - 管理対象 PHP-FPM Runtime App 定義
- `binaries/<runtime_id>/`
  - ビルド済みランタイムバンドル、`php-fpm` ラッパー、`php` CLI ラッパー、`runtime.json`、`modules.json`
- `runtime/<runtime_id>/`
  - 生成された `php-fpm.conf`、pool ファイル、pid/log ファイル、待ち受け用の成果物

Runtime App のソースツリーは `data/runtime-sites/<app-id>/` 配下に配置します。

既定パスは、有効な DB 設定 `app_config` の既定値で決まります。

- `paths.php_runtime_inventory_file`
- `paths.vhost_config_file`

## ランタイムビルドと一覧更新

PHP ランタイムは、ビルド後に `/options` へ表示されます。

ランタイムバンドルをビルドする場合:

```bash
make php-fpm-build VER=8.3
```

バイナリ配置レイアウトへ配置する場合:

```bash
sudo make php-fpm-copy RUNTIME=php83
```

バイナリ配置レイアウトから安全に削除する場合:

```bash
sudo make php-fpm-prune RUNTIME=php83
```

対応バージョン:

- `8.3`
- `8.4`
- `8.5`

ビルド後は次の順に確認します。

1. `/options` を開く
2. ランタイムカードが表示されていることを確認する
3. 次を確認する
   - 表示名 / 検出バージョン
   - バイナリパス
   - CLI バイナリパス
   - 同梱モジュール一覧
   - 実行ユーザー / グループ
   - 生成済みターゲットの参照数
   - ランタイムプロセス状態

一覧は、`/options` を開いている間、数秒ごとに自動で更新されます。
`data/php-fpm/binaries/<runtime_id>/` を削除すると、そのランタイムは数秒以内に `/options` から消えます。

補足:

- `php-fpm-copy` の既定配置先は `/opt/tukuyomi` です。別の配置先にする場合は、`DEST=/srv/tukuyomi` のように指定します
- `php-fpm-prune` も既定配置先は `/opt/tukuyomi` です。保存された Runtime App がそのランタイムを使っている間は、削除を断ります。Gateway が、使われている間だけ `data/php-fpm/runtime/<runtime_id>/` を置くためです。Gateway を止めている間に最後の Runtime App を削除した場合は、一度起動してから実行します
- Docker が必要なのはランタイムバンドルのビルド時だけです。バンドル配置後の実行時には Docker に依存しません。ビルドのたびに公式 PHP ベースイメージの最新版を取得する（`docker build --pull`）ため、ビルドするホストからコンテナーレジストリ（既定では Docker Hub）へ接続できる必要があります
- PHP、ベースイメージのライブラリ、PECL 拡張のセキュリティ更新は運用者が管理します。必要に応じてバンドルを再ビルドし、再配置します。再ビルド後は `data/php-fpm/binaries/<runtime_id>/runtime.json` の `detected_version` で PHP のバージョンを確認します
- 同梱ランタイムには、SQLite / MySQL(MariaDB) / PostgreSQL の主要 DB 用拡張を標準で含めます
  - `sqlite3`, `pdo_sqlite`
  - `mysqli`, `pdo_mysql`, `mysqlnd`
  - `pgsql`, `pdo_pgsql`
- 同梱モジュール一覧は `/options` または `data/php-fpm/binaries/<runtime_id>/php -m` で確認できます

## Runtime App の運用手順

管理対象のアプリケーション定義は `/runtime-apps` で管理します。

サイドバーには `/runtime-apps` が常に表示されます。PSGI や daemon だけを使う場合も同じです。

PHP-FPM Runtime App の必須項目は次のとおりです。

- `name`
- `hostname`
- `listen_port`
- `document_root`
- `runtime_id`
- `mode`（PHP-FPM は `php-fpm`）

`runtime_id` を指定するときは、必ず `mode` も指定してください。省くと検証、
保存、インポートに失敗し、起動時に `vhosts.json` からも読み込めません。
両方を省くと `static` になります。公開ディレクトリに PHP ファイルを置くと、
ソースコードがそのまま配信されます。

任意項目は次のとおりです。

- `try_files`
- rewrite ルール
- アクセスルール
- Runtime App 全体の Basic 認証
- アクセスルール単位の Basic 認証
- `php_value`
- `php_admin_value`
- `max_request_body_bytes`
- allowlist された PHP-FPM pool tuning 用 `php_fpm_pool_settings`

Basic 認証の利用者のパスワードハッシュは、bcrypt のコストをそろえてください。設定に無い利用者名は、コストが最も大きいハッシュで照合するので、設定にある利用者名と同じだけ時間がかかります。コストの小さいハッシュの利用者はそれより早く答えるため、その名前があることが分かってしまいます。

`try_files` を省略した場合、Tukuyomi は `index.php` へフォールバックしません。
存在しない静的 path は `404` を返します。front controller 型のアプリでは
`/index.php?$query_string` を明示的に設定してください。

`REQUEST_URI` は、受け取ったままのリクエスト先で、エスケープも残ります（エンコード
された `?` は `%3F` のままです）。nginx や Apache が渡す値と同じです。
`SCRIPT_NAME`、`PATH_INFO`、`DOCUMENT_URI` はデコードしたパスから、
`QUERY_STRING` は解決後のリクエストのクエリから作ります。`try_files` は
`REQUEST_URI` を変えません。パスやクエリを変えた rewrite ルールがあると、書き換えた
後のリクエスト先に置き換わります。1.7.3 より前は、`REQUEST_URI` にデコードしたパスが
入っていました。

1.7.5 から、パスの末尾の空白は名前の一部として扱います。`/login.php%20` では
`login.php` は動きません。アクセスルールは、同じパスのどの書き方にも適用されます
（[運用リファレンス](operator-reference.ja.md) の「リクエストパスの照合」を参照）。

基本手順:

1. `/runtime-apps` を開く
2. Runtime App を追加する
3. 必須項目を入力する
4. 必要に応じて rewrite / access / auth / ini 設定を追加する
5. `Validate` を実行する
6. `Apply` を実行する
7. 直前の保存状態へ戻す必要がある場合だけ `Rollback` を使う

Runtime App の動作は、nginx と同じく集中管理型の設定で決まります。ドキュメントルート内の `.htaccess` のようなファイルは、解析、取り込み、監視、リクエスト時の再読み込みの対象にしません。古い設定に残っている `override_file_name` は移行用として読み取るだけで、`Validate` / `Apply` 時に保存形式から除去されます。

Runtime App の直接配信では、PHP-FPM / PSGI へリクエストを渡す前に次の
保護を適用します。

- ドットで始まる path segment は 404 を返します。ただし `.well-known`
  は許可します
- symlink を解決し、実体がドキュメントルートの外へ出る場合は 404 を
  返します
- リクエストボディは `max_request_body_bytes` で上限をかけます。未指定
  または `0` の場合は 64 MiB、設定できる上限は 2 GiB です
- `Proxy` リクエストヘッダーは Runtime App backend へ渡さないため、
  PHP-FPM の `HTTP_PROXY` にもなりません

静的ファイルは Gateway 自身が返します。static Runtime App のファイルと、
PHP-FPM app / PSGI app が `try_files` でドキュメントルートから返すファイルが
対象です。ファイルを返す応答（200 と 206）には、`ETag`、`Last-Modified`、
`Accept-Ranges: bytes` を付けます。

- `If-None-Match` が一致すれば 304 を返します。このヘッダーが無い場合は、
  ファイルの更新時刻が `If-Modified-Since` と同じか、それより前なら 304 を
  返します。1 秒でも新しければ変更ありとして扱います
- `If-Match`（無ければ `If-Unmodified-Since`）がファイルに合わないときは、範囲指定の
  リクエストでも 412 を返します。静的ファイルの `ETag` は、大きさと更新時刻から作る強い
  タグなので、`If-Match` には受け取ったままの `ETag` が一致します。弱いタグにしたもの
  （`W/"..."`）は一致しません
- 1 つのバイト範囲を求めるリクエスト（`Range: bytes=0-1023`、
  `bytes=1024-`、`bytes=-500`）には、`Content-Range` を付けて 206 を返します。
  ファイルの末尾より後ろから始まる範囲には 416 と
  `Content-Range: bytes */<size>` を返します。末尾より後ろの終了位置は、
  ファイルの末尾までに切り詰めます
- `If-Range` は、受け取ったままの `ETag` か、更新時刻（`Last-Modified` の形）で
  判定します
- 範囲が複数ある、単位が `bytes` 以外、`If-Range` が一致しない、ファイルが
  空、のいずれかのときは、200 でファイル全体を返します。HEAD には、ファイル
  そのもののヘッダーを返します（後で述べるスクリプトを差し込むページでも
  同じです）
- 一部だけの応答は、圧縮せず、レスポンスキャッシュにも保存しません。
  `Range` 付きのリクエストはキャッシュを通りません。Gateway は静的ファイルを
  圧縮しないため、レスポンス圧縮の対象にもなりません
- Bot Defense のデバイスシグナル用スクリプトを差し込んだページには、`ETag`、
  `Last-Modified`、`Accept-Ranges` を付けません。そのページへの範囲指定のリクエストには、
  スクリプトを入れない、ファイルそのものの範囲を返します

PHP-FPM app では、`php_fpm_pool_settings` に PHP-FPM pool directive を 1 行
ずつ書けます。ただし raw PHP-FPM passthrough ではありません。tukuyomi は
listener、実行 identity、path、include、PHP ini override など、生成 runtime
の境界を壊す directive を拒否します。

```ini
pm.max_children = 8
pm.max_requests = 500
request_slowlog_timeout = 2s
request_slowlog_trace_depth = 30
```

`request_slowlog_timeout` を設定すると、Xdebug なしで PHP-FPM slowlog を有効化
できます。`slowlog` path は tukuyomi が
`data/php-fpm/runtime/<runtime_id>/slowlogs/` 配下に生成し、operator 入力には
しません。slowlog は閾値を超えた時点の PHP stack trace を記録するもので、
profiler timeline ではありません。PSGI、static、daemon Runtime App は対象外
です。slowlog には local path や stack frame が含まれるため、ほかの runtime
log と同様に保護し、長期間有効にする場合はローテーション対象にしてください。
slow request logging を無効化しても、既存の診断ログは自動削除しません。

## Daemon Runtime Apps

`daemon` mode は、Gateway が配備と監視を担当するローカル常駐プロセス向けです。IoT broker process、adapter、ベンダー製制御 daemon のようなアプリケーションを想定します。

daemon Runtime App の必須項目は次のとおりです。

- `name`
- `app_root`
- `command`

任意項目は次のとおりです。

- `args`
- `working_dir`
- `run_user`
- `run_group`
- `restart_policy`（`on-failure`、`always`、`none`）
- `graceful_stop_sec`
- `env`
- `persistent_paths`

Runtime App は種類を問わず、Gateway 自身の環境変数（`TUKUYOMI_*`、`WAF_*`、`persistent_storage.backend` が `s3` のときの `AWS_*`）を引き継がずに起動します。アプリに要る変数は `env` に設定してください。

daemon mode では、`hostname`、`listen_port`、`document_root`、rewrite、アクセスルール、Basic 認証などの web runtime 用項目を拒否します。`runtime_id` も空のままです。Gateway は `command` を `app_root` 配下の相対パスとして解決し、シェルを介さずに実行します。絶対パスや `..` による親ディレクトリへの脱出は拒否されます。

このため、Runtime Apps を保存できる権限は、Gateway のホストでプログラムを動かせる権限と同じです。

- 管理画面へのサインインと、書き込みのできるアクセストークンは、そのホストでプログラムを動かしてよい人にだけ渡してください。
- `run_user` を省くと、daemon は Gateway と同じユーザーで動きます。Gateway が root で動いていれば root になるので、専用のユーザーを `run_user` に指定してください。
- `app_root`、コマンドのあるディレクトリ、その上位のディレクトリには、信頼度の低いユーザーが書き込めないようにしてください。コマンドを差し替えられるユーザーは、daemon のユーザーとしてプログラムを動かせます。

2 つの daemon app の名前が、大文字と小文字の違いだけになることは認めません。PSGI app どうしも同じです。プロセス名には app の名前を小文字にしたものを使うためです。このような名前は、検証、保存、ロールバック、`make db-import` で拒否します。保存済みの設定にすでにある場合、読み込みはできますが、どちらかの名前を変えるまで保存できません。

daemon Runtime App は generated proxy target や route を作りません。HTTP の管理エンドポイントを公開する場合だけ、Proxy Rules で明示的な upstream と route を作成してください。MQTT など非 HTTP の待ち受けは、プロトコル専用の traffic control layer を設定するまでは、専用のローカルネットワークまたは VLAN に閉じます。

Center Runtime App Deploy では、daemon package は次の場所へ配備されます。

```text
data/app-deployments/<app-id>/current/app
```

`persistent_paths` は、release の洗い替え後も残すディレクトリです。Gateway は次の場所に実体を作成します。

```text
data/app-deployments/<app-id>/persistent/<path>
```

そのうえで、新しい `current/app` release から symlink を作ります。package 側に同じ path を含めることはできません。release contents と persistent state は分離します。

broker 風 daemon package の雛形は `examples/daemon-mqtt-broker/` にあります。
このサンプルは監視と配備のスモーク用であり、MQTT は実装していません。ネットワーク
ポートも開かず、ログに出る `listen=127.0.0.1:1883` はサンプル設定値の表示だけ
です。

daemon supervisor の出力先は次のファイルです。

```text
data/daemon-apps/<ログのディレクトリ>/daemon-supervisor.log
```

実際のログのパスは `/runtime-apps` で確認できます。たとえば `my app` と
`my_app` は別のディレクトリを使います。名前に空白や日本語が含まれる場合や
名前が `.`、`..` の場合は、ディレクトリ名にハッシュが付きます。既存のログは
元の場所に残るので、ログ収集の設定も確認してください。

Gateway はこのログが無制限に増えないようにローテーションします。閉じたアーカイブは
圧縮済みの `*.log.gz` としてローカルに保持します。Center と連携していない Gateway
では、ローカルのアーカイブ保持だけを行います。Center に承認済みの Gateway では、
次回の署名付きステータスポーリングでローテーション済みアーカイブを対象デバイスの
`Runtime App Deploy` 画面へアップロードします。運用者は Center からアーカイブを
ダウンロードして調査に使い、保存期間を満たしたものは削除できます。書き込み中の
`daemon-supervisor.log` 本体はアップロードしません。

## Upstreams と Runtime Apps の境界

PHP-FPM のプロセスや pool の設定は、`Proxy Rules > Upstreams` に書かず、`/runtime-apps` 側で管理します。Runtime App を公開するときは、その待ち受け先を指す upstream を追加します（[Runtime App の公開](#runtime-app-の公開)を参照）。

- `Proxy Rules > Upstreams`
  - 外部 HTTP/HTTPS サービスなど、Runtime Apps が管理しない直接接続バックエンド用
  - 設定済み upstream URL は表示どおりに扱われ、Runtime Apps によって別ターゲットへ差し替えられません
- `/runtime-apps`
  - PHP-FPM / 静的アプリのランタイム待ち受けホスト、ドキュメントルート、ランタイム、FastCGI 待ち受けポートを管理
  - 保存時に生成バックエンドを有効な実行環境へ公開

## 生成される Runtime App バックエンド

Runtime App を保存すると、設定した待ち受け先に対応する生成バックエンドが公開されます。JSON の `hostname` はランタイムが待ち受けるホスト / アドレスであり、VirtualHost 名や Host ヘッダーの照合条件ではありません。

Runtime App 保存後の処理は次のとおりです。

- `/runtime-apps` が定義を DB に保存（`data/php-fpm/vhosts.json` は空の DB に取り込むシードで、保存のたびには更新されない）
- ランタイム層が `data/php-fpm/runtime/<runtime_id>/` に pool / config ファイルを生成
- 有効なプロキシ実行環境に、`generated_target` 名の内部 target が追加される
- `Proxy Rules > Upstreams` の設定済み upstream URL は変更されない
- Runtime App で公開するアプリケーションへトラフィックを流す場合、運用者が `Proxy Rules` に明示した direct upstream を route または default route から選択する

ルートの優先順は `Proxy Rules` が管理します。

- explicit `routes[]`
- generated site host fallback route
- `default_route`

`upstreams[]` は転送先の定義です。route または default route から選択しない
限り、トラフィックは公開されません。

補足:

- `hostname` と `listen_port` は、プロキシルールで PHP-FPM のアプリを指すアドレスです
- PHP-FPM は、ランタイムのユーザーとグループだけが開ける Unix ソケット（ランタイムのディレクトリの `sockets/`）で待ち受けます。同じホストのほかのユーザーからは呼び出せません。`hostname` と `listen_port` は、プロキシルールでこのアプリを指すための名前で、このポートでは何も待ち受けません。ソケットのパスが 107 バイトを超える場合と、ファイルシステムが Unix ソケットに対応していない場合（Azure Files などの SMB 共有、コンテナのホストの一部の共有フォルダ）は、`hostname` と `listen_port` で待ち受け、ログに警告を出します
- `http://<hostname>:<listen_port>` のような HTTP upstream としては扱いません
- `generated_target` はサーバー側が所有する生成バックエンドのエイリアス / pool 名です。管理 UI では運用者の入力項目として表示しません
- 通常運用では、運用者が明示した direct upstream へルーティングします

PHP ランタイムの詳細は `/runtime-apps` で管理し、公開トラフィックの振り分けは `Proxy Rules` で管理します。generated Runtime App target は route から直接選択しません。

## Runtime App の公開

Runtime App を保存しただけでは、外からのリクエストは届きません。`Proxy Rules` に、その Runtime App の待ち受け先を指す upstream と、その upstream を選ぶ route を追加します。generated target の名前は route から選べません。

1. `/runtime-apps` で Runtime App を保存し（`Validate` のあと `Apply`）、`Listen Host` と `Listen Port` を控えます
2. `/proxy-rules` の `Upstreams` で `Add upstream` を押し、`URL` に `fcgi://<hostname>:<listen_port>`（PHP-FPM。例: `fcgi://127.0.0.1:9400`）または `psgi://<hostname>:<listen_port>`（PSGI）を入力します。host と port は、Runtime App の `hostname` と `listen_port` に一致させます。一致しないとリクエストは失敗し（既定は 502）、ログに `no Runtime App metadata found for selected upstream` が出ます
3. `Add route`（または `Add default route`）で、Host などの条件とこの upstream を指定して `Save` します
4. Sites の `default_upstream` に同じ URL を書く方法もあります。明示した route に一致しなかったリクエストのうち、その Site の hosts に一致するものが Runtime App に届きます

API で行う場合は、`PUT /tukuyomi-api/runtime-apps` と `PUT /tukuyomi-api/proxy-rules` に、直前の GET で得た etag を `If-Match` に付けて、`{"raw": "<JSON を文字列にしたもの>"}` を送ります。

リクエストの本文は最後まで読んでからアプリに渡し、PHP-FPM の応答は 256 MiB まで先に読み取ってからクライアントに返します。このため、遅いクライアントがアプリのワーカーを占有しません。これより大きい応答は、クライアントの速さに合わせて送ります。256 KiB を超える分は `data/tmp` の一時ファイルに置きます。一時ファイルは全リクエストの合計で 1 GiB までで、足りないときは、大きい本文のリクエストに `503` を返します。

## プロセスライフサイクル

有効な `php-fpm` Runtime App がある場合、tukuyomi は有効な `runtime_id` ごとに 1 つの `php-fpm` master process を監視します。

- `php-fpm` Runtime App の追加または変更により、対象ランタイムの起動または再起動が発生することがある
- 最後に参照している `php-fpm` Runtime App を削除すると、そのランタイムは停止する
- ランタイムの状態は `/options` で確認できる
- ランタイムのファイルを書けないとき（ランタイムのユーザーが、同じ場所にディレクトリを置いた場合など）は、そのランタイムだけが止まる。Gateway は起動し、`[RUNTIME_APPS][WARN]` の行をログに出し、状態は `materialize_failed` になる
- slow request logging が有効な場合、生成された slowlog path も runtime state から確認できる
- `php-fpm` master が自分で終了した場合、tukuyomi は 2 秒待ってから起動し直す。1 分間に 5 回起動し直しても終了するときは、ランタイムの状態が `restart_limited` になり、その 1 分が過ぎてから次の起動を試みる。原因を直した後は、`make php-fpm-up` ですぐに起動できる。次の起動を待っているランタイムには `make php-fpm-reload` も同じように働くが、`make php-fpm-down` で止めたランタイムは起動しない。master 自身の出力は、ランタイムのディレクトリにある `php-fpm-supervisor.log` に残る
- `php-fpm` master は、それぞれ独立したプロセスグループで起動する。master が終了した後にまだ動いている worker は、tukuyomi が `SIGKILL` で終了させる。worker だけが残ると、worker が待ち受けポートを持ったままになり、ランタイムを起動し直せなくなるため。`make php-fpm-down` や reload のときは、master 自身が worker を終了させるので、終了させるものは残っていない。Gateway がコンテナーの PID 1 の場合、終了させた worker は、コンテナーが止まるまで defunct（ゾンビ）としてプロセステーブルに残る。Gateway は、自分で起動していないプロセスを回収しないため。init プロセスを付けてコンテナーを起動する（`docker run --init`、Compose では `init: true`）
- 応答を書いている途中で worker が終了したときなど、PHP-FPM がリクエストの終了を知らせる前に接続が閉じた場合、クライアントには、届いた分ではなくプロキシのエラー応答（既定は `502`）を返す

必要なら明示的に制御できます。

```bash
make php-fpm-up RUNTIME=php83
make php-fpm-reload RUNTIME=php83
make php-fpm-down RUNTIME=php83
```

これらの `make` ターゲットは、`WAF_ADMIN_USERNAME` と `WAF_ADMIN_PASSWORD` で管理 API にサインインします。その管理者がまだ初期パスワードのときは、そこで停止し、先に管理画面でパスワードを変更するよう表示します。変更後は `WAF_ADMIN_PASSWORD` を新しいパスワードに設定してください。接続先は `http://127.0.0.1:9090/tukuyomi-api` で、ポートは `CORAZA_PORT` で変えられます。管理リスナーが TLS のとき、または API の base path を変えているときは、`PHP_FPM_API_BASE` に接続先の URL を指定してください。

参照されていないランタイムバンドルを削除する場合:

```bash
make php-fpm-remove RUNTIME=php83
```

ランタイムは、設定に応じて専用の非 root ユーザー / グループで起動します。Gateway が root で動いていてそのユーザーに切り替えるときは、設定したグループだけを持たせ、Gateway プロセスの補助グループは引き継ぎません。PSGI と daemon の Runtime App でも同じです。

このとき Gateway は、ランタイムの起動時に、生成したランタイムのディレクトリ（`data/.../runtime/<id>`）もそのユーザーに渡し、ディレクトリの外へ出られないパスだけで中を読み書きします。ランタイムのユーザーが置いたシンボリックリンクは、生成ファイルを書き直すときに置き換えられます。`php-fpm-supervisor.log` や `starman-supervisor.log` がディレクトリ外のファイルへのリンクになっているランタイムは起動しません。ディレクトリの外は何も変更されません。

Gateway が生成する `php-fpm.conf` と各プールの設定ファイルの権限は
`0600` です。プールの設定には `php_value` や `php_admin_value` の値が
含まれます。Gateway が root でランタイムの `run_user` が別の場合は、
ファイルの差し替え前に所有者をそのユーザーにします。

ログを別のユーザーで収集する場合は、各ログファイルの所有グループを確認し、
そのグループで読み取れるようにしてください。Gateway は `php-fpm-supervisor.log`、
`starman-supervisor.log`、`daemon-supervisor.log` を権限 `0640` で作ります。
既存の `0644` のログも次に書き込み用に開いたときに `0640` になります。
`umask` などで `0600` になっているログの権限は変わりません。

PHP-FPM、PSGI、daemon の自動再起動は、終了したプロセスだけが対象です。
ほかのプロセスが起動し直しても、停止中のものは停止したままで、再試行を
待っているものは予定の時刻まで待ちます。

daemon Runtime App は `name` 単位で監視されます。`/runtime-apps` から `Start`、`Restart`、`Stop` を実行できます。App Deploy の restart behavior から、package 切り替え後に daemon を reload / restart することもできます。

daemon はフォアグラウンドで動き続ける必要があります。起動したプロセスが終了すると、app は停止したものとして扱われます。daemon は独立したプロセスグループで動き、終了または停止した後にそのグループでまだ動いている子プロセスは、tukuyomi が `SIGKILL` で終了させます。停止のときの `SIGTERM` は、起動したプロセスにだけ送られます。ラッパースクリプトを使う場合は、`exec` でプログラムを起動するか、シグナルをプログラムに渡してください。そうしないと、プログラムは graceful stop なしで終了します。停止を要求した後は、プロセスがどの終了コードやシグナルで終わっても、停止したものとして扱います。

daemon が異常終了すると、既定の `restart_policy=on-failure` では、2 秒後に
起動し直します。`always` は正常終了でも起動し直し、
`none` は自動で起動し直しません。1 分間に 5 回起動し直しても終了が続くと、
状態が `restart_limited` になります。その 1 分が過ぎたら自動で再試行するため、
設定を保存し直す必要はありません。

## テスト / スモークテスト

専用の確認コマンド:

```bash
make php-fpm-test
make php-fpm-smoke VER=8.3
```
