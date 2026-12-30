# 第10章　PHP-FPM Runtime と Runtime Apps

第V部に入りました。本章からは、tukuyomi の **edge を通り抜けた先で動く
アプリケーション層** を扱います。最初は PHP-FPM Runtime と、それを束ねる
Runtime Apps の仕組みです。

tukuyomi の Runtime Apps は、

- `/options`: build 済みの **runtime（PHP / PSGI 等）** を管理する画面
- `/runtime-apps`: web runtime の **listen / docroot / rewrite / access** と、
  非 web runtime app の daemon process 定義を管理する画面
- `/proxy-rules`: edge から Runtime App へ **どう routing するか** を、
  追加した upstream と route で管理する画面（10.5.1 節）

の 3 つに役割が分かれています。本章では、PHP-FPM を例にこの 3 画面の関係と、
data の置き場、process lifecycle、Upstream / Runtime App の境界、を整理
します。

![Runtime Apps 画面](../../images/ui-samples/18-runtime-apps.png)

## 10.1　役割分担

3 画面の責務を一言で並べると次のようになります。

- **`/options`**
  - build 済み runtime の一覧表示
  - materialization 状態 / process 状態の確認
- **`/runtime-apps`**
  - 管理対象の **Runtime App 定義** の管理
  - runtime listen host、FastCGI listen port、docroot、runtime、rewrite、
    access rule、basic auth、PHP ini override の管理
  - 常駐 process 用の app root、command、引数、実行 user、restart policy、
    environment の管理
  - web runtime app 向け **generated backend** の管理
- **`/proxy-rules`**
  - Runtime Apps が所有しない **direct backend / backend pool / 明示 route**
    の管理
  - PHP-FPM のプロセスや pool の設定は `/runtime-apps` 側に移す
  - configured upstream の URL は `/runtime-apps` によって書き換えられない
  - Runtime App を公開するときだけ、その待ち受け先を指す upstream
    （`fcgi://` や `psgi://`）を置く（10.5.1 節）

つまり、PHP-FPM の listener と vhost の設定は **Runtime Apps だけ** が持ち、
Proxy Rules はそれを edge にどう露出させるかだけを扱う、という棲み分けです。

## 10.2　データ配置

PHP-FPM の運用データは `data/php-fpm/` に集約されています。

- `inventory.json`
  - runtime inventory のローカル metadata
- `vhosts.json`
  - 管理対象 PHP-FPM Runtime App 定義
- `binaries/<runtime_id>/`
  - build 済み runtime bundle
  - `php-fpm` wrapper、`php` CLI wrapper、`runtime.json`、`modules.json`
- `runtime/<runtime_id>/`
  - 生成された `php-fpm.conf`、pool ファイル、pid / log、listen 用の成果物

Runtime App のソースツリーは `data/runtime-sites/<app-id>/` 配下に置きます。

既定パスは effective DB `app_config` の default で決まります。

- `paths.php_runtime_inventory_file`
- `paths.vhost_config_file`

第3章で触れたように、これらの JSON は **空 DB 向けの seed / import / export
material** であり、import 後の正は DB です。

## 10.3　Runtime Build と Inventory の流れ

PHP runtime は **build されて初めて `/options` に出る** という前提があります。
runtime bundle を build する標準コマンドは次のとおりです。

```bash
make php-fpm-build VER=8.3
```

binary 配備レイアウトに stage する場合:

```bash
sudo make php-fpm-copy RUNTIME=php83
```

binary 配備レイアウトから安全に外す場合:

```bash
sudo make php-fpm-prune RUNTIME=php83
```

対応 version は次のとおりです。

- `8.3`
- `8.4`
- `8.5`

### 10.3.1　Build 後の確認手順

1. `/options` を開く
2. runtime card が表示されていることを確認する
3. card の中で次を確認する
   - 表示名 / 検出 version
   - binary path
   - CLI binary path
   - 同梱 module 一覧
   - 実行 user / group
   - materialized target の参照数
   - runtime process 状態

一覧は、`/options` を開いている間、数秒ごとに自動で更新されます。
`data/php-fpm/binaries/<runtime_id>/` を削除すると、その runtime は **数秒
以内に `/options` から消えます**。

### 10.3.2　補足

- `php-fpm-copy` の既定配備先は `/opt/tukuyomi`。別 path は
  `DEST=/srv/tukuyomi` のように上書きする。
- `php-fpm-prune` も既定配備先は `/opt/tukuyomi`。確認するのは、配備先の
  `vhosts.json` 内の Runtime App 参照と実行中 pid だけ。DB 上の参照は確認
  しないので、先に `/runtime-apps` を開き、その runtime を使う Runtime App が
  無いことを確かめてから削除すること。
- **Docker が必要なのは runtime bundle の build 時だけ**。bundle 配置後の
  実行時には Docker は不要。build のたびに公式 PHP base image の最新版を
  取得する（`docker build --pull`）ため、build host から container
  registry（既定では Docker Hub）へ接続できる必要がある。
- PHP / base image library / PECL extension の security update は、operator
  が bundle を rebuild / 再配置して取り込む。rebuild 後は
  `data/php-fpm/binaries/<runtime_id>/runtime.json` の `detected_version` で
  PHP のバージョンを確認する。
- 同梱 runtime には、SQLite / MySQL(MariaDB) / PostgreSQL の主要 DB 用
  extension を標準で含める:
  - `sqlite3`, `pdo_sqlite`
  - `mysqli`, `pdo_mysql`, `mysqlnd`
  - `pgsql`, `pdo_pgsql`
- 同梱 module 一覧は `/options`、または
  `data/php-fpm/binaries/<runtime_id>/php -m` で確認できる。

## 10.4　Runtime App の流れ

管理対象 PHP-FPM アプリ定義は `/runtime-apps` で管理します。
サイドバーには `/runtime-apps` が常に表示されます。PSGI や daemon だけを
使う場合も同じです。

### 10.4.1　各 Runtime App の項目

必須項目:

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

任意項目:

- `max_request_body_bytes`
- `try_files`
- rewrite rules
- access rules
- Runtime App 全体の basic auth
- access rule 単位の basic auth
- `php_value`
- `php_admin_value`
- allowlist された PHP-FPM pool tuning 用 `php_fpm_pool_settings`

basic auth の利用者のパスワードハッシュは、bcrypt の cost をそろえてください。
設定に無い利用者名は、cost が最も大きいハッシュで照合するので、設定にある
利用者名と同じだけ時間がかかります。cost の小さいハッシュの利用者はそれより早く答える
ため、その名前があることが分かってしまいます。

`try_files` が空の場合、Tukuyomi は要求された path または directory
index だけを返します。存在しない path は `404` になり、暗黙的に
`index.php` へフォールバックしません。Laravel のような front controller
型のアプリでは、必要に応じて `/index.php?$query_string` を明示的に追加します。

PHP-FPM の `REQUEST_URI` は、受け取ったままの request target で、escape も
残る（encode された `?` は `%3F` のまま）。nginx や Apache が渡す値と同じ。
`SCRIPT_NAME`、`PATH_INFO`、`DOCUMENT_URI` は decode した path から、
`QUERY_STRING` は解決後の request の query から作る。`try_files` は
`REQUEST_URI` を変えない。path や query を変えた rewrite rule があると、書き換えた
後の request target に置き換わる。1.7.3 より前は、`REQUEST_URI` に decode した
path が入っていた。

1.7.5 から、path の末尾の空白は名前の一部として扱う。`/login.php%20` では
`login.php` は動かない。access rule は、同じ path のどの書き方にも適用される
（A.5.14）。

### 10.4.2　基本フロー

1. `/runtime-apps` を開く
2. Runtime App を追加する
3. 必須項目を入力する
4. 必要なら rewrite / access / auth / ini を追加する
5. **`Validate`** を実行する
6. **`Apply`** を実行する
7. 直前の保存状態へ戻す必要があるときだけ **`Rollback`** を使う

Runtime App の動作は **nginx と同じく集中設定** です。document root 内の
`.htaccess` のような file は、parse / import / watch / request 時再読込の
対象にしません。古い config に残っている `override_file_name` は移行用と
して **読み取るだけ** で、validate / apply 時に保存形から消えます。

Runtime Apps は、ウェブサーバーとしての公開境界もここで強制します。

- `.env`、`.git`、`.htaccess` など、ドットで始まる path segment は 404
  を返す
- `.well-known` は ACME などの標準公開リソース用に許可する
- symlink は解決し、document root の外へ出るリクエストは 404 を返す
- PHP-FPM / PSGI へ渡すリクエストボディは、ランタイムへ届く前に
  `max_request_body_bytes` で上限をかける。未指定または `0` の場合は
  64 MiB、設定できる上限は 2 GiB
- `Proxy` リクエストヘッダーは Runtime App backend へ渡さないため、
  PHP-FPM の `HTTP_PROXY` にもならない

静的ファイルは Gateway 自身が返します。static Runtime App のファイルと、
PHP-FPM app / PSGI app が `try_files` で document root から返すファイルが
対象です。ファイルを返す応答（200 と 206）には、`ETag`、`Last-Modified`、
`Accept-Ranges: bytes` を付けます。

- `If-None-Match` が一致すれば 304 を返す。このヘッダーが無い場合は、
  ファイルの更新時刻が `If-Modified-Since` と同じか、それより前なら 304 を
  返す。1 秒でも新しければ変更ありとして扱う
- `If-Match`（無ければ `If-Unmodified-Since`）がファイルに合わないときは、範囲指定の
  リクエストでも 412 を返す。再開したダウンロードで新旧の内容が混ざらないようにするため。
  静的ファイルの `ETag` は、大きさと更新時刻から作る強いタグなので、`If-Match` には
  受け取ったままの `ETag` が一致する。弱いタグにしたもの（`W/"..."`）は一致しない
- 1 つのバイト範囲を求めるリクエスト（`Range: bytes=0-1023`、
  `bytes=1024-`、`bytes=-500`）には、`Content-Range` を付けて 206 を返す。
  音声や動画の途中への移動と、ダウンロードの再開に使える。ファイルの末尾
  より後ろから始まる範囲には 416 と `Content-Range: bytes */<size>` を返す。
  末尾より後ろの終了位置は、ファイルの末尾までに切り詰める
- `If-Range` は、受け取ったままの `ETag` か、更新時刻（`Last-Modified` の形）で
  判定する
- 範囲が複数ある、単位が `bytes` 以外、`If-Range` が一致しない、ファイルが
  空、のいずれかのときは、200 でファイル全体を返す。HEAD には、ファイルそのもの
  のヘッダーを返す（後で述べるスクリプトを差し込むページでも同じ）
- 一部だけの応答は、圧縮せず、レスポンスキャッシュにも保存しない。
  `Range` 付きのリクエストはキャッシュを通らず、ファイルから読む。
  Gateway は静的ファイルを圧縮しないため、レスポンス圧縮の対象にもならない
- Bot Defense のデバイスシグナル用スクリプトを差し込んだページには、`ETag`、
  `Last-Modified`、`Accept-Ranges` を付けない。そのページへの範囲指定のリクエストには、
  スクリプトを入れない、ファイルそのものの範囲を返す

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

`request_slowlog_timeout` を設定すると、Xdebug なしで PHP-FPM pool slowlog を
有効化できます。`slowlog` path は tukuyomi が
`data/php-fpm/runtime/<runtime_id>/slowlogs/` 配下に生成し、operator 入力には
しません。slowlog は閾値を超えた時点の PHP stack trace を記録するもので、
profiler timeline ではありません。PSGI、static、daemon Runtime App は対象外
です。slowlog には local path や stack frame が含まれるため、ほかの runtime
log と同様に保護し、長期間有効にする場合はローテーション対象にしてください。
slow request logging を無効化しても、既存の診断ログは自動削除しません。

`.htaccess` 文化に慣れた人ほど最初に戸惑うところですが、tukuyomi の
Runtime Apps は **同じ vhost 設定を validate / apply / rollback で扱う** と
いう前提に立ちます。これは UI でレビューできる、誰が変えたかが分かる、
という運用上のメリットを得るための設計です。

## 10.5　Upstream から Runtime App への境界

PHP-FPM のプロセスや pool の設定を `Proxy Rules > Upstreams` に **書く運用は
やめ**、`/runtime-apps` に移します。これが第V部最大の
ポイントです。

| 画面 | 何を持つか |
|---|---|
| `Proxy Rules > Upstreams` | 外部 HTTP/HTTPS backend など、Runtime Apps が **所有しない direct backend**。configured upstream URL は表示値どおり扱われ、Runtime Apps によって別 target に差し替えられない |
| `/runtime-apps` | PHP-FPM / static app の **runtime listen host、docroot、runtime、FastCGI listen port** を管理。保存時に generated backend を effective runtime に公開 |

つまり、

- **PHP-FPM のプロセスや pool の設定を Upstreams に書く** → やめる
  （`/runtime-apps` が持つ）
- **Runtime Apps で定義し、その待ち受け先を指す upstream と route を
  `Proxy Rules` に追加して公開する** → こちらが正

という流れになります。

### 10.5.1　Runtime App を公開する

Runtime App を保存しただけでは、外からのリクエストは届きません。公開するには、
`Proxy Rules` に、その Runtime App の待ち受け先を指す upstream と、その
upstream を選ぶ route を追加します。generated target の名前は route から
選べません。

1. `/runtime-apps` で Runtime App を保存します（`Validate` のあと `Apply`）。
   `Listen Host` と `Listen Port` を控えます。
2. `/proxy-rules` の `Upstreams` で `Add upstream` を押し、`Name` に任意の
   名前、`URL` に次の値を入れます。
   - PHP-FPM: `fcgi://<hostname>:<listen_port>`（例: `fcgi://127.0.0.1:9400`）
   - PSGI: `psgi://<hostname>:<listen_port>`

   `URL` の host と port は、Runtime App の `hostname` と `listen_port` に
   一致させます。一致しないとリクエストは失敗し（既定は 502）、ログに
   `no Runtime App metadata found for selected upstream` が出ます。
3. `Add route`（または `Add default route`）で、Host などの条件と手順 2 の
   upstream を指定して `Save` します。
4. `Sites` の `default_upstream` に手順 2 の URL を書く方法もあります。
   明示した route に一致しなかったリクエストのうち、その Site の hosts に一致する
   ものが Runtime App に届きます。

API で行うときは、`PUT /tukuyomi-api/runtime-apps` と
`PUT /tukuyomi-api/proxy-rules` に、直前の GET で得た etag を `If-Match` に
付けて、`{"raw": "<JSON を文字列にしたもの>"}` を送ります。

## 10.6　生成 Runtime App Backend

Runtime App を保存すると、設定した listener 用の **generated backend** が
公開されます。**JSON の `hostname` は runtime の待ち受け host / address
であり、VirtualHost 名や Host header match ではない** ので注意してください。

Runtime App 保存後の流れ:

1. `/runtime-apps` が定義を DB に保存（`data/php-fpm/vhosts.json` は空の DB に
   取り込む seed で、保存のたびには更新されません）
2. runtime layer が `data/php-fpm/runtime/<runtime_id>/` に pool / config を
   生成
3. effective proxy runtime に **`generated_target` 名の内部 target** が追加される
4. `Proxy Rules > Upstreams` の configured upstream URL は **変更されない**
5. traffic を Runtime App-backed app へ流すときは、operator が `Proxy Rules`
   に明示した direct upstream を route または default route から選択する

route の優先順は `Proxy Rules` が管理します（第5章を参照）。

- explicit `routes[]`
- generated site host fallback route
- `default_route`

`upstreams[]` は転送先の定義です。route または default route から選択しない
限り、traffic は公開されません。

補足:

- `hostname` と `listen_port` は、**proxy rule で PHP-FPM の app を指す address** です。
  PHP-FPM 自体は、runtime の user と group だけが開ける Unix socket で待ち受けるので、
  同じ host のほかの user からは呼び出せません。socket の path が 107 byte を超える
  場合と、file system が Unix socket に対応していない場合（SMB 共有など）は、
  `hostname` と `listen_port` で待ち受け、log に警告を出します。
- `http://<hostname>:<listen_port>` のような HTTP upstream としては扱われ
  ません。
- `generated_target` は server-owned の generated backend alias / pool 名で、
  admin UI では **operator input として表示されません**。
- 通常運用では、operator が `Proxy Rules > Upstreams` に明示した direct
  upstream へ routing します。generated Runtime App target 自体は route
  selector として使いません。

PHP runtime の詳細は `/runtime-apps` に置き、公開 traffic の選択は
`Proxy Rules` に置きます。generated target を route input から外しておく
ことで、Runtime Apps が意図せず公開される事故を避けます。公開する場合は、
明示的に upstream と route を追加します。

## 10.7　Process Lifecycle

有効な `php-fpm` Runtime App があると、tukuyomi は `runtime_id` ごとに 1 つ
の **`php-fpm` master process を supervise** します。

- `php-fpm` Runtime App の **追加・変更** で、runtime の起動または再起動が
  起こり得ます。
- **最後の参照 Runtime App を削除する** と、その runtime は停止します。
- runtime の状態は `/options` で確認できます。
- runtime のファイルを書けないときは、その runtime だけが止まります。Gateway は
  起動し、`[RUNTIME_APPS][WARN]` の行を log に出し、状態は `materialize_failed` に
  なります。
- request の body は最後まで読んでから app に渡し、PHP-FPM の response は 256 MiB
  まで先に読み取ってから client に返します。遅い client が worker を占有しないように
  するためです。256 KiB を超える分は `data/tmp` の一時ファイルに置きます（合計で
  1 GiB まで）。
- slow request logging が有効な場合、生成された slowlog path も runtime
  state から確認できます。
- `php-fpm` master が自分で終了した場合、tukuyomi は 2 秒待ってから起動し直します。
  1 分間に 5 回起動し直しても終了するときは、runtime state が `restart_limited`
  になり、その 1 分が過ぎてから次の起動を試みます。原因を直した後は、
  `make php-fpm-up` ですぐに起動できます。次の起動を待っている runtime には
  `make php-fpm-reload` も同じように働きますが、`make php-fpm-down` で止めた runtime は
  起動しません。master 自身の出力は、runtime ディレクトリの
  `php-fpm-supervisor.log` に残ります。
- `php-fpm` master は、それぞれ独立したプロセスグループで起動します。master が
  終了した後にまだ動いている worker は、tukuyomi が `SIGKILL` で終了させます。
  master が強制終了されたときなどに worker だけが残ると、worker が待ち受けポートを
  持ったままになり、runtime を起動し直せなくなるためです。`make php-fpm-down` や
  reload のときは、master 自身が worker を終了させるので、終了させるものは
  残っていません。Gateway がコンテナーの PID 1 の場合、終了させた worker は、
  コンテナーが止まるまで defunct（ゾンビ）としてプロセステーブルに残ります。
  Gateway は、自分で起動していないプロセスを回収しないためです。init プロセスを
  付けてコンテナーを起動してください（`docker run --init`、Compose では
  `init: true`）。
- 応答を書いている途中で worker が終了したときなど、PHP-FPM がリクエストの終了を
  知らせる前に接続が閉じた場合、client には、届いた分ではなく proxy のエラー
  response（既定は `502`）を返します。

必要なら明示的に制御できます。

```bash
make php-fpm-up     RUNTIME=php83
make php-fpm-reload RUNTIME=php83
make php-fpm-down   RUNTIME=php83
```

これらの `make` target は、`WAF_ADMIN_USERNAME` と `WAF_ADMIN_PASSWORD` で admin API に
sign in します。その管理者がまだ初期パスワードのときは、そこで止まり、先に管理画面で
パスワードを変更するよう表示します。変更後は `WAF_ADMIN_PASSWORD` を新しいパスワードに
設定してください。接続先は `http://127.0.0.1:9090/tukuyomi-api` で、port は
`CORAZA_PORT` で変えられます。管理 listener が TLS のとき、または API の
base path を変えているときは、`PHP_FPM_API_BASE` に接続先の URL を指定して
ください。

参照が無い runtime bundle を削除するときは次を使います。

```bash
make php-fpm-remove RUNTIME=php83
```

runtime は設定に応じて、専用の **非 root user / group** で起動します。
Gateway が root で動いていて、その user に切り替えるときは、設定した group だけを
持たせ、Gateway プロセスの補助グループ（supplementary group）は引き継ぎません。
PSGI と daemon の Runtime App でも同じです。

このとき Gateway は、runtime の起動時に、生成した runtime ディレクトリ
（`data/.../runtime/<id>`）もその user に渡します。Gateway はこのディレクトリの
中を、外へ出られないパスだけで読み書きします。runtime の user がここに
置いたシンボリックリンクは、Gateway が生成ファイルを書き直すときに置き換えられ、
`php-fpm-supervisor.log` や `starman-supervisor.log` がディレクトリ外のファイルへの
リンクになっている場合、その runtime は起動しません。ディレクトリの外は何も
変更されません。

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

## 10.8　Daemon Runtime Apps

`daemon` mode は、Runtime Apps / Center の配備フローで管理したいが、HTTP の
Runtime App として自動公開したくない常駐プロセス向けです。IoT broker process、
adapter、ベンダー製制御 daemon のようなアプリケーションを想定します。

daemon Runtime App は公開面を意図的に小さくしています。

- PHP-FPM / PSGI の runtime bundle は不要
- `runtime_id` は空
- `hostname`、`listen_port`、`document_root`、rewrite、access rule、
  basic auth は受け付けない
- generated proxy target や route は作らない

daemon の必須項目は次のとおりです。

- `name`
- `app_root`
- `command`

よく使う任意項目は次のとおりです。

- `args`
- `working_dir`
- `run_user`
- `run_group`
- `restart_policy`（`on-failure`、`always`、`none`）
- `graceful_stop_sec`
- `env`
- `persistent_paths`

`command` は `app_root` 配下の相対パスとして解決され、shell を介さずに実行
されます。絶対パスや `..` による脱出は拒否されます。`run_user` / `run_group`
を指定した場合、tukuyomi がその OS user / group へ切り替えられる権限を持つ
ときだけ起動できます。

このため、Runtime Apps を保存できる権限は、Gateway の host でプログラムを
動かせる権限と同じです。

- 管理画面へのサインインと、書き込みのできる access token は、その host で
  プログラムを動かしてよい人にだけ渡す
- `run_user` を省くと、daemon は Gateway と同じ user で動く。Gateway が root で
  動いていれば root になるので、専用の user を `run_user` に指定する
- `app_root`、command のある directory、その上位の directory には、信頼度の低い
  user が書き込めないようにする。command を差し替えられる user は、daemon の
  user としてプログラムを動かせる

process の名前には app の名前を小文字にしたものを使うため、大文字と小文字の
違いだけの名前を持つ daemon app は 2 つ登録できません。検証、保存、ロールバック、
`make db-import` で拒否します。
保存済みの設定にすでにある場合、読み込みはできますが、どちらかの名前を変える
まで保存できません。

daemon はフォアグラウンドで動き続ける必要があります。起動した process が終了
すると、app は停止したものとして扱われます。daemon は独立したプロセスグループで
動き、終了または停止した後にそのグループでまだ動いている子 process は、tukuyomi が
`SIGKILL` で終了させます。停止のときの `SIGTERM` は、起動した process にだけ
送られます。ラッパースクリプトを使う場合は、`exec` でプログラムを起動するか、
signal をプログラムに渡してください。そうしないと、プログラムは graceful stop
なしで終了します。停止を要求した後は、process がどの終了コードや signal で
終わっても、停止したものとして扱います。

daemon が異常終了すると、既定の `restart_policy=on-failure` では、2 秒後に
起動し直します。`always` は正常終了でも起動し直し、
`none` は自動で起動し直しません。1 分間に 5 回起動し直しても終了が続くと、
状態が `restart_limited` になります。その 1 分が過ぎたら自動で再試行するため、
設定を保存し直す必要はありません。

実際のログのパスは `/runtime-apps` で確認できます。たとえば `my app` と
`my_app` は別のディレクトリを使います。名前に空白や日本語が含まれる場合や
名前が `.`、`..` の場合は、ディレクトリ名にハッシュが付きます。既存のログは
元の場所に残るので、ログ収集の設定も確認してください。

Center Runtime App Deploy では、daemon の app root は次の配備先に切り替わり
ます。

```text
data/app-deployments/<app-id>/current/app
```

daemon app の `persistent_paths` は、release symlink の外に置く安定ディレクトリ
です。配備時、Gateway は新しい release から次の場所へ symlink を作ります。

```text
data/app-deployments/<app-id>/persistent/<path>
```

package 側に persistent path と同じ file / directory を含めることはできません。
状態データは immutable な release の外へ分離します。

daemon が HTTP の管理エンドポイントを持つ場合は、明示的な upstream と route で
公開してください。MQTT など非 HTTP の待ち受けを持つ場合は、専用のローカル
ネットワークまたは VLAN に閉じて運用します。daemon mode は process supervision
と package delivery の機能であり、暗黙のネットワークプロキシではありません。

repository には broker 風 daemon package の雛形として次の example があります。

```text
examples/daemon-mqtt-broker/
```

これは MQTT broker 自体を実装するものではなく、置き換え用の package layout を
示すためのサンプルです。同梱スクリプトはネットワークポートも開きません。ログに
出る `listen=127.0.0.1:1883` はサンプル設定値の表示だけで、実際の socket では
ありません。

## 10.9　テスト / Smoke

専用の確認コマンドが用意されています。

```bash
make php-fpm-test
make php-fpm-smoke VER=8.3
```

PHP-FPM 周りに変更を入れたあと、最低限これらが通るところまでローカルで
回してから本番反映するのが安全です。

## 10.10　ここまでの整理

- `/options` / `/runtime-apps` / `/proxy-rules` の **3 画面の責務** を
  混ぜない。
- PHP-FPM のプロセスや pool の設定を Upstreams に書かない。Runtime App を
  公開するには、**待ち受け先を指す upstream と route を `Proxy Rules` に追加
  する**（10.5.1 節）。
- runtime bundle は `make php-fpm-build VER=...` で build し、`make
  php-fpm-copy` で deployment 配下へ stage する。
- `php-fpm` master process は **`runtime_id` 単位で supervise** される。
- daemon Runtime App は常駐 process として supervise される。運用者が明示的な
  ネットワーク経路を追加しない限り、traffic は公開されない。
- `.htaccess` ではなく、UI 上で validate / apply / rollback する。

## 10.11　次章への橋渡し

次の第11章では、PHP-FPM と並ぶもう 1 つの runtime である **PSGI（Perl /
Starman 系）の Runtime Apps** を扱います。Movable Type のような既存資産を
持っている読者にとっては、ここが置き換え判断のポイントになります。
