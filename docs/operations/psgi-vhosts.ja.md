[English](psgi-vhosts.md) | [日本語](psgi-vhosts.ja.md)

# PSGI ランタイムと Runtime Apps

PSGI 対応は、Movable Type などの Perl PSGI アプリケーションを、別のリバースプロキシ構成を用意せずに `tukuyomi` の管理下へ置くための機能です。

## ランタイムモデル

- `make psgi-build VER=5.38` は、`data/psgi/binaries/perl538` に Perl/Starman ランタイムバンドルを作成します。
- ランタイム一覧は `/options` に表示され、DB では `psgi_runtime_inventory` として保持されます。
- PSGI Runtime App はランタイムを 1 つ選択し、`app_root`、`psgi_file`、静的 `document_root`、ランタイムの待ち受け `hostname` / `listen_port`、worker 数、max requests、`extlib` 利用有無、環境変数を定義します。
- `tukuyomi` は PSGI Runtime App ごとに Starman process を 1 つ監視します。複数 pool を 1 つの master にまとめられる PHP-FPM とは、意図的に別のモデルにしています。
- プロセス名には app の名前を小文字にしたものを使うため、大文字と小文字の違いだけの名前を持つ PSGI app は 2 つ登録できません。検証、保存、ロールバック、`make db-import` で拒否します。保存済みの設定にすでにある場合、読み込みはできますが、どちらかの名前を変えるまで保存できません。

設定ファイルで PSGI の `runtime_id` を指定するときは、`mode` を `psgi` に
してください。Gateway は環境変数の値を含む `process.json` をランタイムの
ディレクトリに権限 `0600` で書き込みます。

## Movable Type の構成

Movable Type では次の設定を使います。

- `app_root`: 展開した Movable Type アプリケーションディレクトリ
- `psgi_file`: `mt.psgi`
- `document_root`: 公開用の静的ファイルディレクトリ。通常は `mt-static`
- `try_files`: `$uri`, `$uri/`, `@psgi`
- `include_extlib`: アプリケーション側に `extlib/` がある場合に有効化

静的ファイルは `document_root` から直接返し、動的リクエストは `@psgi` を目印に Starman へ流します。
`mt-config.cgi`、`CGIPath`、database DSN、plugin 設定などの Movable Type アプリケーション設定は、`tukuyomi` では生成しません。`tukuyomi` は PSGI Runtime App の保存前にランタイムファイルとパスを検査しますが、アプリケーション固有の設定エラーは PSGI プロセスの起動時エラーとして表示します。

起動エラーに表示されるパスでは、先頭の `/app/` は省略されます。
`sites/app/site.psgi` のように途中にある `app` はそのまま表示されます。

公開するには、`Proxy Rules > Upstreams` に `psgi://<hostname>:<listen_port>` の upstream を追加し、route から選びます（[Runtime App の公開](php-fpm-vhosts.ja.md#runtime-app-の公開)を参照）。
Runtime App の `hostname` は Starman の待ち受けホスト / アドレスであり、公開サイトのホスト名ではありません。

## プロセス制御

PSGI Runtime App を保存し、生成が完了した後は次のコマンドを使えます。

```sh
make psgi-up RUNTIME_APP=mt-site
make psgi-reload RUNTIME_APP=mt-site
make psgi-down RUNTIME_APP=mt-site
```

同じ操作は、`/options` の PSGI Processes からも実行できます。

Starman プロセスは、それぞれ独立したプロセスグループで起動します。Starman master が終了した後にまだ動いている worker は、tukuyomi が `SIGKILL` で終了させます。worker だけが残ると、worker が待ち受けポートを持ったままになり、プロセスを起動し直せなくなるためです。ターミナルで Gateway をフォアグラウンドで動かしているときの Ctrl-C は Gateway にだけ届き、Gateway が終了処理の中で Starman を止めます。Gateway がコンテナーの PID 1 の場合、終了させた worker は、コンテナーが止まるまで defunct（ゾンビ）としてプロセステーブルに残ります。init プロセスを付けてコンテナーを起動してください（`docker run --init`、Compose では `init: true`）。

Starman master が接続を受け付け始めた後に自分で終了した場合、tukuyomi は 2 秒待ってから起動し直します。1 分間に 5 回起動し直しても終了するときは、プロセスの状態が `restart_limited` になり、その 1 分が過ぎてから次の起動を試みます。接続を受け付ける前に終了した場合は `start_failed` になり、起動し直しは予約しません。原因を直した後は、`make psgi-up` ですぐに起動できます。次の起動を待っているプロセスには `make psgi-reload` も同じように働きますが、`make psgi-down` で止めたプロセスは起動しません。Starman の出力は、ランタイムのディレクトリにある `starman-supervisor.log` に残ります。

このログの権限は `0640` です。`0644` のログも次に書き込み用に開くと
`0640` になります。`0600` のログはそのままです。別のユーザーでログを
収集するときは、所有グループと読み取り権限を確認してください。

これらの `make` ターゲットは、`WAF_ADMIN_USERNAME` と `WAF_ADMIN_PASSWORD` で管理 API にサインインします。その管理者がまだ初期パスワードのときは、そこで停止し、先に管理画面でパスワードを変更するよう表示します。変更後は `WAF_ADMIN_PASSWORD` を新しいパスワードに設定してください。接続先は `http://127.0.0.1:9090/tukuyomi-api` で、ポートは `CORAZA_PORT` で変えられます。管理リスナーが TLS のとき、または API の base path を変えているときは、この `make` ターゲットでは接続できません。

## ビルド

```sh
make psgi-build VER=5.38
# または
make psgi-build RUNTIME=perl538
```

現在対応している alias は、`perl536`、`perl538`、`perl540` です。

ビルドでは、次のファイルを作成します。

- `data/psgi/binaries/<runtime_id>/perl`
- `data/psgi/binaries/<runtime_id>/starman`
- `data/psgi/binaries/<runtime_id>/runtime.json`
- `data/psgi/binaries/<runtime_id>/modules.json`

同梱ランタイムには、Movable Type 向けの主要な任意モジュールを含めます。
対象は PSGI/Plack、MySQL/SQLite DB ドライバー、画像ドライバーの `GD` / `Imager`、
archive/XML helper、Plack 経由の XML-RPC、SMTP TLS/SASL、cache helper、
OpenID 時代の互換モジュール、`IPC::Run` です。
ただし、`mt-config.cgi` は Movable Type アプリケーション側の責務です。画像処理を使う場合は、`ImageDriver GD` または `ImageDriver Imager` を設定してください。

## 補足

- PSGI リスナーは、`hostname` と `listen_port` の組で識別します。
- Starman worker は Runtime App ごとにメモリを消費します。Movable Type では、トラフィック量が必要とするまでは worker 数を小さく明示してください。
- Docker が必要なのはランタイムバンドルのビルド時だけです。ビルドのたびに公式 Perl ベースイメージの最新版を取得する（`docker build --pull`）ため、ビルドするホストからコンテナーレジストリ（既定では Docker Hub）へ接続できる必要があります。
