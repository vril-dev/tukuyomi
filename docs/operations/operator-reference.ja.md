# 運用リファレンス

このドキュメントは、以前 `README.ja.md` に直接書いていた運用向け詳細をまとめたものです。

## 実行時設定

`.env` は Docker ／実行時の差分のみに使用します。`data/conf/config.json` は DB 接続のブートストラップ用であり、DB を開いた後のアプリケーション／プロキシ／ランタイム／ポリシーの挙動は、正規化済みの DB テーブルから読み込みます。

### Docker ／ローカル MySQL（任意）

| 変数名 | 例 | 説明 |
| --- | --- | --- |
| `MYSQL_PORT` | `13306` | `mysql` プロファイル利用時に、ローカル MySQL コンテナ `3306` へ割り当てるホスト側ポート。 |
| `MYSQL_DATABASE` | `tukuyomi` | ローカル MySQL コンテナで初期作成する DB 名。 |
| `MYSQL_USER` | `tukuyomi` | ローカル MySQL コンテナで作成するアプリ用ユーザー。 |
| `MYSQL_PASSWORD` | `tukuyomi` | `MYSQL_USER` のパスワード。 |
| `MYSQL_ROOT_PASSWORD` | `tukuyomi-root` | root パスワード。 |
| `MYSQL_TZ` | `UTC` | コンテナのタイムゾーン。 |

### `data/conf/config.json` ／ DB `app_config`

`data/conf/config.json` は、DB を開く前に必要となる `storage.db_driver`、`storage.db_path`、`storage.db_dsn` を提供します。その他のプロダクト全体に関わる設定は、ブートストラップ／インポート後に DB `app_config` へ保存します。

主なブロック:

| ブロック | 役割 |
| --- | --- |
| `server` | リスナー、タイムアウト、バックプレッシャー、TLS、受信側 HTTP/2、HTTP/3、公開／管理リスナー分離 |
| `runtime` | `gomaxprocs`、`memory_limit_mb` など Go ランタイム制御 |
| `admin` | UI／API パス、セッション、外部公開方針、信頼 CIDR、管理面のレート制限 |
| `paths` | rules、bypass、country、rate、bot、semantic、CRS、sites、tasks、アーティファクトの配置 |
| `proxy` | ロールバック履歴と、プロセス全体のプロキシエンジン制御 |
| `crs` | CRS 有効化フラグ |
| `storage` | DB のみのランタイムストア（`sqlite`、`mysql`、`pgsql`）、保持期間、同期間隔、ログファイルローテーションの上限 |
| `fp_tuner` | 判断を依頼する AI（OpenAI、Claude、独自のプロバイダー）、承認、タイムアウト、監査、Center へのブロックの記録の送信 |
| `request_metadata` | `header` ／ `mmdb` など接続元国の解決方法 |
| `observability` | OTLP トレーシング設定 |

コンテナ起動で通常必要なのは次のとおりです。

| 変数名 | 例 | 説明 |
| --- | --- | --- |
| `WAF_CONFIG_FILE` | `conf/config.json` | 起動時の設定パス。 |
| `WAF_LISTEN_PORT` | `9090` | compose ヘルパー／ヘルスチェック用ポート。`server.listen_addr` と一致させます。 |

### 受信タイムアウトの区分

- 公開 HTTP/1.1 のデータプレーンリスナーは、Tukuyomi ネイティブの HTTP/1.1 サーバーが処理します。管理リスナー、HTTP リダイレクトリスナー、HTTP/3 ヘルパーは、引き続き分離したコントロール／エッジヘルパーです
- `server.read_header_timeout_sec` はリクエストラインとヘッダーのみを対象とします
- `server.read_timeout_sec` で、リクエストライン、ヘッダー、ボディを読み取る時間の上限を指定できます。1.7.3 から、HTTP/3 ではヘッダーを受け取った後、リクエストごとにボディの読み取りにこの上限を適用します
- `server.write_timeout_sec` は、レスポンス全体にかかる時間の上限です。既定は 0（上限なし）です。設定すると、時間のかかるダウンロードやイベントストリームも打ち切られます
- `server.send_timeout_sec` は、クライアントがデータをまったく受け取らない時間の上限です（既定 60 秒、最大 3600 秒。`0` は既定値の意味です）。超えるとレスポンスを打ち切ります。書き込みが少しでも進むたびに数え直すので、長いダウンロードやイベントストリームは制限しません。upstream の側の待ち時間も数えません。対象は、HTTP/1.1、WebSocket などのアップグレードした接続、HTTP/2 と HTTP/3 のストリーム、管理リスナー、Center です。1.8.0 より前は、読むのをやめたクライアントが upstream の接続を無制限に占有できました
- `server.idle_timeout_sec` は keep-alive のリクエスト間アイドル時間の上限です
- `server.graceful_shutdown_timeout_sec` は、デプロイ／リロード時に稼働中のコネクションをドレインする上限時間です。超過後は強制クローズします
- 停止時には、Gateway が公開側の HTTP/2 接続に GOAWAY を送り、制限時間内で処理中のストリームの終了を待ちます。
- `server.max_header_bytes` は、リクエストラインとヘッダーを合わせた大きさの上限です（既定 64 KiB、1 KiB〜16 MiB の範囲に収めます）。WAF はこの全体を検査します。試験では、1 MiB のクエリの検査に CPU 時間で約 5 秒、64 KiB では約 0.3 秒かかりました。1.8.0 より前の既定は 1 MiB で、前の版で保存した設定にはその値が残っています。設定画面で下げてください。大きい値のときは、起動時のログに警告を出します。HTTP/1 では、リクエストラインだけで上限を超えると `414 URI Too Long`、ヘッダーまで含めて超えると `431 Request Header Fields Too Large` を返し、接続を閉じます。HTTP/2 と HTTP/3 では、ヘッダーリストの上限として使います
- `server.max_header_count` は、公開側のリクエスト 1 件に含められるヘッダーの本数の上限です（既定 100、最大 32767。`0` は既定値の意味です）。超えたリクエストは、`max_concurrent_*` の上限と WAF の検査の前に `431 Request Header Fields Too Large` で拒否します。拒否のたびに `tukuyomi_proxy_request_header_limit_rejected_total` が増え、`[PROXY][HEADER_LIMIT][WARN]` の行を 1 分に 1 回まで、接続元のアドレス（CDN やプロキシの後ろでは、そのアドレス）とともにログに出します。前段の CDN やプロキシがヘッダーを多く足す構成では、上限を上げてください。HTTP/2 と HTTP/3 のクライアントが分けて送った Cookie は 1 本と数えます。HTTP/1 では、リクエストを読みながら本数を数え、上限を超えた時点で読むのをやめて、テキストの 431 を返し接続を閉じます。リクエストのパスはクライアントが選べるので、リスナーを共有する構成の管理用のパスと `/healthz` もこの対象です。最初の `Host` の行と最初の `Transfer-Encoding` の行は数えず、それ以外の行は、繰り返された `Host` や `Content-Length` の行も含めてすべて数えます。HTTP/2 と HTTP/3 では、デコードした後に数え、リスナーを共有する構成の管理用のパスと `/healthz` は数えません。変更には再起動が必要です
- ネイティブ HTTP/1 サーバーは、リクエストヘッダーの名前が不正な場合、`400 Bad Request` を返して接続を閉じます
- ネイティブ HTTP/1 サーバーは、各リクエストヘッダーの値の前後からスペースとタブだけを取り除きます。値に単独の CR が含まれていると、`400 Bad Request` を返して接続を閉じます
- `server.max_cookie_bytes` は、公開側のリクエスト 1 件に含まれる `Cookie` ヘッダーの値を合計した大きさの上限です（既定 16384、最大 16 MiB）。`server.max_cookie_pairs` は Cookie の数の上限で、`;` で区切った部分のうち空白だけではないものを数えます（既定 200、最大 32767）。`Cookie` の行が複数あるときは合計します。`0` は既定値の意味です。どちらかを超えたリクエストは、`max_concurrent_*` の上限と WAF の検査の前に `431 Request Header Fields Too Large` で拒否します。WAF を使わないルートでも同じです。WAF は Cookie の名前と値をすべて検査するので、Cookie ヘッダーはほかのヘッダーよりバイトあたりの負荷がずっと大きく、この上限が無いと、1 件のリクエストで何秒もの CPU 時間と数 GB のメモリーを使わせられます。拒否のたびに `tukuyomi_proxy_request_cookie_limit_rejected_total` が増え、超えた設定の名前を書いた `[PROXY][COOKIE_LIMIT][WARN]` の行を 1 分に 1 回まで、接続元のアドレスとともにログに出します。リスナーを共有する構成の管理用のパスと `/healthz` は対象外です。大きな Cookie を使うアプリケーションの場合だけ上げてください。変更には再起動が必要です
- リクエストの `Host`（HTTP/2・HTTP/3 では `:authority`）の上限は、ポート番号を含めて **261 バイト** で固定です。ルートの `match.hosts` に国際化ドメイン名を指定するときは、ASCII 以外の文字を含むラベルを `xn--` で始まる形に変換してください。UTF-8 のままのホスト名や `%` を含む `Host` は受け付けません
  - 公開側のネイティブ HTTP/1 サーバーは、すべてのパスで文字と長さを検査します。リスナーを共有する構成の管理用のパスと `/healthz` も対象です。拒否するときはテキストで `400 Bad Request` を返し、接続を閉じます。HTTP/1.0 では引き続き `Host` を省略できます
  - HTTP/2 のライブラリーは、`:authority` に使えない文字を見つけるとストリームをリセットします。`tukuyomi_native_http1_parse_errors_total` は、HTTP/1 での `Host` の拒否と、HTTP/2 でのスペースやタブなどによるリセットを数えます。NUL、CR、LF、VT、DEL はライブラリーが `:authority` の検査より前に拒否するため、これらによるリセットは数えません。公開リスナーが複数あるとき、このカウンターの対象は、リダイレクト用を除いて最初に起動した公開リスナーだけです
  - HTTP/2 と HTTP/3 では、`:authority` が長さの上限を超えるか `%` を含むと、プロキシは JSON で `400 Bad Request` を返します。拒否のたびに `tukuyomi_proxy_request_host_rejected_total` が増えます。HTTP/3 のライブラリーも、HTTP/2 のライブラリーと同じく、`:authority` に使えない文字を見つけると、プロキシに届く前にストリームをリセットします。HTTP/2 と HTTP/3 では、リスナーを共有する構成の管理用のパスと `/healthz` はプロキシでの検査の対象外です
  - HTTP リダイレクト用のリスナーは、HTTP-01 チャレンジやリダイレクトの処理に入る前に `Host` の文字と長さを検査します。使えない文字があるか、長さが上限を超えると `400` を返します。この拒否はログに残りません。拒否を数えるカウンターもありません。`OPTIONS *` には `net/http` がハンドラーを呼び出す前に応答するため、この検査は行いません
- プロキシで処理するリクエストの `Content-Type` の上限は、すべての行の値を合計して **4,096 バイト** で固定です。上限を超えると JSON で `431 Request Header Fields Too Large` を返し、`tukuyomi_proxy_request_content_type_limit_rejected_total` が増えます。WAF を使わないルートも対象です。管理用のパス、`/healthz`、リダイレクト、ACME が処理するリクエストは対象外です
- プロキシは `max_concurrent_*` の上限と WAF の検査の前に、この 2 つの上限を確かめます。警告は `[PROXY][HOST][WARN]` と `[PROXY][CONTENT_TYPE_LIMIT][WARN]` をそれぞれ 1 分に 1 回まで、接続元のアドレスとともにログに出します。ヘッダーの値は記録しません。`[PROXY][HOST][WARN]` が出るのは、HTTP/2 と HTTP/3 のリクエストをプロキシが拒否したときだけです。HTTP/1 の解析での拒否や、ストリームのリセットでは出ません
- TLS 公開リスナーは既定で HTTP/1.1 をアドバタイズします。`server.http2.enabled=true`
  の場合は、HTTPS 公開リスナーが ALPN で `h2` と `http/1.1` を提示します。
  HTTP/1.1 は残るため、HTTP/1.1 の Upgrade を使う WebSocket 経路も引き続き利用できます。
  HTTP/3 は有効時も専用の HTTP/3 リスナーで処理します

### 過負荷時のバックプレッシャー

```json
"server": {
  "max_concurrent_requests": 96,
  "max_queued_requests": 0,
  "queued_request_timeout_ms": 0,
  "max_concurrent_proxy_requests": 80,
  "max_queued_proxy_requests": 32,
  "queued_proxy_request_timeout_ms": 100
}
```

- `max_concurrent_requests` はプロセス全体の上限
- `max_concurrent_proxy_requests` はデータプレーンの上限
- キューは、対応する `max_concurrent_* > 0` の場合のみ有効
- キューに入った成功応答には次が付与されます。
  - `X-Tukuyomi-Overload-Queued: true`
  - `X-Tukuyomi-Overload-Queue-Wait-Ms`
- 拒否時はキュー由来の理由を含む `503` を返します

### 組み込み TLS 終端（任意）

```json
"server": {
  "listen_addr": ":9443",
  "http2": {
    "enabled": true
  },
  "http3": {
    "enabled": true,
    "alt_svc_max_age_sec": 86400
  },
  "tls": {
    "enabled": true,
    "cert_file": "/etc/tukuyomi/tls/fullchain.pem",
    "key_file": "/etc/tukuyomi/tls/privkey.pem",
    "min_version": "tls1.2",
    "redirect_http": true,
    "http_redirect_addr": ":9080"
  }
}
```

要点:

- `server.tls.enabled=false` が既定です
- `server.http2.enabled=true` には組み込み TLS が必要です。この設定は
  client から Gateway への HTTPS ALPN だけを制御します。Gateway から
  upstream への transport は変わらないため、必要な場合は Proxy Rules 側の
  upstream HTTP/2 設定を使います
- `server.http3.enabled=true` には組み込み TLS が必要です
- HTTP/3 は `server.listen_addr` と同じ番号のポートを UDP で使用します
- legacy の単一 listener 構成では、`server.tls.redirect_http=true` を指定すると平文 HTTP リスナーが追加されます
- HTTPS へのリダイレクトでは、`Location` の IPv6 アドレスを角括弧で囲み、転送先が 443 番ポートのときはポート番号を省略します
- ACME 自動 TLS は、TLS 画面の binding `mode=acme` で選択します。ACME のアカウント鍵、チャレンジトークン、証明書キャッシュは `persistent_storage` の `acme/` 名前空間に保存されます
- Sites はルーティング用の設定です。Site はホスト単位のフォールバックルートとアップストリームを生成するため、`default_upstream` は必須です
- TLS binding は Host/SNI 名に対する証明書設定です。Sites、Proxy Rules、Runtime Apps など、どのルートで転送しているホストにも紐づけられます
- TLS 管理の ACME は DNS ホスト名のみ対応します。IP アドレス証明書はこの経路では扱いません。IP endpoint が避けられない場合は、DNS 名を用意するか、手動管理の証明書を使用してください
- ACME HTTP-01 を使用するため、ポート 80 を Gateway の HTTP リスナーへ到達させてください。Let's Encrypt の `staging` ／ `production` は TLS 画面で選択します
- HTTP-01 チャレンジでは、公開 HTTP リスナーとリダイレクト用リスナーのどちらも、`Host` からポート番号と末尾のドットを除き、大文字と小文字を区別せずに TLS binding のホスト名と照合します
- 直接公開するホストで `:443` を追加する場合は、`server.public_listeners` 行を使うと、既存の初期設定用ポートを残したまま到達性を確認できます。HTTPS 確認後に port 80 から HTTPS へ redirect したい場合は、`http_behavior=redirect` の HTTP listener 行で表現し、legacy の `server.tls.redirect_http` とは併用しません
- `paths.site_config_file` の既定は `conf/sites.json` です。DB を正とするランタイムでは、これは空 DB 向けのシード／エクスポートパスであり、稼働中の正となるソースではありません
- `paths.tls_binding_config_file` の既定は `conf/tls-bindings.json` です。DB を正とするランタイムでは、これもシード／エクスポートパスです

### 永続ファイルストレージ

`persistent_storage` は、DB ではなくバイト列として永続化するランタイムアーティファクト（ACME キャッシュなど）の配置先です。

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

- `local` は単一ノード、またはオペレーターが用意した共有マウント向けです
- S3 の設定対象は、プロバイダー名、バケット、リージョン、エンドポイント、プレフィックスなどの非機密情報のみです。MinIO 等の S3 互換エンドポイントでは `force_path_style=true` を使用します
- API キー、シークレットキー、クライアントシークレット、トークン、接続文字列は JSON ／ DB に保存しません。S3 の認証情報は環境変数で渡します。インスタンスプロファイルやタスクロール、マネージド ID、Workload Identity、ADC からの取得には対応していません
- S3 バックエンドは、`AWS_ACCESS_KEY_ID`、`AWS_SECRET_ACCESS_KEY`、任意の `AWS_SESSION_TOKEN`、`AWS_REGION` ／ `AWS_DEFAULT_REGION` をランタイムの env から読み込みます
- Azure Blob Storage ／ Google Cloud Storage は、プロバイダーアダプタが導入されるまでフェイルクローズします。ローカルへ暗黙にフォールバックすることはありません

S3 互換バックエンドの例:

```json
{
  "persistent_storage": {
    "backend": "s3",
    "s3": {
      "bucket": "tukuyomi-runtime",
      "region": "us-east-1",
      "endpoint": "http://minio:9000",
      "prefix": "prod",
      "force_path_style": true
    }
  }
}
```

MinIO 連携テストは通常の回帰テストではスキップされます。実行する場合は、既存のバケットを用意し、`TUKUYOMI_MINIO_S3_ENDPOINT`、`TUKUYOMI_MINIO_S3_BUCKET`、`AWS_ACCESS_KEY_ID`、`AWS_SECRET_ACCESS_KEY` を設定してください。

TLS 証明書の選択は TLS ハンドシェイク時点で完了するため、ルートのホスト／パス判定よりも前に決まります。

### 管理面の基本

- `admin.session_secret` はサーバー側のみで保持します
- CLI ／自動化処理では、ユーザー単位の個人アクセストークンを使用します
- Gateway と Center の管理 UI は、ユーザー名／パスワードでのサインインと、DB ベースのセッションクッキーを使用します
- 同梱の seed にはパスワードがありません。`make setup` は `admin` をランダムなパスワードで作り、1 回だけ表示します。seed ファイルから作った管理者は、Gateway と Center の初回のサインイン時にパスワードを変更し、新しいパスワードでサインインし直します。
  `TUKUYOMI_ADMIN_BOOTSTRAP_*` で作った管理者は、指定したパスワードをそのまま使えます。ただし、1.7.2 以前に作ってからパスワードを一度も変えていない場合は、更新後に 1 回だけ変更が必要です。
  `must_change_password` が有効な間は、セッションの確認、パスワードの変更、サインインに必要な MFA、サインアウトだけができます。
  それ以外の管理 API は、そのユーザーの個人アクセストークンを使った場合も `403` を返します。
  Gateway と Center は、`admin.read_only=true` でも初回のパスワード変更ができます。
- ユーザーの役割は `owner`・`operator`・`viewer` の 3 つで、seed の `role` で決めます。`viewer` にできるのは、管理画面と管理 API での参照、自分のパスワードの変更、自分の 2段階認証の設定、自分の API トークンの失効だけです。それ以外の変更は、トークンを使った場合も `403` になります。`operator` の権限は `owner` と同じです。
- 設定に含まれる秘密の値は、その設定を変更できる人にだけ表示します。`viewer` と、権限が `Read only` のトークンには、Runtime App とスケジュールタスクの環境変数の値・コマンド・引数、PHP の値、パスワードのハッシュ、設定で加えるヘッダーとクエリの値、URL のユーザー情報とクエリ、フィードの URL のパスを `[redacted]` と表示します。これらの設定の ETag は空になります。この権限で書き出した設定をリストアに使うときは、`[redacted]` を実際の値に置き換えてください。Center では、プロキシルール、デバイスから届いた設定、配布のスクリプトとその出力も同じです。配布したアプリのファイルの中身を読むには、変更の権限が要ります。アップストリームの URL のパスは表示するので、トークンを入れないでください。
- パスワードを変更すると、そのユーザーのほかのセッションが終了し、個人アクセストークンもすべて失効します。有効なトークンは 1 人 20 個までです。失効または期限切れから 30 日たったトークンは、そのユーザーが次にトークンを作るときに一覧から消えます。
- `admin_auth_audit` で、サインイン（パスワードだけなら `signed_in`、2 段階認証なら
  `mfa_verified`）、パスワードの変更（`password_changed`）、API トークンの発行と
  失効（`api_token_created`、`api_token_revoked`）を確認できます。
  パスワードの誤りは、10 回連続してロックされたときだけ `password_locked` を記録します。
  1 つのアカウントにつき 15 分に 1 件までです。ロックの原因になった接続元は、すべてログに出ます。
  登録のないユーザー名は記録しません。記録に失敗してもサインインはできます。
  記録は、DB から削除するまで残ります。
- 同じ接続元のアドレス（IPv6 は /64 単位）から、同じユーザー名でパスワードを連続 10 回間違えると、そのアドレスからはそのユーザー名を 15 分間受け付けず、`429` と `Retry-After` を返します。サインインと、サインイン済みのユーザーによるパスワードの確認を合わせて数え、正しいパスワードが通ると 0 に戻ります。ほかのアドレスには影響しません。回数はメモリーに持つため、再起動で消えます。HTTP プロキシの後ろで使う場合は `admin.trust_forwarded_for=true` を設定してください。設定しないと全員がプロキシのアドレスとして数えられ、サインイン画面に届く人なら誰でも、全員に対してユーザー名をロックできてしまいます。
- Center は `admin.read_only=true` のとき、参照以外の管理 API のリクエストをすべて `403`（`read_only: true`）で拒否します。登録の承認と却下、デバイスの失効、登録トークン、ルール・ランタイム・アプリ配布の割り当て、Remote SSH のセッション、アカウントとトークンの変更が対象です。サインインとサインアウト、プロキシルールの検証はできます。
- サインインと MFA の本文は 8 KiB まで読みます。パスワードの確認には argon2id を使い、1 回あたり 64 MiB と CPU コア 1 つの約 0.1 秒を使うため、サインインの確認は同時に 2 件まで動かし、さらに 8 件まで最長 5 秒待たせます。それを超えると `scope=admin_login` の `503` を返します。サインイン済みのユーザーによるパスワードの確認（アカウントとパスワードの変更、API トークンの作成、MFA の設定・無効化・リカバリーコードの再生成）は、同じ値の別の上限で数えます（`scope=admin_password_check`）。拒否のたびに `tukuyomi_admin_password_check_rejected_total` が増え、`[ADMIN][PASSWORD_CHECK][WARN]` の行を 1 分に 1 回までログに出します。サインインが大量に送られている間は、`admin.trusted_cidrs` の内側の operator もサインインできません。既存のセッションと API トークンは使えます。`admin.rate_limit` や前段のプロキシでサインインの量を絞ってください。存在しないユーザーと無効なユーザーも同じパスワードの確認を通るので、応答の時間からユーザー名の有無は分かりません
- operator は各管理 UI の **User > 2段階認証** から、認証アプリの TOTP による 2段階認証を有効化できます。QR コードは `otpauth://` URI からブラウザー内で生成され、外部 MFA サービスとは通信しません。
- リカバリーコードは表示された時点で保存してください。2段階認証の有効化後は、パスワードでのサインインは短時間の MFA チャレンジだけを作成し、認証コードまたは未使用のリカバリーコードが通った後にブラウザーセッションクッキーを発行します。
- 1 つの MFA チャレンジで確認するコードは 5 回までです。超えた場合は、パスワードからサインインし直してください。
  同じユーザーで認証アプリのコードを連続 10 回間違えると、15 分間は認証コードを受け付けず、`429` と `Retry-After` を返します。回数は、複数のチャレンジと、MFA の無効化やリカバリーコードの再生成でのコード確認を合わせて数えます。このとき `admin_auth_audit` に `mfa_locked` を 1 件記録します。
  ロックの間も、未使用のリカバリーコードは使えます。コードが通ると回数は 0 に戻ります。
  これらの上限は DB で数えるため、`admin.rate_limit` の有効・無効にかかわらず働きます。
- このロックは、パスワードを知っている人なら誰でも起こせます。`mfa_locked` が記録されたら、パスワードが第三者に知られたものとして変更してください。
- 認証アプリとすべてのリカバリーコードを失った場合は、シェルアクセスで対象ユーザーの MFA だけを無効化できます:
  `WAF_CONFIG_FILE=conf/config.json ./bin/tukuyomi admin-mfa disable --username admin --reason "lost authenticator"`。
  Center の場合は `conf/config.center.json` など、Center 側の bootstrap config を指定してください。
  このコマンドは `admin_auth_audit` へ記録し、パスワードは変更しません。
- `Settings` は `Save config only` で保存されます。リスナー／ランタイム／ストレージ系の変更は再起動が必要です

### ホストネットワークのハードニング（L3／L4 の基本）

`tukuyomi` は L7 ゲートウェイです。上流の DDoS 防御の代替ではありません。

`/etc/sysctl.d/99-tukuyomi-network-hardening.conf`

```conf
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 4096
net.core.somaxconn = 4096

net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0

# 対称ルーティング前提。非対称ルーティングや複数 NIC ／トンネル環境では 2 を検討
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
```

適用:

```bash
sudo sysctl --system
```

## 管理ダッシュボード

管理 UI は Go バイナリから `/tukuyomi-ui` として配信されます。

主な画面:

| パス | 役割 |
| --- | --- |
| `/status` | ランタイムステータス、設定スナップショット、リスナートポロジ |
| `/logs` | WAF ／セキュリティログ閲覧 |
| `/rules` | ランタイムの WAF ルール順、ベースルール編集、CRS 切り替え |
| `/bypass` ／ `/country-block` ／ `/rate-limit` | DB 同期ポリシーの編集 |
| `/ip-reputation` ／ `/bot-defense` ／ `/semantic` | リクエスト時のセキュリティ制御 |
| `/notifications` | 集約アラートの設定 |
| `/cache` | キャッシュルールと内部キャッシュストア |
| `/proxy-rules` | Runtime Apps が所有しない直接アップストリーム／バックエンドプール／ルートの編集と、validate ／ probe ／ dry-run ／ apply ／ rollback |
| `/backends` | 直接指定のアップストリームバックエンドオブジェクト一覧。直接指定された名前付きアップストリームはランタイムでの有効化／ドレイン／無効化／重みオーバーライドに対応し、Runtime App が生成したターゲットは Runtime Apps 側で扱います |
| `/sites` | ホスト名の所有と、必須の default upstream から生成するフォールバックルート |
| `GET /sites/audit` | サイト設定の適用とロールバックを新しい順に取得します。変更者、変更前後の設定（TLS を除く）と ETag、ロールバック元を確認できます。`limit` は 1～100 件で、既定は 20 件です。管理 API でのみ利用できます。 |
| `/tls` | ルーティングから独立した Host/SNI TLS binding、ACME 証明書モード、証明書ファイル |
| `/options` | ランタイムインベントリ、オプションのアーティファクト、GeoIP ／国別 DB 管理 |
| `/runtime-apps` | static ／ `php-fpm` ／ `psgi` アプリケーションのランタイムリスナー、docroot、ランタイム、生成バックエンド管理 |
| `/scheduled-tasks` | cron 形式のコマンドタスクと前回実行ステータス |
| `/settings` | DB `app_config` 編集（再起動が必要な設定を含む） |

UI のサンプルは `docs/images/ui-samples/` にあります。

### 起動

先に `data/conf/config.json` の `admin.session_secret` に 16 文字以上のランダムな文字列を設定してください。リポジトリにはこの値が含まれておらず、設定しないとサーバーは起動しません（`make install` はこの値を自動で生成します）。

```bash
make env-init
make db-migrate
make crs-install
make db-import
make compose-up
```

管理 UI は `http://localhost:${CORAZA_PORT:-9090}/tukuyomi-ui` で開きます。空の DB では、`make db-import` が管理者 `admin` をランダムなパスワードで作り、そのパスワードを 1 回だけ表示します。自分で決める場合は `WAF_ADMIN_PASSWORD=<パスワード> make db-import` のように実行します。

`make crs-install` は、既定のバージョンの OWASP CRS をステージングし、DB `waf_rule_assets` へインポートします。インポートのたびに、UI で編集したルールを含め、すべての WAF ルールアセットが置き換わります。別のバージョンの選び方と、導入済みの環境の更新については、[OWASP CRS の更新](../build/binary-deployment.ja.md#owasp-crs-の更新) を参照してください。

### よく使う Make ターゲット

```bash
make help
make build
make check
make smoke
make smoke-extended
make ci-local
make ci-local-extended
make deployment-smoke
make release-binary-smoke
make http3-public-entry-smoke
make compose-down
```

### 関連ガイド

- バイナリ配備: [../build/binary-deployment.ja.md](../build/binary-deployment.ja.md)
- コンテナ配備: [../build/container-deployment.ja.md](../build/container-deployment.ja.md)
- リクエスト時セキュリティプラグイン: [request_security_plugins.ja.md](request_security_plugins.ja.md)
- 回帰テストマトリクス: [../operations/regression-matrix.ja.md](../operations/regression-matrix.ja.md)
- ベンチマークベースライン: [../operations/benchmark-baseline.ja.md](../operations/benchmark-baseline.ja.md)
- アップストリーム HTTP/2: [../operations/upstream-http2.ja.md](../operations/upstream-http2.ja.md)
- HTTP/3 公開エントリスモークテスト: [../operations/http3-public-entry-smoke.ja.md](../operations/http3-public-entry-smoke.ja.md)
- WAF チューニング: [../operations/waf-tuning.ja.md](../operations/waf-tuning.ja.md)
- 誤検知チューナー API 仕様: [../operations/fp-tuner-api.ja.md](../operations/fp-tuner-api.ja.md)
- PHP ランタイム ／ Runtime Apps: [../operations/php-fpm-vhosts.ja.md](../operations/php-fpm-vhosts.ja.md)
- スケジュールタスク: [../operations/php-scheduled-tasks.ja.md](../operations/php-scheduled-tasks.ja.md)
- DB 運用: [../operations/db-ops.ja.md](../operations/db-ops.ja.md)

## プロキシのルーティングとトランスポート

アップストリームの障害時の応答:

- `error_html_file` と `error_redirect_url` の両方が未設定の場合は、既定の `502 Bad Gateway`
- `error_html_file` 設定時は、HTML を受け付けるクライアントへメンテナンスページを返し、それ以外には平文の `503` を返します
- `error_redirect_url` 設定時は、`GET` ／ `HEAD` をリダイレクトします。それ以外は、HTML を受け付けるクライアントには組み込みの HTML の `503`、それ以外には平文の `503` を返します
- `error_html_file` には、名前が `.html` または `.htm` で終わり（大文字小文字は問いません）、1 MiB 以下の通常のファイルを指定します。シンボリックリンクの場合は、リンク先のファイルも同じ条件を満たす必要があります。tukuyomi はファイルを設定の適用時に読み込みます。条件に合わない設定は、検証・保存・ロールバック・起動時の読み込みで拒否されます。保存済みの設定が条件に合わない場合は、修正するまで tukuyomi は起動しません

HTTP/1・HTTP/2・HTTP/3 のクライアントは、HTTP/1 のアップストリームがボディをすべて読む前にアップロードを拒否した場合も、`413` などの応答をそのまま受け取れます。`response_header_timeout` は、tukuyomi がリクエストを本文まで送り終えてからの待ち時間です。

HTTP/1 のクライアントは、tukuyomi がリクエストの本文を読み終えた後なら、接続を切ってアップストリームへのリクエストや接続待ちを取り消せます。本文がなければ、ヘッダーを読み終えた時点から取り消せます。送信側だけを閉じた場合も同じです。tukuyomi は取り消したリクエストを再試行せず、パッシブヘルスチェックとサーキットブレーカーでアップストリームの障害に数えません。
本文のある HTTP/1 リクエストが待ち行列に入っている間にクライアントが切断しても、処理が始まるか待ち時間の上限に達するまで、待ち行列の枠は空きません。

1.7.3 から、HTTP/1 のクライアントに返す `HEAD` の応答には、アップストリームが返した `Content-Length` が付きます。応答をバッファーする場合も同じで、値が `max_response_buffer_bytes` を超えていても付きます。

`max_response_buffer_bytes` が `0` より大きいと、tukuyomi はアップストリームの応答をこの大きさまでバッファーしてから返します。超える応答（`HEAD` を除く）はアップストリームの障害として扱い、上のとおりに応答します。シードの既定は `0` で、大きな応答（ダウンロードなど）も通ります。レスポンス圧縮を使うには `0` より大きい値が必要です。これはプロキシ全体の設定です。`0` にするとバッファーせずに流し、途中で切れた応答は次の段落のとおりに扱います。

宣言した `Content-Length` より本文が短い、またはチャンク形式の本文が終わりまで届かないアップストリームの応答も、応答をバッファーする構成（`max_response_buffer_bytes` が `0` より大きい）では障害として扱い、上のとおりに応答します。バッファーしない構成では、クライアントへステータスを送った後なので、応答を途中で打ち切ります。HTTP/1 では本文の終わりを送らずに接続を閉じ、HTTP/2 と HTTP/3 ではストリームをリセットします。こうして打ち切った応答と、クライアントが途中で切断した応答は、応答キャッシュに保存しません。

アップストリームへ送る形に組み立てられないリクエストは送信しないため、パッシブヘルスチェックとサーキットブレーカーでアップストリームの障害に数えません。クライアントが送ったメソッド、クエリ、`Host`、トレーラーの名前が原因の場合は `400` を返し、再試行しません。それ以外の場合は上のとおりに応答します。ルートの設定（`host_rewrite`、`request_headers`）と、アップストリームの URL のクエリを確認してください。HTTP/2 のアップストリームでは、`CONNECT` や HTTP/1.1 の `Upgrade` を使うリクエストと、アップストリームが受け付けるヘッダーの合計サイズを超えるリクエストも該当します。

ルーティングモデル:

- `routes[]` は `priority` の昇順で先頭マッチ
- 選択順序:
  1. 明示的な `routes[]`
  2. DB `sites` のドメイン由来で生成されたホストフォールバックルート
  3. `default_route`
- ホストマッチは完全一致と `*.example.com`
- パスマッチは `exact`、`prefix`、`regex`
- `upstreams[]` は Runtime Apps が所有しない、直接指定のバックエンドノードカタログです。各行は静的 `url` か `discovery` のどちらか一方を使用します。暗黙のフォールバックルートとしては使われません
- `backend_pools[]` は名前付きアップストリームメンバーから、ルート単位のバランシングセットを構成します
- `action.backend_pool` はバランシング向けの標準ルートバインディングです
- `action.upstream` は `upstreams[]` に書いた直接指定のアップストリーム名を参照します。サーバー側で生成された Runtime App target はここでは使いません
- `action.canary_upstream` と `action.canary_weight_percent` で、ルートレベルのカナリアを設定できます
- `action.host_rewrite`、`action.path_rewrite.prefix`、`action.query_rewrite` で outbound のリライトを設定します
- `action.request_headers`、`action.response_headers` で上限付きのヘッダー制御を行います
- ルートの `request_headers` で `Accept-Encoding` を設定または削除しても、変わるのはアップストリームへのリクエストだけです。1.7.3 から、Gateway は、クライアントのリクエストの `Accept-Encoding` で応答を圧縮するかどうかを決めます。以前はアップストリームへ送る側の値を使っていたため、ルートで設定すると、圧縮を受け付けないクライアントにも圧縮して返し、ルートで削除すると、圧縮しなくなりました。このヘッダーのためにアップストリームが圧縮した応答は、今までどおり、どのクライアントにもそのまま届きます。
- Gateway は、一部だけの応答（206）を圧縮しません。`Content-Range` は、アップストリームが送った応答のバイト数を指すためです。
- `access.allow_cidrs` と `access.deny_cidrs` で、マッチしたルートを Gateway listener が見ている送信元 IP によって制限できます。拒否 CIDR を先に評価し、許可 CIDR が 1 件でもある場合は一致を必須にします。特定の送信元だけを許可する場合は `access.allow_cidrs` だけを設定し、`access.deny_cidrs` は空にします。`*` は使えません。`X-Forwarded-For` は信頼しません。パスの書き方を変えても、この制限は外れません（「リクエストパスの照合」を参照）。`proxy_route_access_block` イベントの `access_route` は、拒否したルートの名前です
- `response_header_sanitize` は最終的なレスポンスヘッダーの安全性ゲートです
- 構造化エディタは、運用フローを次の順序で表示します
  1. `Upstreams`
  2. `Backend Pools`
  3. `Routes` ／ `Default route`
- `Upstreams` の各行には専用の `Probe` があり、設定済みのアップストリームを 1 件ずつ疎通確認します
- `Runtime Apps` は、実効ランタイムに対してランタイムリスナー用の生成バックエンドを公開します
- `Runtime Apps` は、設定済みアップストリームの URL を書き換えません。設定済みの `primary` は `Proxy Rules > Upstreams` に表示される URL のままです
- `generated_target` はサーバー所有の Runtime App マテリアライズ状態であり、通常はオペレーター入力ではありません
- PHP-FPM ／ PSGI ／静的アプリのリスナー設定は `Runtime Apps`、公開トラフィックのルーティングは `Proxy Rules` で管理します。allowlist された PHP-FPM pool settings と slow request logging も Runtime App 設定で管理します。slowlog path は tukuyomi が生成し、slowlog はほかの runtime log と同様に保護し、必要に応じてローテーションしてください

### プロキシエンジン

DB `app_config` の `proxy.engine.mode` は、スキーマ互換性のために残っている
プロセス全体のプロキシエンジン設定です。現在のビルドで対応するエンジンは
Tukuyomi ネイティブプロキシのみのため、値は `tukuyomi_proxy` 固定で、Settings
からは選択しません。

```json
{
  "proxy": {
    "engine": {
      "mode": "tukuyomi_proxy"
    }
  }
}
```

- `tukuyomi_proxy` は組み込みエンジンで、WAF ／ルーティング選定後に Tukuyomi のレスポンスブリッジを使用します。同一の HTTP パーサー、アップストリームトランスポート、ヘルスチェック、リトライ、TLS、HTTP/2、キャッシュ、ルートのレスポンスヘッダー、1xx 情報レスポンス、トレーラー、ストリーミングフラッシュ挙動、ネイティブ Upgrade ／ WebSocket トンネル、レスポンスサニタイズ経路を保持します
- レガシーな `net_http` ブリッジは削除済みです。`proxy.engine.mode` に `tukuyomi_proxy` 以外を指定すると、設定検証で拒否されます
- HTTP/1.1 と明示的なアップストリーム HTTP/2 モードは、Tukuyomi ネイティブのアップストリームトランスポートを使用します。HTTPS の `force_attempt` は、ALPN で `h2` が選ばれなかった場合のみネイティブ HTTP/1.1 へフォールバックします
- Upgrade ／ WebSocket のハンドシェイクリクエストは `tukuyomi_proxy` 内で処理します。`101 Switching Protocols` 後の WebSocket フレームペイロードはトンネルデータであり、HTTP WAF 検査の入力にはなりません
- ランタイムでの可視化は、`/tukuyomi-api/status` の `proxy_engine_mode` で確認できます

### WAF エンジン

DB `app_config` の `waf.engine.mode` は、プロセス全体の WAF エンジンを表します。
現在のビルドで稼働可能なのは Coraza のみですが、エンジンカタログは明示しており、将来のアダプタを登録できる前提となっています。

```json
{
  "waf": {
    "engine": {
      "mode": "coraza"
    }
  }
}
```

- `coraza` はこのビルドで利用可能な唯一のエンジンです
- `mod_security` は将来用に予約された既知のエンジンモードですが、ModSecurity アダプタが組み込まれていないビルドでは利用できません。設定検証はフェイルクローズで拒否します
- 未知の `waf.engine.mode` は設定検証で拒否されます
- ランタイムでの可視化は、`/tukuyomi-api/status` の `waf_engine_mode` ／ `waf_engine_modes` と `Settings -> Runtime Inventory` で確認できます
- 左ナビゲーションは `Security > Coraza` をエンジン固有として扱い、有効な WAF エンジンが Coraza ではない場合は表示しません。`Security > Request Controls` は Tukuyomi のリクエストポリシーであるため、表示は維持されます
- `Bypass Rules` はリクエスト制御です。ただし `extra_rule` の参照は Coraza 由来で DB マネージドな `.conf` スニペットであるため、有効な WAF エンジンが Coraza ではない場合は利用できません。フルバイパスのエントリは引き続き適用されます

### WAF のリクエストボディ検査

DB `app_config` の `waf.request_body` で、リクエストボディを WAF に渡す方法を設定します。変更は再起動後に反映されます。

```json
{
  "waf": {
    "request_body": {
      "mode": "enforce",
      "inspect_limit_bytes": 16384,
      "oversize_action": "inspect_prefix"
    }
  }
}
```

- `mode`: `enforce`（既定）はボディを検査して遮断します。`detect` は、ボディが原因の遮断をアクション `would_block` の `waf_block_dry_run` イベントとして記録し、リクエストは通します。`off` はボディの中身を検査しません
- 1.7.3 から、`Transfer-Encoding` を見るルールで、HTTP/2 や HTTP/3 の `Content-Length` の無いボディも検出できます。Gateway が WAF にだけ `Transfer-Encoding: chunked` を渡すためです。カスタムルールのほか、GET と HEAD に `Transfer-Encoding` があると拒否する CRS のルール 920171 も対象です。ボディの有無は検査の結果で判断します。ボディを検査しないリクエストでは、先頭の 1 バイトが届くかどうかを確かめ、読んだ分を元に戻してアップストリームに送ります。ただし、`Content-Type` のある `POST`・`PUT`・`PATCH` は、検査が `off` のとき、バイパスエントリで `"request_body": "skip"` を指定したパスのとき、検査対象外の形式のときは、データを待たずにボディがあるものとして扱います。データを送らずに終わった場合も同じです
- 検査する Content-Type は `application/x-www-form-urlencoded`、`multipart/form-data`、JSON（`application/json`、`*+json`、AWS の JSON プロトコルの `application/x-amz-json-1.0`・`-1.1`）、XML（`application/xml`、`text/xml`、`*+xml`）です。判定には最初の `Content-Type` ヘッダーを使います。`application/octet-stream` や `text/plain` などのボディは、検査せずに転送します
- `inspect_limit_bytes`（1024〜1048576、既定 16384）: 読み込んで検査するのは最大でこのバイト数までです。残りのボディはそのまま upstream へ流すため、リクエストごとのメモリー使用量は上限内に収まります。検査の負荷は検査するサイズに比例して増えます。CRS を使う場合、平文で 1 KiB あたりおよそ 4 ms の CPU を使うため、上限を上げるのは 1 リクエストあたりの CPU の増加を許容できる場合に限ってください
- `oversize_action`: `inspect_prefix`（既定）は先頭の `inspect_limit_bytes` だけを検査し、ボディ全体を転送します。`reject` は転送せずに `413` を返します
- multipart のアップロードでは、フィールド名、フィールドの値、ファイル名を検査します。ファイルの中身は CRS の引数ルールの照合対象になりません。上限を超える大きなファイルの後ろに置かれたフィールドは検査されません
- `enforce` では、WAF が解析できないボディ（tukuyomi が上限で切ったものを除く）と、クエリまたはボディの引数が 1000 個を超えるリクエストにも `400` を返します。Coraza は `SecArgumentsLimit` を超えた引数を捨てるためです。1.7.6 から、XML のボディでは、テキストと属性の値を 1 つずつ引数として数えます。`detect` ではドライランのイベントとして記録し、`off` では適用しません
- 1.7.6 から、`enforce` では、ファイルが 100 個を超える multipart のボディと、アプリケーションによって読み方が変わる multipart のボディにも `400` を返します。後者に当たるのは、`filename` が無く `filename*` だけのパート、引用符で囲んだフィールド名の中のバックスラッシュ、引用符の無い `name` や `filename` の中の `{`・`}`・`*`、英数字と `+_-.` 以外の文字を含む引用符の無い boundary です。どちらも、ボディ全体が `inspect_limit_bytes` に収まる場合だけが対象です。上限を上げるには、`tukuyomi.conf` などのベースルールのファイルに `SecUploadFileLimit` や `SecArgumentsLimit` を書きます
- 1.7.6 から、`REQUEST_URI` には、パーセントエンコーディングを 1 回デコードしたパスとクエリが入ります。受け取ったままの値は `REQUEST_URI_RAW` に入ります。`@rx` の `^` と `$` は、値の先頭と末尾だけに合います。更新後は、`REQUEST_URI` でエンコードされた文字列を探すルール、`REQUEST_URI` に `t:urlDecode` を付けたルール、`^` と `$` が改行ごとに合うことを前提にしたルールを確認してください
- ルール ID `1090200`〜`1090299` は、tukuyomi が設定済みのルールアセットの後ろに追加するルール用に予約しています。カスタムルールでは使わないでください
- Center が OpenAPI の仕様書から作るルールは、既定でルール ID `60000`〜`69999` を使います（`policy.rule_id_base`）。詳しくは [OpenAPI 許可ルール](openapi-allow-rules.ja.md) を見てください
- ランタイムでの可視化は、`/tukuyomi-api/status` の `waf_request_body_mode`、`waf_request_body_inspect_limit_bytes`、`waf_request_body_oversize_action` で確認できます。ボディの判定で決まった遮断とドライランのイベントには、`request_body_reason`（`rule`、`oversize`、`parse_error`、`arguments_limit`）が付きます
- プロキシ設定の `buffer_request_body` は最大 64 MiB までバッファーし、それを超えると `413` を返します。256 KiB を超える本文は `data/tmp` の一時ファイルに置きます。一時ファイルは全リクエストの合計で 1 GiB までで、足りないときは `503` を返します。宣言した `Content-Length` より短い、またはチャンク形式の終わりまで届かないクライアントの本文には `400` を返します。`buffer_request_body` を有効にしたルートではアップストリームを呼び出しません。無効のルートでは、アップストリームへの送信をそこで止め、その失敗はパッシブヘルスチェックとサーキットブレーカーでアップストリームの障害に数えず、再試行もしません

### ランタイムでのバックエンド操作

- PSGI のアプリ名、PHP-FPM の `runtime_id`、Supervisor のワーカーの世代名は、ディレクトリ名として使われるため、1 つの名前にする必要があります。
  `.` と `..` は使えず、`/` や `\` も含められません。ディレクトリはそれぞれのルート直下に置く必要があり、シンボリックリンクは使えません。この規則に合わないアプリ名や `runtime_id` が設定に残っていると、Gateway は起動しません。
- デバイス登録でたどるリダイレクトは、スキーム、ホスト、ポートが元の URL と同じものだけです。それ以外のリダイレクトでは登録に失敗します。
  ヘルスチェックも同じリダイレクトをたどり、それ以外のリダイレクトでは、バックエンド自身が返した 3xx の応答で判定します。3xx は正常として扱います。
- 正規化済みの `upstream_runtime` DB ドメインが、直接アップストリーム ／ DNS ディスカバリからマテリアライズされたバックエンドキー単位で、オプトインのランタイムオーバーライドを保持します。`data/conf/upstream-runtime.json` は空 DB 向けのシード／エクスポートパスです
- `Backends` は直接指定のアップストリームバックエンドオブジェクトを一覧表示しつつ、次のランタイム操作の操作盤となります
  - `enabled`
  - `draining`
  - `disabled`
  - 正の `weight_override`
- オーバーライドが無いバックエンドは、DB `proxy_rules` の設定どおりに動作します。`data/conf/proxy.json` はそのシード／インポート／エクスポート素材です
- ランタイム操作の対象は、静的な直接アップストリームと DNS ディスカバリでマテリアライズされたターゲットです
- Runtime App が生成したターゲットは `Runtime Apps` 側で扱い、`Backends` には表示されません
- Runtime App が生成したターゲットは、ランタイム操作の対象外です
- `draining` ／ `disabled` ／ `unhealthy` のバックエンドは、新規ターゲット選定から外されます
- アップストリームから応答の本文が途中までしか届かなかった場合、Gateway はその失敗をヘッダー受信までの失敗とは別に数えます。連続して `passive_failure_threshold` 回に達すると、有効な設定に従ってバックエンドを `unhealthy` にするか、サーキットブレーカーを開きます。本文を最後まで受け取ると連続回数は 0 に戻ります。クライアントの切断、キャンセル、試行ごとのタイムアウトは本文の失敗に数えません。
- `health_check_path` が未設定の場合、パッシブヘルスチェックが `unhealthy` にしたバックエンドは、時間をおいて再び試します。`circuit_breaker_open_sec`（未設定なら 30 秒、上限は 3600 秒。サーキットブレーカーが無効でも使います）が過ぎると、クライアントのリクエストを 1 件ずつ送ります。成功すればバックエンドは戻り、失敗すれば次の待ち時間に入ります。バックエンドがまだ停止していると、そのリクエストは、リトライで別のバックエンドに回らない限りエラーになります
- `proxy_access` ログには、選択されたバックエンドのランタイム状態として次が出力されます
  - `selected_upstream_admin_state`
  - `selected_upstream_health_state`
  - `selected_upstream_effective_selectable`
  - `selected_upstream_effective_weight`
  - `selected_upstream_inflight`
- ブロックされたリクエストには、選択バックエンドのフィールドは出力しません

通常の `http://` ／ `https://` アップストリームへのプロキシでは、自動的に次を付与します。

- `X-Forwarded-For`
- `X-Forwarded-Host`
- `X-Forwarded-Proto`

さらに `emit_upstream_name_request_header=true` を有効にすると、次のヘッダーも付与できます。

- `X-Tukuyomi-Upstream-Name`

これは内部のオブザーバビリティ用ヘッダーです。プロキシは受信側に存在する同名ヘッダーを一度除去し、最終ターゲットが `Proxy Rules > Upstreams` の設定済みの名前付きアップストリーム、またはサイトの `default_upstream` から生成されたターゲット（名前は `site:<サイト名>`）であった場合にのみ付け直します。

これらのランタイム管理ヘッダーは、ルートレベルの `request_headers` から上書きできません。

### 最小アップストリーム例

```json
{
  "upstreams": [
    { "name": "primary", "url": "http://app.internal:8080", "weight": 1, "enabled": true }
  ],
  "load_balancing_strategy": "round_robin",
  "hash_policy": "cookie",
  "hash_key": "session",
  "expose_waf_debug_headers": false
}
```

### 動的 DNS バックエンドディスカバリ

バックエンドアドレスを DNS が管理するコンテナ／Kubernetes 環境では、`upstreams[].discovery` を使用します。Routes ／ Backend Pools は従来どおり、正規のアップストリーム名を参照します。ランタイムは上限付きの間隔で DNS を解決し、解決結果をバックエンドターゲットとしてマテリアライズします。後続のルックアップが失敗した場合は、最後に成功したターゲットセットを保持します。

```json
{
  "upstreams": [
    {
      "name": "app",
      "enabled": true,
      "weight": 1,
      "discovery": {
        "type": "dns",
        "hostname": "app.default.svc.cluster.local",
        "scheme": "http",
        "port": 8080,
        "record_types": ["A", "AAAA"],
        "refresh_interval_sec": 10,
        "timeout_ms": 1000,
        "max_targets": 32
      }
    },
    {
      "name": "api-srv",
      "enabled": true,
      "weight": 1,
      "discovery": {
        "type": "dns_srv",
        "service": "http",
        "proto": "tcp",
        "name": "api.default.svc.cluster.local",
        "scheme": "https",
        "refresh_interval_sec": 10,
        "timeout_ms": 1000,
        "max_targets": 32
      }
    }
  ]
}
```

- `type=dns` は A ／ AAAA レコードを解決します。`hostname`、`scheme`、`port` が必須です
- `type=dns_srv` は `_service._proto.name` を解決し、SRV のポートを使用します
- `scheme` は `http` ／ `https` のみです。`fcgi` ／ `static` はディスカバリ対象外です
- DNS はリクエストごとには解決しません。更新間隔は `refresh_interval_sec` で制御します
- 初回ルックアップが失敗し、直近の成功結果も無い場合、そのアップストリームは選択可能ターゲット 0 となります
- `Backends` とヘルスステータスから、マテリアライズされたターゲットとディスカバリエラーを確認できます

### 最小ルート単位バックエンドプール例

```json
{
  "upstreams": [
    { "name": "localhost1", "url": "http://127.0.0.1:8081", "weight": 1, "enabled": true },
    { "name": "localhost2", "url": "http://127.0.0.1:8082", "weight": 1, "enabled": true },
    { "name": "localhost3", "url": "http://127.0.0.1:9081", "weight": 1, "enabled": true },
    { "name": "localhost4", "url": "http://127.0.0.1:9082", "weight": 1, "enabled": true }
  ],
  "backend_pools": [
    { "name": "site-localhost", "strategy": "round_robin", "members": ["localhost1", "localhost2"] },
    { "name": "site-app", "strategy": "round_robin", "members": ["localhost3", "localhost4"] }
  ],
  "routes": [
    { "name": "site-localhost", "priority": 10, "match": { "hosts": ["localhost"] }, "action": { "backend_pool": "site-localhost" } },
    { "name": "site-app", "priority": 20, "match": { "hosts": ["app"] }, "action": { "backend_pool": "site-app" } }
  ]
}
```

### バックエンドプールのスティッキーセッション

`backend_pools[].sticky_session` は、プロキシが署名付きの affinity クッキーを発行する機能です。
`hash_policy=cookie` が既存のアプリクッキーをハッシュ入力に使うだけなのに対し、`sticky_session` ではロードバランサ用クッキーをプロキシ自身が発行・更新します。

```json
{
  "backend_pools": [
    {
      "name": "site-api",
      "strategy": "round_robin",
      "members": ["api-a", "api-b"],
      "sticky_session": {
        "enabled": true,
        "cookie_name": "tky_lb_site_api",
        "ttl_seconds": 86400,
        "path": "/",
        "secure": true,
        "http_only": true,
        "same_site": "lax"
      }
    }
  ]
}
```

- 有効なスティッキークッキーは、ラウンドロビン、least-conn、ハッシュ選択よりも優先されます
- 無効・期限切れ・改ざん・未知・無効化済み・ドレイン中・unhealthy のスティッキーターゲットは無視されます。ただし、パッシブヘルスチェックが `unhealthy` にしたバックエンドは、待ち時間を過ぎると、そのスティッキークッキーを持つリクエストが、もう一度試す 1 件になることがあります
- クッキー値は署名されており、選択されたターゲットの識別子と有効期限のみを保持します。バックエンド URL は含めません
- 署名鍵はプロセスローカルで、起動時に生成されます。再起動後の古いクッキーは安全に拒否され、次のレスポンスで更新されます
- `same_site=none` を指定する場合は `secure=true` が必須です

```json
{
  "routes": [
    {
      "name": "service-a-prefix",
      "enabled": true,
      "priority": 10,
      "match": {
        "hosts": ["api.example.com"],
        "path": { "type": "prefix", "value": "/servicea/" }
      },
      "action": {
        "upstream": "service-a",
        "host_rewrite": "service-a.internal",
        "path_rewrite": { "prefix": "/service-a/" }
      }
    }
  ]
}
```

### dry-run の例

管理 UI の `User` 画面で、個人アクセストークンを作り、環境変数 `WAF_ADMIN_TOKEN` に入れておきます。権限は既定の `Read only` で足ります。保存する前の設定を `raw` に入れて試すときは、`Read and write` のトークンを使います。次の例は、既定の `:9090` で待ち受けている tukuyomi に送ります。

```bash
curl -sS \
  -H "Authorization: Bearer ${WAF_ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -X POST \
  --data '{"host":"api.example.com","path":"/servicea/users"}' \
  http://127.0.0.1:9090/tukuyomi-api/proxy-rules/dry-run
```

ルート関連ログ:

- `proxy_route`
- `original_host`、`original_path`、`original_query`
- `rewritten_host`、`rewritten_path`、`rewritten_query`
- `selected_route`
- `proxy_route` はルート分類後、WAF と最終ターゲット選定の前に出力されるため、`selected_upstream` ／ `selected_upstream_url` は出力しません
- `proxy_access` および選定後のトランスポートログは、最終ターゲットが確定した後でのみ `selected_upstream` ／ `selected_upstream_url` を出力します。`selected_upstream_url` のユーザー情報とクエリは `[redacted]` にします。以前の版が保存した行も同じです

リクエストフロー:

- リクエストメタデータの解決
- ルート分類とリライト計画
- 国別ブロック ／リクエストセキュリティプラグイン ／レート制限 ／ WAF
- 最終ターゲットの選定
- プロキシトランスポート、または直接の static ／ php-fpm 配信

## 管理 API

スキーマの詳細は [../api/admin-openapi.yaml](../api/admin-openapi.yaml) を参照してください。

主なエンドポイント群:

| グループ | 例 |
| --- | --- |
| ランタイムステータス／メトリクス | `/status`、`/metrics` |
| ログ ／エビデンス | `/logs/read`、`/logs/stats`、`/logs/security-audit*`、`/logs/download` |
| ルール ／ CRS | `/rules*`、`/crs-rule-sets*` |
| ポリシーファイル | `/bypass-rules*`、`/country-block-rules*`、`/rate-limit-rules*`、`/ip-reputation*`、`/notifications*`、`/bot-defense-rules*`、`/semantic-rules*` |
| 誤検知チューナー | `/fp-tuner/propose`、`/fp-tuner/apply`、`/fp-tuner/exclusions` |
| キャッシュ | `/cache-rules*`、`/cache-store*` |
| PHP ／ Runtime Apps ／タスク | `/php-runtimes*`、`/runtime-apps*`、`/scheduled-tasks*` |
| サイト ／プロキシルーティング | `/sites*`、`/proxy-rules*` |
| GeoIP 国別 DB 更新 | `/request-country-mode`、`/request-country-db*`、`/request-country-update*` |

`GET /tukuyomi-api/status` では次を確認できます。

- リスナー ／ランタイムの開示情報
- TLS ／ HTTP3 の状態
- サイトのランタイム状態
- アップストリームの HA ／ランタイム状態
- リクエストセキュリティのカウンタと設定スナップショット

## ポリシーファイルとセキュリティ制御

`hosts` のキーを正規化すると同じホストになるものが 2 つあるポリシーは、エラーになります（`example.com` と `example.com.`、大文字と小文字だけが違うキーなど）。

### WAF バイパス ／特殊ルール

`paths.bypass_file` の既定は `conf/waf-bypass.json` です。

```json
{
  "default": {
    "entries": [
      { "path": "/assets/" },
      { "path": "/about/user.php" }
    ]
  },
  "hosts": {
    "example.com": {
      "entries": [
        { "path": "/search", "extra_rule": "orders-preview.conf" }
      ]
    }
  }
}
```

マネージドな `extra_rule` の本体は DB `waf_rule_assets` に種別 `bypass_extra_rule` として保存し、`Rules` > Advanced > `Bypass snippets` で編集します。WAF ルールアセットをインポートすると置き換わります。`conf/rules` ディレクトリへのフォールバックはありません。起動時のベース WAF ルールセットには含めず、バイパスエントリから論理的な `extra_rule` 名で参照されたときのみロードします。
ホストスコープの優先順序は、完全一致の `host:port`、次にホスト名のみ、最後に `default` です。ホスト固有のスコープは default をマージせず置き換えます。

1.6.0 から、エントリでそのパスのリクエストボディ検査を変更できます。WAF は無効になりません。

```json
{ "path": "/upload/", "request_body": "skip" }
{ "path": "/api/", "request_body_inspect_limit_bytes": 65536 }
```

- `request_body`: `skip` にすると、そのパスではボディを検査しません。省略するか `inherit` にすると、`waf.request_body` の設定に従います
- `request_body_inspect_limit_bytes`: そのパスについて `waf.request_body.inspect_limit_bytes` を上書きします（1024〜1048576）。`skip` とは併用できません
- どちらかを指定したエントリは、ベースルール（`extra_rule` があればそのルール）で WAF を有効のまま使います。`extra_rule` もボディの指定もないエントリだけが完全バイパスです
- 複数のエントリが一致した場合は、ボディの指定を持つ最初のエントリが採用されます。一致した `extra_rule` が完全バイパスより優先される点は変わりません
- 1.6.0 より前のリリースは、これらのフィールドを含むバイパスファイルを拒否します
- エントリがリクエストに適用されるのは、リクエストパスの読み方（「リクエストパスの照合」を参照）がすべてエントリに合うときだけです

### リクエストパスの照合

1.7.3 から、パスを指定するポリシーファイルは、リクエストのパスを 2 通りに読み、エスケープが二重に書かれているときは 3 通り目でも読みます。

- **受信したまま**: `%XX` を 1 回だけデコードし、ほかは変えません。`/a%2Fb` は `/a/b`、`//a` は `//a` のまま、`/a/../b` も `/a/../b` のままです。
- **正規化**: 上に加えて、`\` と `%5C` を `/` として読み、各セグメントの `;parameters` を取り除き、連続する `/` を 1 つにまとめ、`.` と `..` のセグメントを解決します（RFC 3986 section 5.2.4）。`/a/..%2Fb;x=1//c` は `/b/c` です。末尾の `/` は残します。
- **二重エスケープの解決**: エスケープが二重に書かれている（`%252e`）ときだけです。そのエスケープもデコードしたパスの正規化で、パスをもう一度デコードするアプリケーションが読むパスにあたります。`/a/%252e%252e/b` は `/b` です。

前の 2 つの読み方では、エスケープを 1 回だけデコードします。`%252e` はドットではなく、文字列 `%2e` です。

どの読み方が合う必要があるかは、ルールの働きで決まります。

| ルール | リクエストに適用する条件 |
| --- | --- |
| レート制限のルール（`exact`、`prefix`、`regex`） | いずれかの読み方が合う。読み方ごとに、最初に合ったルールを使う。読み方によって合うルールが違うときは、そのすべてで数える |
| ボット防御の対象（`path_prefixes`） | いずれかの読み方が prefix の下にある |
| ボット防御の `path_policies` | 読み方ごとにポリシーを選ぶ。違うポリシーになったときは、設定ごとに厳しい方の値を使う |
| WAF バイパスのエントリ（完全バイパス、`extra_rule`、`request_body`） | すべての読み方が合う |
| セマンティックの `exempt_path_prefixes` | すべての読み方が prefix の下にある |
| ルート（`match.path`）（1.7.5 から） | いずれかの読み方が合う。`priority` の順で、最初に合ったルートを選ぶ |
| ルートの `access`（1.7.5 から） | 読み方ごとに選ばれるルートのすべてが、クライアントを許可する必要がある |
| キャッシュのルール（1.7.5 から） | すべての読み方が同じ `ALLOW` ルールを選ぶときだけ、応答を保存する。いずれかの読み方が `DENY` ルールに合えば保存しない |
| Runtime App のアクセスルール（1.7.5 から） | 読み方ごとに、最初に合ったルールを使う。1 つでも拒否すれば拒否する |

リクエストを制限するルールは、同じパスの別の書き方にも適用されます。除外は、すべての読み方で除外の範囲の中にあるパスにだけ効きます。`/static/a%2Fb` と `/static//a` は、どの読み方でも `/static/` のエントリの下にあるので除外のままで、`/static/..%2Fadmin` は除外されません。

照合の種類の意味は変わりません。`/` で終わるエントリは prefix、それ以外のエントリは 1 つのパスを指します（バイパスのエントリは、リクエスト側の連続した `/` と、末尾の `/` 1 つも許します）。大文字と小文字は区別します。バイパスのエントリは、読み込むときに 1 回だけエスケープされたパスとして読むので、`/a%2Fb/` と `/a/b/` は同じエントリです。1.7.5 より前は、ルートの照合、ルートの `access`、キャッシュのルール、Runtime App のアクセスルールは、受信したままのパスだけを読んでいました。

1.7.5 から、`exact` のレート制限のルール、`exact` の `DENY` のキャッシュルール、`exact` のルートの `access` は、末尾の `/` の有無を区別しません。`/login` のルールは `/login/` にも適用されます。ルートそのものは、これまでどおり、完全に一致するパスでだけ選ばれます。

1.7.5 から、どの読み方でも安全に転送できないパスには、Gateway が `400` を返します。

| `reason` | パス |
| --- | --- |
| `dot_segment` | `.` または `..` のセグメントを含む。エスケープした形（`%2e%2e`）、二重にエスケープした形（`%252e%252e`）、パラメーターが付いた形（`..;x`）も同じ |
| `control_character` | `%00` や `%0a` など、エスケープした制御文字を含む |
| `asterisk_target` | `OPTIONS` 以外のメソッドで、リクエスト先が `*` |
| `route_prefix` | `path_rewrite` を持つルートで、受信したパスの prefix が `/` で区切られていない（prefix が `/a` のときの `/a%2Fb` など） |

判定は WAF が先です。WAF のルールが検知する攻撃は、これまでどおりのステータスと `waf_block` イベントになります。パスを理由に拒否したリクエストは、`reason` を付けて `proxy_request_path_block` として記録し、Status 画面では Route Access に数えます。ブラウザーや一般的な HTTP ライブラリは、ドットセグメントを解決してからリクエストを送ります。

### プロキシの後ろでのクライアントアドレス

`server.forwarded_client_ip` は、公開側のリクエストでレート制限、IP レピュテーション、ボット防御、セマンティック検査、`client_ip` のハッシュポリシー、ログ、国の解決が使うアドレスを決めます。

- 既定は無効です。クライアントのアドレスは接続元、`server.proxy_protocol` を有効にした場合は PROXY protocol の送信元です。クライアントが送った `X-Forwarded-For`、`X-Real-IP`、`X-Country-Code` は使いません。`X-Forwarded-For` と `X-Real-IP` が届いたときは、1 分に 1 回まで警告をログに出します（`X-Country-Code` では出ません）。
- PROXY protocol を送らない HTTP のロードバランサやリバースプロキシの後ろに置く場合は、`enabled: true` にし、プロキシのアドレスを `trusted_cidrs` に並べてください。設定しないと、すべてのクライアントがプロキシのアドレスになります。レート制限を全員で共有し、プロキシがプライベートアドレスの場合は ボット防御の対象からも外れます。
- ヘッダーを読むのは、接続元が `trusted_cidrs` に入るリクエストだけです。`header` で読むヘッダーを 1 つ選びます（`X-Forwarded-For`（既定）か `X-Real-IP`）。もう一方のヘッダーは使いません。`X-Forwarded-For` は右から読み、信頼するアドレスは飛ばして、最初にそれ以外のアドレスが現れたところをクライアントとします。ヘッダーが無いとき、または右から読んでクライアントが見つかる前に IP アドレスでない値に当たったときは、プロキシのアドレスになります。すべて信頼するアドレスなら一番左の値を使います。右の 32 個までを読みます。`X-Real-IP` は 1 行のときだけ読みます。
- 信頼するプロキシは、`X-Forwarded-For` にクライアントのアドレスを書き足すか上書きしてください。`X-Real-IP` を選んだ場合は上書きしてください。クライアントが送ったヘッダーをそのまま通すプロキシでは、クライアントが自分のアドレスを選べてしまいます。
- 国の `header` モードの `X-Country-Code` も、信頼するプロキシからのものだけを使います。プロキシ側でこのヘッダーを設定または上書きしてください。それ以外のリクエストは `UNKNOWN` になります。
- ルートの `access.allow_cidrs` / `access.deny_cidrs` は、引き続き接続元を使います。
- リスナーの設定なので、変更には再起動が必要です。

```json
"forwarded_client_ip": {
  "enabled": true,
  "header": "X-Forwarded-For",
  "trusted_cidrs": ["10.0.0.0/16"]
}
```

### 国別ブロック

`paths.country_block_file` の既定は `conf/country-block.json` です。

- JSON フィールドは `default.blocked_countries` と任意の `hosts.<host>.blocked_countries`
- 値は ISO-3166 alpha-2 の国コードと `UNKNOWN`
- マッチした場合は WAF より前で `403`
- 国の解決は `request_metadata_resolvers` が担当します
- `header` モードは、`server.forwarded_client_ip` で信頼するプロキシから届いた `X-Country-Code` だけを使用します。それ以外のリクエストは `UNKNOWN` になります
- `mmdb` モードは、DB マネージドな国別 MMDB アセットをランタイムへロードして解決します
- ホストスコープの優先順序は、完全一致の `host:port`、次にホスト名のみ、最後に `default`

### レート制限

レート制限、隔離、一時的な IP の遮断、回答待ちのボットチャレンジは、メモリー上の表ごとに 65,536 件まで記録できます。
セマンティック検査とボットの行動の履歴、管理 API のレート制限は 4,096 件までです。
新しいキーを追加するときは、期限切れの記録から削除します。空きがなければ、期限が最も近い記録を削除するため、集計や一時的な遮断が期限より前に終わることがあります。
セッションや JWT のサブジェクトをキーにするレート制限は別の表を使うので、IP アドレスや国ごとの集計を押し出すことはありません。

ボットの行動判定では、1 つの IP アドレスについて、集計期間内のパスと `User-Agent` をそれぞれ 4,096 種類まで数えます。
`path_fanout_threshold` と `ua_churn_threshold` にこれを超える値を指定すると、その条件は成立しません。

`paths.rate_limit_file` の既定は `conf/rate-limit.json` です。

要点:

- JSON 形式で `default_policy` と `rules` を指定します
- `key_by` は `ip`、`country`、`ip_country`、`session`、`ip_session`, `jwt_sub`、`ip_jwt_sub` を指定可能です
- ルールは、リクエストパスの読み方（「リクエストパスの照合」を参照）のいずれかが合えば適用されます
- アダプティブスロットリングで、ボット ／セマンティックリスクを利用できます
- フィードバックにより、持続的な不正使用をボット防御の隔離へ昇格できます

### IP レピュテーション

`paths.ip_reputation_file` の既定は `conf/ip-reputation.json` です。

- ローカルファイルと HTTP ／ HTTPS フィードに対応します
- フィードは 1 件あたり 8 MiB 以下にしてください。Gateway は上限を超えたフィードを丸ごと除き、読み込めたフィードを使います。すべてのフィードの読み込みに失敗したときは、`fail_open` の設定に従ってリクエストを処理します
- 更新時のエラーには、`feed_urls` の先頭を 1 とした番号を表示します。URL と HTTP の応答ボディは表示しません
- インラインの許可リストは、フィード由来のブロックよりも優先されます
- 設定の検証・参照・エクスポートでは、フィードを取得しません。フィードは設定の適用時（保存・起動）に取得し、以後は `refresh_interval_sec` ごとに更新します。新しい設定を適用すると、前の設定の更新は止まります
- リクエスト時セキュリティの順序は `ip_reputation -> bot_defense -> semantic` です

### WebSocket のスコープ

- HTTP の Upgrade ハンドシェイクは、通常のリクエストと同様に検査されます
- アップグレード後のフレームはパススルーで、WAF ／ボディ検査は行いません

### 管理面のハードニング

- `admin.external_mode`: `deny_external`、`api_only_external`、`full_external`
  空文字は `api_only_external` として扱います。
- `admin.trusted_cidrs` で信頼ピアを定義します
- `admin.trust_forwarded_for=true` は、直接ピアが信頼対象である場合のみ有効です。`admin.trusted_cidrs` を信頼するプロキシとして、公開側と同じく `X-Forwarded-For` を右から読みます。`X-Real-IP` は使わないので、プロキシは `X-Forwarded-For` に書き足すか上書きしてください
- 既定では、ループバックとすべてのプライベートアドレスを信頼します。同じプライベートネットワークのほかのホストやコンテナから、管理 UI とそのサインイン画面を開けます。絞るには、運用者が使うアドレスだけを並べ、ループバックは残してください（例: `["127.0.0.1/32", "::1/128", "192.168.10.5/32"]`）
- プライベートアドレスを持つ HTTP プロキシやロードバランサの後ろに置くと、どのリクエストもその信頼されたアドレスから届きます。このままでは、**インターネット上のクライアントからも管理 UI を開けます**。`admin.trust_forwarded_for=true` を設定してクライアントのアドレスで判定し、外部から管理 UI を開くと `403` になることを確かめてください。または、プロキシで管理用のパス（既定は `/tukuyomi-ui` と `/tukuyomi-api`）を転送しないか、`admin.listen_addr` で管理 UI のポートを分け、そのポートを公開しないでください
- `admin.rate_limit` で管理面専用のスロットルを追加できます。バケットは接続元のアドレスだけで分けます（PROXY protocol を有効にした場合はクライアントのアドレス）。同じ HTTP プロキシの後ろのクライアントや、同じアドレスから使う API トークンは、1 つのバケットを共有します。既定では無効で、MFA の試行回数の上限はこの設定に依存しません

### オブザーバビリティ

- `/metrics` は TLS、アップストリーム HA、レート制限、セマンティック、リクエストセキュリティのカウンタを公開します
- WAF ／アクセスイベントは DB を正(SoT)として保持します。セキュリティ監査は別系統のファイル／エビデンスストリームとして残り、ファイルローテーション設定はファイルベースの監査／レガシーログストリームに適用されます
- ログとイベントには、クエリのパラメーターの名前だけを残し、値は `[redacted]` にします（`original_query`、`rewritten_query`、`[WAF] Blocked` の行）。`observability.request_log.query_values=true` にすると値も残します。ルートのクエリ書き換えが加えた値は、この設定でも残しません。WAF のルールが一致した文字列（`matched_value`）は、誤検知の調整に使うため既定で残します。クライアントが送ったパスワードやトークンが入ることがあります。`observability.request_log.matched_values=false` にすると、これも `[redacted]` にします。どちらも **Settings > Observability** で設定でき、再起動の後の新しい記録に効きます。セキュリティ監査には別の設定があります
- 任意の OTLP トレーシングは `observability.tracing` で設定します
- Upgrade の応答を送信すると、サーバーのスパンに `101` を記録します。接続を引き継いだ後に応答を送れなかった場合、スパンにはステータスコードを記録しません。

### 通知

`paths.notification_file` の既定は `conf/notifications.json` です。

- リクエスト単位ではなく、集約された状態遷移を通知します
- `webhook`、`email` に対応します
- Webhook の通知先がリダイレクトを返したとき、たどるのは、元の URL とスキーム、ホスト、ポートがすべて同じ場合だけです。それ以外へのリダイレクトでは、通知に失敗します。
- メールの件名の接頭辞（`subject_prefix`）は 1 行で指定してください。改行があると設定の検証とメールの送信に失敗します。
- `GET /notifications` と管理 UI は、Webhook の URL、ヘッダーの値、SMTP のユーザー名とパスワードを `[redacted]` と表示します。`[redacted]` のまま保存すると、同じ `name` の通知先に保存済みの値を残します。保存済みの値が無ければ保存に失敗し、その項目を示します。
- `/notifications/test` でテスト通知を送信できます
- `/notifications/status` でシンク／ランタイムの状態を確認できます

### ボット防御

`paths.bot_defense_file` の既定は `conf/bot-defense.json` です。

API と管理 UI は `challenge_secret` を `[redacted]` と表示します。`[redacted]` のまま保存すると、保存済みの値を残します。

主な機能:

- 不審な UA に対するチャレンジ
- 振る舞い検知
- ブラウザー／デバイステレメトリのクッキー
- 初回リクエストのヘッダーシグナル
- 直接 HTTPS 向けの TLS フィンガープリントのヒューリスティック
- 連続違反時の隔離
- パス対応のオーバーライド
- 全体／フロー単位の `dry_run`

チャレンジ、シグナルの検査、振る舞いの集計は、`GET` リクエストだけが対象です。隔離は、`quarantine.status_code` のステータスでクライアントを拒否し、すべてのメソッドに効きます。1.7.3 より前は、隔離中のクライアントも、`POST`、`PUT`、`DELETE` など `GET` 以外のリクエストは送れました。`path_prefixes`、`exempt_cidrs`、`dry_run` は、どのメソッドでも同じように隔離を限定します。

`path_prefixes` の対象になるのは、リクエストパスの読み方（「リクエストパスの照合」を参照）のいずれかが prefix の下にあるときです。読み方によって違うパス対応のオーバーライド（`path_policies`）に合うときは、設定ごとに厳しい方の値を使います。

### セマンティックセキュリティ

`paths.semantic_file` の既定は `conf/semantic.json` です。

- 適用ステージは `off | log_only | challenge | block`
- リクエストがスコアリングを省かれるのは、リクエストパスの読み方（「リクエストパスの照合」を参照）がすべて `exempt_path_prefixes` のいずれかの下にあるときだけです
- 時間方向のシグナルを含むリクエストスコアリング
- `semantic_anomaly` ログには `reason_list` と `score_breakdown` が含まれます

### セキュリティ監査ログ

`security_audit` は、リクエスト単位の署名付き監査ログを追加する機能です。

- 判定チェーンの JSON は `paths.security_audit_file`
- 暗号化されたエビデンスのブロブは `paths.security_audit_blob_dir`
- ボディ保持はオプトインかつ上限付き
- 完全性検証は `/logs/security-audit/verify`

### ルール ／ CRS の編集

- `/rules` は Coraza CRS アセットとベース WAF ルールアセットをランタイムの順序で表示します
- `/rules` は有効な DB ベースのベースルールアセットを編集します
- ベース WAF ルールアセットは無効化できます。無効化されたアセットは編集可能なまま、稼働中の WAF ロードセットからは外れます
- `/rules` は、論理的な `rules/crs/rules/*.conf` 名を持つ DB ベースの CRS アセットを切り替えます
- WAF ルールアセットのインポート（`make crs-install`、`make install`）は、編集済みのベースルール、追加したベースルールファイル、バイパススニペットを、ステージングしたファイルで置き換えます
- 保存に成功すると、WAF はホットリロードされます
- リロードに失敗した場合は、自動でロールバックします

## ログとキャッシュ

### ログの取得

```bash
curl -s -H "Authorization: Bearer <your-personal-access-token>" \
     "http://<host>/tukuyomi-api/logs/read?tail=100&country=JP" | jq .
```

### キャッシュ機能

キャッシュルールと内部キャッシュストアの設定は、DB テーブルでバージョン管理されます。
`data/conf/cache-rules.json` は、引き続き空 DB 向けのシード／インポート素材です。
内部キャッシュストア設定は、正規化済みのレコードが無いときに DB の既定値からシードされ、`data/conf/cache-store.json` は明示的に DB を介さないフォールバック実行時のみ意味を持ちます。

例:

```json
{
  "default": {
    "rules": [
      {
        "kind": "ALLOW",
        "match": { "type": "prefix", "value": "/_next/static/chunks/" },
        "methods": ["GET", "HEAD"],
        "ttl": 600,
        "vary": ["Accept-Encoding"]
      },
      {
        "kind": "DENY",
        "match": { "type": "prefix", "value": "/tukuyomi-api/" }
      }
    ]
  },
  "hosts": {
    "admin.example.com": {
      "rules": [
        {
          "kind": "DENY",
          "match": { "type": "prefix", "value": "/" },
          "methods": ["GET", "HEAD"],
          "ttl": 600
        }
      ]
    }
  }
}
```

動作概要:

- ホストごとのキャッシュスコープは default スコープへマージされず、マッチ時には置き換えられます
- マッチしたレスポンスは、内部のファイルベースキャッシュに保存可能です
- Gateway は、ディスクに保存した応答をファイルから順に送ります。送信中にキャッシュを消去しても、その応答は最後まで届きます。
- `memory_enabled` を有効にすると、本文が `memory_max_bytes` 以下の応答を L1 メモリーキャッシュにも保存します。
- 送信後すぐにクライアントが切断しても、本文を `Content-Length` の分だけ送り終え、転送エラーがなければ、キャッシュの対象になります。
- `POST /tukuyomi-api/cache-store/clear` で即時に全削除できます
- キャッシュストア設定の検証では `store_dir` を作成しません。有効な設定を適用するときに Gateway が作成し、作成できなければ設定を拒否します
- 応答キャッシュを使えるのは、ボディの無い `GET` と `HEAD` だけです
- Gateway の管理画面用のクッキーを取り除いた後、`Cookie` または `Authorization` ヘッダーが 1 つでも残っていれば、キャッシュを使いません。`Set-Cookie` を含む応答は保存しません
- アップストリームが `Cache-Control: no-cache` や `max-age=0` を返しても、一致したルールの `ttl` が有効期間になります。`no-store` または `private` があれば保存しません
- 応答のボディがキャッシュの `max_bytes` を超えても、クライアントは最後まで受け取れます。Gateway は上限を超えた時点でコピーをやめ、一時ファイルを削除します
- 1.7.3 から、Gateway が `store_dir` から削除するのは、自分が書いたファイルだけです。16 進数 64 桁で `.json` または `.body` で終わる名前のファイルと、一時ファイルが該当します。以前は、設定の適用時に、キャッシュのエントリとして読めないほかの `.json` ファイルも削除していました
- 1.7.3 から、`max_bytes` には、保存した応答ごとに、キーとヘッダーの大きさと、1 件あたり 4 KiB（2 つのファイルとメモリー上の記録の分）も数えます。`204`、`302`、`404`、`HEAD` の応答のようにボディの無いものも数えます。この大きさより小さい `max_bytes` では何も保存されません。ステータスの `cache_size_bytes` も同じ合計です。アップグレード後の最初の起動で、既存のキャッシュが `max_bytes` を超えていれば、最近使われていないものから削除します
- 1.7.3 から、保存したレスポンスは、アップストリームの `Vary` ヘッダーの条件に合うリクエストにだけ返します。値ごとに保存するには、ルールの `vary` にそのヘッダーを書きます。省略した場合は、キャッシュのキーごとに 1 つだけ保存します
- Gateway が `Vary` にあるリクエストヘッダーの値を変えてアップストリームに送った場合、その応答は保存しません。`X-Forwarded-Proto` と `X-Forwarded-Host` は、スキームとホストがキャッシュのキーに含まれているので、保存の妨げになりません
- 1.7.3 から、`Range` 付きのリクエストはアップストリームへ送ります。HTTP と HTTPS のレスポンスは別々に保存します

確認用ヘッダー:

- `X-Tukuyomi-Cacheable: 1`
- `X-Accel-Expires: <seconds>`
- `X-Tukuyomi-Cache: MISS|HIT`
