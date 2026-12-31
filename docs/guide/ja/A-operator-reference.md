# 付録A　運用リファレンス

本付録は、`data/conf/config.json` と DB `app_config_*` の主要 block、
管理 UI / API、Make ターゲット、Policy file と Security control、Logs と
Cache を **辞書代わりに引ける形** でまとめたものです。本文で「設定 key
を直接引きたい」と感じたとき、ここに戻ってきてください。

## A.1　実行時設定

`.env` は **Docker / 実行差分だけ** に使います。`data/conf/config.json` は
**DB 接続 bootstrap** であり、DB open 後の app / proxy / runtime / policy
挙動は normalized DB table から読みます。

### A.1.1　Docker / ローカル MySQL（任意）

| 変数名 | 例 | 説明 |
|---|---|---|
| `MYSQL_PORT` | `13306` | `mysql` profile 利用時、ローカル MySQL コンテナ `3306` へ割り当てるホスト側ポート |
| `MYSQL_DATABASE` | `tukuyomi` | ローカル MySQL コンテナで初期作成する DB 名 |
| `MYSQL_USER` | `tukuyomi` | ローカル MySQL コンテナで作成するアプリ用ユーザー |
| `MYSQL_PASSWORD` | `tukuyomi` | `MYSQL_USER` のパスワード |
| `MYSQL_ROOT_PASSWORD` | `tukuyomi-root` | root パスワード |
| `MYSQL_TZ` | `UTC` | コンテナのタイムゾーン |

### A.1.2　`data/conf/config.json` / DB `app_config`

`data/conf/config.json` は DB を開く前に必要な `storage.db_driver`、
`storage.db_path`、`storage.db_dsn` を提供します。その他の product-wide
config は bootstrap / import 後、DB `app_config` に保存します。

主要 block:

| Block | 役割 |
|---|---|
| `server` | listener、timeout、backpressure、TLS、HTTP/3、public/admin 分離 |
| `runtime` | `gomaxprocs`、`memory_limit_mb` などの Go runtime 制御 |
| `admin` | UI / API path、session、外部公開方針、trusted CIDR、admin rate limit |
| `paths` | rules、bypass、country、rate、bot、semantic、CRS、sites、tasks、artifact の配置 |
| `proxy` | rollback 履歴と process-wide proxy engine 制御 |
| `crs` | CRS enable flag |
| `storage` | DB-only runtime store（`sqlite` / `mysql` / `pgsql`）、retention、sync interval、log file rotation limit |
| `fp_tuner` | 判断を依頼する AI（OpenAI、Claude、独自の provider）、approval、timeout、audit、Center へのブロックの記録の送信 |
| `request_metadata` | `header` / `mmdb` などの country 解決方法 |
| `observability` | OTLP tracing 設定 |

container 起動で通常必要になる env:

| 変数名 | 例 | 説明 |
|---|---|---|
| `WAF_CONFIG_FILE` | `conf/config.json` | 起動時 config path |
| `WAF_LISTEN_PORT` | `9090` | compose helper / healthcheck 用 port。`server.listen_addr` と合わせる |

### A.1.3　Inbound Timeout Boundary

- public HTTP/1.1 data-plane listener は Tukuyomi native HTTP/1.1 server が
  処理する。admin listener、HTTP redirect listener、HTTP/3 helper は分離した
  control / edge helper のまま。
- `server.read_header_timeout_sec`: request line と header のみ
- `server.read_timeout_sec`: request line + header + body 全体の inbound
  read budget。1.7.3 から、HTTP/3 では header を受け取った後、request
  ごとに body の読み取りにこの上限を適用する
- `server.write_timeout_sec`: response 全体にかかる時間の上限。既定は 0（上限なし）。
  設定すると、時間のかかる download や event stream も打ち切られる
- `server.send_timeout_sec`: client がデータをまったく受け取らない時間の上限
  （既定 60 秒、最大 3600 秒。`0` は既定値）。超えると response を打ち切る。書き込みが
  少しでも進むたびに数え直すので、長い download や event stream は制限しない。対象は
  HTTP/1.1、WebSocket、HTTP/2 と HTTP/3 の stream、管理 listener、Center
- `server.idle_timeout_sec`: keep-alive の request 間 idle 時間の上限
- `server.graceful_shutdown_timeout_sec`: deploy / reload 時に live
  connection を drain する上限。**超過後は force close**
- 停止時には、Gateway が公開側の HTTP/2 接続に GOAWAY を送り、
  制限時間内で処理中のストリームの終了を待つ
- `server.max_header_bytes`: request line と header を合わせた上限（既定
  64 KiB、1 KiB〜16 MiB の範囲に収める）。WAF はこの全体を検査するので、大きくすると
  1 件の request が秒単位の CPU 時間を使える。1.8.0 より前の既定は 1 MiB で、前の版で
  保存した設定にはその値が残るため、設定画面で下げる。HTTP/1 では、request line だけで
  上限を超えると `414`、header まで含めて超えると `431` を返し、connection を
  閉じる。HTTP/2・HTTP/3 では header list の上限として使う
- `server.max_header_count`: public request 1 件の header field 数の上限
  （既定 100、最大 32767。`0` は既定値）。超えた request は、
  `max_concurrent_*` の上限と WAF 検査の前に `431 Request Header Fields Too
  Large` で拒否する。
  拒否のたびに `tukuyomi_proxy_request_header_limit_rejected_total` が増え、
  warning log は 1 分に 1 回まで出る。前段の CDN や proxy が header を多く
  足す構成では上げる。HTTP/2・HTTP/3 のクライアントが分けて送った Cookie は
  1 本と数える。HTTP/1 では request を読みながら数え、shared listener の
  admin path と `/healthz` も対象にして、超えたら plain text の `431` を返して
  connection を閉じる。最初の `Host` と最初の `Transfer-Encoding` の行は
  数えない。HTTP/2・HTTP/3 は decode した後に数える。変更には再起動が必要
- native HTTP/1 server は、リクエストヘッダーの名前が不正な場合、
  `400` を返して接続を閉じる
- native HTTP/1 server は、各リクエストヘッダーの値の前後からスペースと
  タブだけを取り除く。値に単独の CR が含まれていると、`400` を返して接続を閉じる
- `server.max_cookie_bytes`・`server.max_cookie_pairs`: public request 1 件の
  `Cookie` header について、値の合計の大きさ（既定 16384 bytes、最大 16 MiB）
  と cookie の数（`;` で区切った空白だけではない部分、既定 200、最大 32767）
  の上限。`Cookie` の行が複数あれば合計する。`0` は既定値。WAF は cookie の
  名前と値をすべて検査し、Cookie header はほかの header よりバイトあたりの
  負荷がずっと大きいので、どちらかを超えた request は WAF 検査の前に `431`
  で拒否する。WAF を使わない route でも同じ。拒否のたびに
  `tukuyomi_proxy_request_cookie_limit_rejected_total` が増え、超えた設定の
  名前を書いた warning log が 1 分に 1 回まで出る。大きな cookie を使う
  application の場合だけ上げる。変更には再起動が必要
- `Host`（HTTP/2・HTTP/3 では `:authority`）の上限は、ポート番号を含めて
  **261 バイト** で固定。route の `match.hosts` に国際化ドメイン名を書くときは、
  ASCII 以外の文字を含むラベルを `xn--` で始まる形に変換する。
  UTF-8 のままのホスト名や `%` を含む `Host` は受け付けない
  - native HTTP/1 server は全パスで文字と長さを検査する。shared listener の
    admin path と `/healthz` も対象。拒否するときは plain text の
    `400` を返し、接続を閉じる。HTTP/1.0 では引き続き `Host` を省略できる
  - HTTP/2 のライブラリーは、`:authority` に使えない文字を見つけると
    ストリームをリセットする。`tukuyomi_native_http1_parse_errors_total` は、
    HTTP/1 での `Host` の拒否と、HTTP/2 でのスペースやタブなどによる
    リセットを数える。NUL、CR、LF、VT、DEL はライブラリーが `:authority` の
    検査より前に拒否するため、これらによるリセットは数えない。
    このカウンターの対象は、redirect listener を除いて最初に起動した
    public listener だけ
  - HTTP/2 と HTTP/3 では、`:authority` が長さの上限を超えるか `%` を
    含むと、プロキシは JSON で `400` を返す。拒否のたびに
    `tukuyomi_proxy_request_host_rejected_total` が増える。HTTP/3 の
    ライブラリーも HTTP/2 と同じく、`:authority` に使えない文字を
    見つけると、プロキシに届く前にストリームをリセットする。HTTP/2 と
    HTTP/3 では shared listener の admin path と `/healthz` はプロキシでの
    検査の対象外
  - redirect listener は HTTP-01 challenge や redirect の処理に入る前に
    `Host` の文字と長さを検査する。使えない文字があるか、長さが上限を
    超えると `400` を返す。この拒否はログに残らない。拒否を数える
    カウンターもない。`OPTIONS *` には `net/http` がハンドラーを呼び出す前に
    応答するため、この検査は行わない
- `Content-Type` の上限は、プロキシで処理する request 1 件のすべての行の値を
  合計して **4,096 バイト** で固定。超えると JSON で `431` を返し、
  `tukuyomi_proxy_request_content_type_limit_rejected_total` が増える。
  WAF を使わない route も対象。admin path、`/healthz`、redirect、
  ACME が処理する request は対象外
- プロキシは同時処理数の上限と WAF 検査の前に、この 2 つの上限を確かめる。
  警告はそれぞれ 1 分に 1 回まで、接続元のアドレスとともにログに出す。
  ヘッダーの値は記録しない。`Host` の警告が出るのは、HTTP/2 と HTTP/3 の
  request をプロキシが拒否したときだけ。HTTP/1 の解析での拒否や、
  ストリームのリセットでは出ない
- TLS public listener は既定で HTTP/1.1 を advertise します。
  `server.http2.enabled=true` の場合は `h2` と `http/1.1` を advertise します。
  HTTP/3 は **専用 listener** で処理します。

### A.1.4　Overload Backpressure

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

- `max_concurrent_requests`: process-wide cap
- `max_concurrent_proxy_requests`: data-plane cap
- queue は対応する `max_concurrent_* > 0` のときだけ有効
- queue に入った成功応答には次の header が付く
  - `X-Tukuyomi-Overload-Queued: true`
  - `X-Tukuyomi-Overload-Queue-Wait-Ms`
- 拒否時は queue 系理由を含む `503`

### A.1.5　Built-in TLS Termination（任意）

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
    "key_file":  "/etc/tukuyomi/tls/privkey.pem",
    "min_version": "tls1.2",
    "redirect_http": true,
    "http_redirect_addr": ":9080"
  }
}
```

要点:

- `server.tls.enabled=false` が既定
- `server.http2.enabled=true` には built-in TLS が必須。client から Gateway
  への HTTPS ALPN だけを制御します
- `server.http3.enabled=true` には built-in TLS が必須
- HTTP/3 は `server.listen_addr` と同じ numeric port を **UDP** で使う
- legacy の単一 listener 構成では、`server.tls.redirect_http=true` で plain HTTP listener を追加
- HTTPS への redirect では、`Location` の IPv6 アドレスを角括弧で囲み、
  転送先が 443 番ポートのときはポート番号を省略する
- ACME 自動 TLS は TLS binding で選択します。ACME account key /
  challenge token / 証明書 cache は `persistent_storage` の `acme/`
  namespace に保存されます
- Sites はルーティング用の設定で、`default_upstream` が必須です。TLS binding
  は Host/SNI 名に対する証明書設定であり、Sites や Proxy Rules から独立して
  紐づきます
- ACME HTTP-01 のため、port 80 を Gateway の HTTP listener に到達させる
- HTTP-01 challenge では、public HTTP listener と redirect listener のどちらも、
  `Host` からポート番号と末尾のドットを除き、大文字と小文字を区別せずに
  TLS binding のホスト名と照合する
- Let's Encrypt の `staging` / `production` は TLS binding ごとに選びます
- `paths.site_config_file` の既定は `conf/sites.json`。DB-backed runtime
  では空 DB の seed / export path
- `paths.tls_binding_config_file` の既定は `conf/tls-bindings.json`。DB-backed
  runtime ではこれも seed / export path です

### A.1.6　Persistent File Storage

`persistent_storage` は **ACME cache など、DB ではなく byte として永続化
する runtime artifact** の配置先です。

```json
{
  "persistent_storage": {
    "backend": "local",
    "local": { "base_dir": "data/persistent" }
  }
}
```

- `local` は単一 node または operator が用意した共有 mount 向け
- S3 は provider 名 / bucket / region / endpoint / prefix などの **非秘密
  情報のみ** を設定対象にする。MinIO 等の S3-compatible では
  `force_path_style=true`
- API key / secret key / client secret / token / connection string は
  JSON / DB に保存しない
- S3 の認証情報は環境変数で渡す。インスタンスプロファイルやタスクロール、
  managed identity、Workload Identity、ADC からの取得には対応していない
- S3 backend は `AWS_ACCESS_KEY_ID` と `AWS_SECRET_ACCESS_KEY`（どちらも
  必須）、任意の `AWS_SESSION_TOKEN` / `AWS_REGION` / `AWS_DEFAULT_REGION` を
  runtime env から読む。必須の 2 つが無いと起動時に失敗する
- Azure Blob / GCS は provider adapter が入るまで fail-closed。local への
  暗黙 fallback はしない

S3-compatible backend 例:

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

MinIO integration test は通常回帰では skip されます。実行する場合は、
既存 bucket を用意し、`TUKUYOMI_MINIO_S3_ENDPOINT` /
`TUKUYOMI_MINIO_S3_BUCKET` / `AWS_ACCESS_KEY_ID` /
`AWS_SECRET_ACCESS_KEY` を設定します。

### A.1.7　管理面の基本

- `admin.session_secret` は **server-side 専用** で保持
- CLI / automation は user ごとの **personal access token** を使う
- Gateway と Center の管理 UI は username / password login と
  DB-backed session cookie を使う
- 同梱の seed に password は無い。`make setup` は `admin` をランダムな password で
  作り、1 回だけ表示する。seed ファイルから作った管理者は、Gateway と Center の
  どちらでも、初回の sign-in で password を変更し、新しい password で
  sign-in し直す。`TUKUYOMI_ADMIN_BOOTSTRAP_*` で作った管理者は、指定した
  password をそのまま使える。ただし、1.7.2 以前に作ってから password を一度も
  変えていない場合は、更新後に 1 回だけ変更が必要になる
- `must_change_password` が有効な間にできるのは、session の確認、password
  の変更、sign-in に必要な MFA、sign-out だけ。それ以外の管理 API は、
  その user の personal access token を使っても `403` を返す。Gateway と Center は
  `admin.read_only=true` でも、この初回の password 変更はできる
- user の役割は `owner`・`operator`・`viewer` の 3 つで、seed の `role` で決める。
  `viewer` にできるのは、参照、自分の password の変更、自分の 2段階認証の設定、
  自分の API token の失効だけ。それ以外の変更は、token を使っても `403` になる。
  `operator` の権限は `owner` と同じ
- 設定に含まれる秘密の値は、その設定を変更できる人にだけ表示する。`viewer` と、
  権限が `Read only` の token には、Runtime App と scheduled task の環境変数の値・
  command・引数、PHP の値、password の hash、設定で加える header と query の値、URL の
  user 情報と query、feed の URL の path を `[redacted]` と表示する。これらの設定の ETag は
  空になる。この権限で書き出した設定を restore に使うときは、`[redacted]` を実際の値に
  置き換える。Center では、proxy rule、デバイスから届いた設定、配布の script とその出力も
  同じ。配布した app のファイルの中身を読むには、変更の権限が要る。upstream の URL の
  path は表示するので、token を入れない
- password を変更すると、その user のほかの session が終わり、personal access
  token もすべて失効する。有効な token は 1 人 20 個まで。失効または期限切れから
  30 日たった token は、その user が次に token を作るときに一覧から消える
- `admin_auth_audit` で、サインイン（パスワードだけなら `signed_in`、2 段階認証なら
  `mfa_verified`）、パスワードの変更（`password_changed`）、API トークンの発行と
  失効（`api_token_created`、`api_token_revoked`）を確認できます。
  パスワードの誤りは、10 回連続してロックされたときだけ `password_locked` を記録します。
  1 つのアカウントにつき 15 分に 1 件までです。ロックの原因になった接続元は、すべてログに出ます。
  登録のないユーザー名は記録しません。記録に失敗してもサインインはできます。
  記録は、DB から削除するまで残ります。
- 同じ接続元の address（IPv6 は /64 単位）から、同じ user 名で password を連続
  10 回間違えると、その address からはその user 名を 15 分間受け付けず、`429` と
  `Retry-After` を返す。sign-in と、sign-in 済みの user による password の確認を
  合わせて数え、正しい password が通ると 0 に戻る。回数はメモリーに持つ。HTTP
  proxy の後ろで使う場合は `admin.trust_forwarded_for=true` を設定する。設定しないと
  全員が proxy の address として数えられ、sign-in 画面に届く人なら誰でも、全員に
  対して user 名をロックできてしまう
- Center は `admin.read_only=true` のとき、参照以外の管理 API の request を
  すべて `403`（`read_only: true`）で拒否する。enrollment の承認、device の
  失効、rule・runtime・アプリ配布の割り当て、Remote SSH の session などが
  対象。sign-in と sign-out、proxy rules の検証はできる
- sign-in と MFA の body は 8 KiB まで読む。password の確認は argon2id
  （1 回あたり 64 MiB と CPU core 1 つの約 0.1 秒）なので、sign-in の確認は
  同時に 2 件まで、さらに 8 件まで最長 5 秒待たせ、超えると `503`
  （`scope=admin_login`）を返す。sign-in 済みの user による password の確認は、
  同じ値の別の上限で数える（`scope=admin_password_check`）。拒否のたびに
  `tukuyomi_admin_password_check_rejected_total` が増え、log は 1 分に 1 回まで
  出る。sign-in が大量に送られている間は、`admin.trusted_cidrs` の内側の
  operator も sign-in できない。既存の session と API token は使える。
  `admin.rate_limit` や前段の proxy で sign-in の量を絞ること。存在しない user
  と無効な user も同じ password の確認を通る
- operator は各管理 UI の **User > 2段階認証** から、認証アプリの TOTP
  による 2段階認証を有効化できる。QR コードは `otpauth://` URI から
  ブラウザー内で生成され、外部 MFA サービスとは通信しない
- 2段階認証の有効化時または再生成時に表示されるリカバリーコードは、
  その場で保存する。有効化後は password login だけでは短時間の
  MFA challenge までしか発行せず、認証コードまたは未使用のリカバリーコードが
  通った後にブラウザーセッションクッキーを発行する
- 1 つの MFA challenge で確認するコードは 5 回まで。超えたら password
  login からやり直す。同じ user で認証アプリのコードを連続 10 回間違えると、
  15 分間は認証コードを受け付けず、`429` と `Retry-After` を返す。回数は、
  複数の challenge と、MFA の無効化やリカバリーコードの再生成でのコード確認を
  合わせて数える。このとき `admin_auth_audit` に `mfa_locked` を 1 件記録する。
  ロックの間も未使用のリカバリーコードは使え、コードが通ると回数は 0 に戻る。
  上限は DB で数えるため、`admin.rate_limit` の有効・無効にかかわらず働く
- このロックは、パスワードを知っている人なら誰でも起こせる。`mfa_locked` が
  記録されたら、パスワードが第三者に知られたものとして変更する
- 認証アプリとすべてのリカバリーコードを失った場合は、シェルアクセスで
  対象ユーザーの MFA だけを無効化できる:
  `WAF_CONFIG_FILE=conf/config.json ./bin/tukuyomi admin-mfa disable --username admin --reason "lost authenticator"`。
  Center の場合は、`WAF_CONFIG_FILE` に `conf/config.center.json` など
  Center 側の bootstrap config を指定する。このコマンドは
  `admin_auth_audit` へ記録し、パスワードは変更しない
- `Settings` は `Save config only`。listener / runtime / storage 系は
  **restart が必要**

### A.1.8　Host Network Hardening（L3/L4 基本）

`tukuyomi` は L7 gateway であり、**上流 DDoS 防御の代替ではありません**。
最低限の host hardening として、次の sysctl を当てておきます。

`/etc/sysctl.d/99-tukuyomi-network-hardening.conf`:

```conf
net.ipv4.tcp_syncookies = 1
net.ipv4.tcp_max_syn_backlog = 4096
net.core.somaxconn = 4096

net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0

# 対称ルーティング前提。非対称ルーティングや複数 NIC / トンネル環境では 2 を検討
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
```

適用:

```bash
sudo sysctl --system
```

## A.2　管理ダッシュボード

管理 UI は Go binary から **`/tukuyomi-ui`** として配信されます。主な画面は
次のとおりです。

| Path | 役割 |
|---|---|
| `/status` | runtime status / config snapshot / listener topology |
| `/logs` | WAF / security log 閲覧 |
| `/rules` | runtime WAF rule 順序 / base rule 編集 / CRS toggle |
| `/bypass` / `/country-block` / `/rate-limit` | DB-synced policy 編集 |
| `/ip-reputation` / `/bot-defense` / `/semantic` | request-time security 制御 |
| `/notifications` | aggregate alerting 設定 |
| `/cache` | cache rules と internal cache store |
| `/proxy-rules` | Runtime Apps が所有しない direct upstream / backend pool / route 編集と validate / probe / dry-run / apply / rollback |
| `/backends` | direct upstream backend object の一覧。direct named upstream は runtime enable / drain / disable / weight override に対応。Runtime App generated target は Runtime Apps 側 |
| `/sites` | site ownership と、必須の default upstream から生成する fallback route |
| `GET /sites/audit` | サイト設定の適用とロールバックを新しい順に取得します。変更者、変更前後の設定（TLS を除く）と ETag、ロールバック元を確認できます。`limit` は 1～100 件で、既定は 20 件です。管理 API でのみ利用できます。 |
| `/tls` | ルーティングから独立した Host/SNI TLS binding、ACME mode、証明書ファイル |
| `/options` | runtime inventory / optional artifact / GeoIP / Country DB 管理 |
| `/runtime-apps` | static / `php-fpm` / `psgi` の runtime listener / docroot / runtime / generated backend 管理 |
| `/scheduled-tasks` | cron-style command task と last-run status |
| `/settings` | DB `app_config` 編集（restart-required 設定） |

### A.2.1　起動

先に `data/conf/config.json` の `admin.session_secret` に 16 文字以上の乱数を
設定する。リポジトリにはこの値が無く、無いままだと server は
起動しない（`make install` はこの値を自動で生成する）。

```bash
make env-init
make db-migrate
make crs-install
make db-import
make compose-up
```

管理 UI は `http://localhost:${CORAZA_PORT:-9090}/tukuyomi-ui` で開きます。空の DB では、`make db-import` が管理者 `admin` をランダムな password で作り、1 回だけ表示します。自分で決める場合は `WAF_ADMIN_PASSWORD=<password> make db-import` のように実行します。

`make crs-install` は、既定のバージョンの OWASP CRS を stage し、DB `waf_rule_assets` へ import します。import のたびに、UI で編集した rule を含め、すべての WAF rule asset が置き換わります。別のバージョンの選び方と、すでに使っている環境の更新は第13章 13.8 節を参照してください。

### A.2.2　よく使う Make ターゲット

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

## A.3　Proxy Routing と Transport（リファレンス）

upstream failure 時の応答は次の 3 通りです。

- `error_html_file` と `error_redirect_url` の両方が未設定: 既定の
  `502 Bad Gateway`
- `error_html_file` 設定時: HTML client にメンテナンスページ、その他は
  plain text `503`
- `error_redirect_url` 設定時: `GET` / `HEAD` を redirect、その他は、HTML を
  受け付ける client には組み込みの HTML の `503`、それ以外には plain text の
  `503`

`error_html_file` には、名前が `.html` または `.htm` で終わり（大文字小文字は
問わない）、1 MiB 以下の通常のファイルを指定する。symbolic link の場合は、
リンク先が同じ条件を満たす必要がある。Gateway は設定の適用時にファイルを読む。
検証・保存・ロールバック・起動時の読み込みでは、この条件に合わない設定を拒否する。
保存済みの設定が条件に合わない場合、Gateway は起動しない。

client は、HTTP/1 の upstream が body をすべて読む前にアップロードを
拒否した場合も、`413` などの応答をそのまま受け取れる。
`response_header_timeout` は、request を body まで送り終えてからの待ち時間。

Gateway が request を読み終えた後に HTTP/1 の client が接続を切ると、
Gateway は upstream への request や接続待ちを取り消す。送信側だけを閉じた
場合も切断として扱う。retry は行わず、passive health と circuit breaker で
upstream の failure に数えない。

1.7.3 から、HTTP/1 の client に返す `HEAD` の response には、upstream が返した
`Content-Length` が付く。response を buffer する場合も同じで、値が
`max_response_buffer_bytes` を超えていても付く。

`max_response_buffer_bytes` が `0` より大きいと、Gateway は upstream の
response をこの大きさまで buffer してから返す。超える response（`HEAD` を
除く）は upstream の failure として扱い、上のとおりに応答する。seed の既定は `0` で、大きな response
（download など）も通る。response compression を使うには `0` より大きい値が必要
（proxy 全体の設定）。`0` にすると
buffer せずに流し、途中で切れた response の扱いは次の段落のとおりになる。

buffer する upstream の response（`max_response_buffer_bytes` が `0` より
大きい）で、宣言した `Content-Length` より body が短い、または chunked body
が終わりまで届かないものは failure として扱う。buffer しない response は
途中で打ち切り（HTTP/1 は connection を閉じ、HTTP/2・HTTP/3 は stream を
reset）、client が途中で切断した response と同じく cache に保存しない。

upstream へ送る形に組み立てられない request は送信せず、passive health と
circuit breaker で upstream の failure に数えない。client が送った method、
query、`Host`、trailer の名前が原因なら `400` を返し、retry しない。それ以外は
上の 3 通りで応答するので、route と upstream の設定を確認する。

routing model:

- `routes[]` は `priority` 昇順で **first-match**
- 選択順:
  1. explicit `routes[]`
  2. DB `sites` domain 由来の generated host fallback route
  3. `default_route`
- host match: exact と `*.example.com`
- path match: `exact` / `prefix` / `regex`
- `upstreams[]`: Runtime Apps が所有しない direct backend node catalog。
  各行は static `url` か `discovery` のどちらか。暗黙のフォールバックルート
  としては使われません。
- `backend_pools[]`: named upstream member から route 単位の balancing set
- `action.backend_pool`: balancing 標準の route binding
- `action.upstream`: `upstreams[]` に書いた direct upstream 名。
  server-generated Runtime App target はここでは route target として使いません
- `action.canary_upstream` と `action.canary_weight_percent`: route-level
  canary
- `action.host_rewrite` / `action.path_rewrite.prefix` /
  `action.query_rewrite`: outbound rewrite
- `action.request_headers` / `action.response_headers`: bounded header 制御
- route の `request_headers` で `Accept-Encoding` を設定または削除しても、
  変わるのは upstream への request だけ。1.7.3 から、Gateway は client の
  request の `Accept-Encoding` で response を圧縮するかどうかを決める。
  以前は upstream へ送る側の値を使っていたため、route で設定すると、圧縮を
  受け付けない client にも圧縮して返し、route で削除すると、圧縮しなく
  なっていた。この header のために upstream が圧縮した response は、今まで
  どおり、どの client にもそのまま届く。
- Gateway は、一部だけの response（206）を圧縮しない。`Content-Range` は、
  upstream が送った response の byte 数を指すため。
- `response_header_sanitize`: 最終 response-header safety gate
- structured editor は次の順で workflow を見せる
  1. `Upstreams`
  2. `Backend Pools`
  3. `Routes` / `Default route`
- `Upstreams` の各行に専用の `Probe`
- `Runtime Apps` は generated backend を effective runtime に公開
- `Runtime Apps` は configured upstream URL を書き換えない

### A.3.1　Proxy Engine

```json
{ "proxy": { "engine": { "mode": "tukuyomi_proxy" } } }
```

- 対応 engine は **`tukuyomi_proxy` のみ**。restart-required
- `tukuyomi_proxy` は WAF / routing 後に Tukuyomi の response bridge を使う
- legacy `net_http` bridge は削除済み。`tukuyomi_proxy` 以外は config
  validation で拒否
- HTTP/1.1 と明示的な upstream HTTP/2 mode は Tukuyomi native upstream
  transport を使う。HTTPS `force_attempt` は ALPN で `h2` が選ばれない
  場合だけ native HTTP/1.1 へ fallback
- Upgrade / WebSocket handshake は `tukuyomi_proxy` 内で処理
- runtime visibility: `/tukuyomi-api/status` の `proxy_engine_mode`

### A.3.2　WAF Engine

```json
{ "waf": { "engine": { "mode": "coraza" } } }
```

- 現 build で稼働可能なのは **`coraza` のみ**
- `mod_security` は将来用の既知 mode。adapter 未 compile では fail-closed
- 未知 mode は config validation で拒否
- runtime visibility: `/tukuyomi-api/status` の `waf_engine_mode` /
  `waf_engine_modes` と `Settings → Runtime Inventory`
- 左 navigation の `Security > Coraza` は engine-specific として、active WAF
  engine が Coraza でなければ隠す。`Security > Request Controls` は
  Tukuyomi request policy なので表示維持

request body の検査（1.6.0 から。再起動後に反映）:

```json
{ "waf": { "request_body": { "mode": "enforce", "inspect_limit_bytes": 16384, "oversize_action": "inspect_prefix" } } }
```

- `mode`: `enforce`（既定）は検査して遮断、`detect` は body が原因の遮断を
  止めずに `waf_block_dry_run` として記録、`off` は body の中身を検査しない
- 1.7.3 から、HTTP/2 や HTTP/3 の body に `Content-Length` が無いときは
  WAF にだけ `Transfer-Encoding: chunked` を渡す。body の有無は検査の結果で
  判断し、検査しない request では先頭の 1 バイトが届くかどうかで確かめる。
  ただし、`Content-Type` のある `POST`・`PUT`・`PATCH` は、検査が `off` の
  とき、bypass entry の `"request_body": "skip"` で path の検査を止めている
  とき、検査対象外の形式のときは、データを待たずに body があるものとして扱う
- form、multipart、JSON、XML の body を `inspect_limit_bytes`（1 KiB〜
  1 MiB）まで検査し、残りはそのまま流す。`oversize_action: reject` なら
  代わりに `413` を返す
- `enforce` では、解析できない body と 1000 個を超える引数にも `400` を返す。
  1.7.6 からは、XML の body のテキストと属性の値も 1 つずつ引数として数える。
  `inspect_limit_bytes` に収まる multipart の body では、ファイルが 100 個を
  超える場合と、`filename` が無く `filename*` だけの part のように、
  アプリケーションによって読み方が変わる場合にも `400` を返す。上限を上げる
  には、base rule のファイルに `SecArgumentsLimit` や `SecUploadFileLimit` を
  書く
- rule ID `1090200`〜`1090299` は tukuyomi 用に予約
- Center が OpenAPI の仕様書から作るルールは、既定で rule ID `60000`〜`69999` を使う

### A.3.3　Runtime Backend Operations

- PSGI の app 名、PHP-FPM の `runtime_id`、Supervisor の worker の世代名は、
  directory 名として使われるため、1 つの名前にする。`.` と `..` は使えず、
  `/` や `\` も含められない。directory はそれぞれの root 直下に置く必要が
  あり、symbolic link は使えない。この規則に合わない app 名や `runtime_id` が
  設定に残っていると、Gateway は起動しない
- device enrollment でたどる redirect は、scheme、host、port が元の URL と
  同じものだけ。それ以外の redirect では enrollment に失敗する。health
  check も同じ redirect をたどり、それ以外の redirect では、backend 自身が
  返した 3xx の response で判定する。3xx は正常として扱う
- normalized `upstream_runtime` DB domain が direct upstream / DNS discovery
  から materialize された backend key ごとの **opt-in runtime override** を
  保持する。`data/conf/upstream-runtime.json` は空 DB の seed / export
- `Backends` は direct upstream backend object 一覧と次の runtime 操作:
  - `enabled`
  - `draining`
  - `disabled`
  - 正の `weight_override`
- override が無い backend は DB `proxy_rules` の設定どおりに動く
- runtime 操作対象は static direct upstream と DNS discovery で materialize
  された target
- Runtime App generated target は `Runtime Apps` 側で扱い、`Backends` には
  表示しない
- Runtime App generated target は runtime 操作対象外
- `draining` / `disabled` / `unhealthy` backend は新規 target selection
  から外れる
- `health_check_path` が未設定の場合、passive health が `unhealthy` にした
  backend は、待ち時間の後に 1 request で再び試す（5.3.1 節を参照）
- `proxy_access` log の selected backend 系 field（5.3.1 節を参照）

通常 `http://` / `https://` upstream proxy では次の header を自動付与:

- `X-Forwarded-For`
- `X-Forwarded-Host`
- `X-Forwarded-Proto`

`emit_upstream_name_request_header=true` を有効にすると:

- `X-Tukuyomi-Upstream-Name`

これは internal observability 用 header。proxy は inbound の同名 header
を一度除去し、最終 target が `Proxy Rules > Upstreams` の configured named
upstream、または Sites の `default_upstream` から生成された target（名前は
`site:<site 名>`）のときだけ付け直す。これらの runtime 管理 header は route-level
`request_headers` から override 不可。

### A.3.4　最小 upstream / backend pool 例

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

route-scoped backend pool 最小例（第5章 5.1.4 節と同じ）:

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
    { "name": "site-app",       "strategy": "round_robin", "members": ["localhost3", "localhost4"] }
  ],
  "routes": [
    { "name": "site-localhost", "priority": 10, "match": { "hosts": ["localhost"] }, "action": { "backend_pool": "site-localhost" } },
    { "name": "site-app",       "priority": 20, "match": { "hosts": ["app"] },       "action": { "backend_pool": "site-app" } }
  ]
}
```

### A.3.5　Dynamic DNS Backend Discovery

第5章 5.5 節を参照。`type=dns` は A / AAAA、`type=dns_srv` は SRV。
`refresh_interval_sec` で更新間隔を制御。初回失敗 + last-good なしなら
selectable target が 0、後続失敗時は last-good を保持。

### A.3.6　Backend Pool Sticky Sessions

第5章 5.6 節を参照。`backend_pools[].sticky_session.enabled=true` で
proxy が署名付き Cookie を発行。tampered / expired / unknown / disabled /
draining / unhealthy な sticky target は無視。`same_site=none` には
`secure=true` 必須。

### A.3.7　Dry-run

管理 UI の `User` 画面で personal access token を作り、環境変数
`WAF_ADMIN_TOKEN` に入れておく。権限は既定の `Read only` で足りる。保存する前の
設定を `raw` に入れて試すときは、`Read and write` の token を使う。次の例は、既定の
`:9090` で待ち受けている Gateway に送る。

```bash
curl -sS \
  -H "Authorization: Bearer ${WAF_ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -X POST \
  --data '{"host":"api.example.com","path":"/servicea/users"}' \
  http://127.0.0.1:9090/tukuyomi-api/proxy-rules/dry-run
```

route 関連 log:

- `proxy_route`
- `original_host` / `original_path` / `original_query`
- `rewritten_host` / `rewritten_path` / `rewritten_query`
- `selected_route`

`proxy_route` は route classification 後・WAF / final target selection 前に
emit。`selected_upstream` / `selected_upstream_url` は post-selection log
だけに出る。

request flow:

- request metadata resolution
- route classification と rewrite planning
- country block / request-security plugins / rate limit / WAF
- final target selection
- proxy transport または direct static / php-fpm serving

## A.4　管理 API

schema 詳細は `docs/api/admin-openapi.yaml` を参照してください。主な
endpoint 群:

| Group | 例 |
|---|---|
| runtime status / metrics | `/status`, `/metrics` |
| logs / evidence | `/logs/read`, `/logs/stats`, `/logs/security-audit*`, `/logs/download` |
| rules / CRS | `/rules*`, `/crs-rule-sets*` |
| policy files | `/bypass-rules*`, `/country-block-rules*`, `/rate-limit-rules*`, `/ip-reputation*`, `/notifications*`, `/bot-defense-rules*`, `/semantic-rules*` |
| FP Tuner | `/fp-tuner/propose`, `/fp-tuner/apply`, `/fp-tuner/exclusions` |
| cache | `/cache-rules*`, `/cache-store*` |
| PHP / Runtime Apps / tasks | `/php-runtimes*`, `/runtime-apps*`, `/scheduled-tasks*` |
| sites / proxy routing | `/sites*`, `/proxy-rules*` |
| GeoIP country update | `/request-country-mode`, `/request-country-db*`, `/request-country-update*` |

`GET /tukuyomi-api/status` で確認できるもの:

- listener / runtime disclosure
- TLS / HTTP/3 state
- site runtime state
- upstream HA / runtime state
- request-security counters と config snapshot

## A.5　Policy Files と Security Controls

`hosts` の下に、正規化すると同じ host になる key が 2 つある policy は、
エラーになる（`example.com` と `example.com.`、大文字と小文字だけが違う
key など）。

### A.5.1　WAF Bypass / Special Rule

`paths.bypass_file` の既定は `conf/waf-bypass.json`。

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

- managed な `extra_rule` body は **DB `waf_rule_assets`** に種別
  `bypass_extra_rule` として保存し、`Rules > Advanced > Bypass snippets` で
  編集。WAF rule asset を import すると置き換わる
- `conf/rules` filesystem fallback は **無し**
- 起動時の base WAF rule set には混ぜず、bypass entry から logical
  `extra_rule` 名で参照されたときだけ load
- host scope の優先順は exact `host:port` → bare `host` → `default`。
  host-specific scope は default を merge **せず置き換え**
- 1.6.0 から、`"request_body": "skip"` でその path の body 検査を止め、
  `"request_body_inspect_limit_bytes"` で検査の上限を上書きできる
  （1 KiB〜1 MiB、`skip` とは併用不可）。これらを指定した entry では WAF は
  有効のまま。`extra_rule` も body の指定もない entry だけが完全 bypass
- entry が request に適用されるのは、request path の読み方
  （A.5.14）がすべて entry に合うときだけ

### A.5.2　Country Block

`paths.country_block_file` の既定は `conf/country-block.json`。

- JSON field は `default.blocked_countries` と optional
  `hosts.<host>.blocked_countries`
- 値は ISO-3166 alpha-2 country code と `UNKNOWN`
- match すると WAF 前に `403`
- country 解決は `request_metadata_resolvers` 担当
- `header` mode: `X-Country-Code`。`server.forwarded_client_ip` で
  信頼する proxy から届いたものだけを使い（A.5.13）、それ以外は `UNKNOWN`
- `mmdb` mode: DB-managed な country MMDB asset を runtime に load して解決
- host scope 優先順は exact `host:port` → bare `host` → `default`

### A.5.3　Rate Limit

rate limit、quarantine、一時的な IP の block、回答待ちの bot challenge が
メモリー上に持つ状態は、表ごとに 65,536 件まで。semantic 検査と bot
behavior の request 履歴、管理 API の rate limit は 4,096 件まで。新しい key
を追加するときは、期限切れの entry から先に置き換える。それでも空きが
なければ、期限が最も近い entry を削除するため、集計や一時的な block が期限
より前に終わることがある。session や JWT の subject を key にする rate limit は
別の表を使うので、IP address や国ごとの集計を押し出すことはない。

bot behavior の判定では、1 つの IP address について、集計期間内の path と
`User-Agent` をそれぞれ 4,096 種類まで数える。`path_fanout_threshold` と
`ua_churn_threshold` にこれを超える値を指定すると、その条件は成立しない。

`paths.rate_limit_file` の既定は `conf/rate-limit.json`。

- JSON 形式で `default_policy` と `rules`
- rule は、request path の読み方（A.5.14）のいずれかが合えば
  その request に適用する。読み方ごとに、順に試して最初に合ったものを使う
- `key_by`: `ip` / `country` / `ip_country` / `session` / `ip_session` /
  `jwt_sub` / `ip_jwt_sub`
- adaptive throttling で bot / semantic risk を利用可能
- feedback で sustained abuse を bot-defense quarantine へ昇格可能

### A.5.4　IP Reputation

`paths.ip_reputation_file` の既定は `conf/ip-reputation.json`。

- local file と HTTP / HTTPS feed をサポート
- feed は 1 件あたり **8 MiB** 以下にする。Gateway は上限を超えた feed を
  丸ごと除き、読み込めた feed を使う。すべての feed の読み込みに失敗したときは、
  `fail_open` の設定に従ってリクエストを処理する
- 更新時のエラーには、`feed_urls` の先頭を 1 とした番号を表示する。
  URL と HTTP の応答ボディは表示しない
- inline allowlist が feed 由来 block より優先
- 設定の検証・参照・エクスポートでは feed を取得しない。feed は設定の適用時
  （保存・起動）に取得し、以後は `refresh_interval_sec` ごとに更新する。
  新しい設定を適用すると、前の設定の更新は止まる
- request-time security の順序: **`ip_reputation → bot_defense → semantic`**

### A.5.5　WebSocket Scope

- HTTP upgrade handshake は通常 request と同様に検査
- upgraded frame は **pass-through**。WAF / body inspect は **しない**

### A.5.6　Admin Surface Hardening

- `admin.external_mode`: `deny_external` / `api_only_external` /
  `full_external`
- `admin.trusted_cidrs` で trusted peer を定義
- `admin.trust_forwarded_for=true` は direct peer が trusted のときだけ有効。
  このとき `admin.trusted_cidrs` を信頼する proxy として、A.5.13 と同じく
  `X-Forwarded-For` を右から読む。`X-Real-IP` は使わないので、proxy は
  `X-Forwarded-For` に書き足すか上書きする
- 既定では loopback と **すべての private address** を信頼するため、同じ private
  network のほかの host や container から管理 UI を開ける。絞るには、運用者が使う
  address だけを並べ、loopback は残す（例:
  `["127.0.0.1/32", "::1/128", "192.168.10.5/32"]`）
- private address を持つ HTTP proxy や load balancer の後ろに置くと、どの request も
  その信頼された address から届き、**internet 上の client からも管理 UI を開ける**。
  `admin.trust_forwarded_for=true` を設定し、外部から管理 UI を開くと `403` になる
  ことを確かめる。または、proxy で管理用の path を転送しないか、
  `admin.listen_addr` で管理 UI の port を分けて公開しない
- `admin.rate_limit` で管理面専用 throttle を追加。bucket は接続元の
  アドレスだけで分ける（PROXY protocol 有効時は client のアドレス）。
  同じ HTTP proxy の後ろの client や、同じアドレスから使う API token は
  1 つの bucket を共有する。既定は無効で、MFA の試行回数の上限は
  この設定に依存しない

### A.5.7　Observability

- `/metrics` は TLS / upstream HA / rate limit / semantic / request-security
  counter を expose
- WAF / access event は **DB-backed**。security audit は別の file /
  evidence stream として残り、file rotation 設定は file-backed audit /
  legacy log stream に適用される
- log と event には、query の parameter 名だけを残し、値は `[redacted]` にする
  （`original_query`、`rewritten_query`、`[WAF] Blocked` の行）。
  `observability.request_log.query_values=true` で値も残す。route の query rewrite が
  加えた値は、この設定でも残さない。WAF の rule が一致した
  文字列（`matched_value`）は、誤検知の調整に使うため既定で残す。client が送った
  password や token が入ることがある。`observability.request_log.matched_values=false`
  で、これも `[redacted]` にする。どちらも **Settings > Observability** で設定し、
  再起動の後の新しい記録に効く。security audit には別の設定がある
- `selected_upstream_url` の user 情報と query は `[redacted]` にする。以前の版が保存した
  行も同じ
- optional OTLP tracing は `observability.tracing`
- Upgrade の応答を送信すると、サーバーのスパンに `101` を記録する。
  接続を引き継いだ後に応答を送れなかった場合、スパンにはステータスコードを記録しない

### A.5.8　Notifications

`paths.notification_file` の既定は `conf/notifications.json`。

- per-request ではなく **aggregate state transition** を通知
- `webhook`、`email` をサポート
- Webhook の通知先が redirect を返したとき、たどるのは、元の URL と scheme、
  host、port がすべて同じ場合だけ。それ以外への redirect では通知に失敗する
- メールの件名の接頭辞（`subject_prefix`）は 1 行で指定する。改行があると、
  設定の検証もメールの送信も失敗する
- `GET /notifications` と管理 UI は、Webhook の URL、header の値、SMTP の user 名と
  password を `[redacted]` と表示する。`[redacted]` のまま保存すると、同じ `name` の
  sink に保存済みの値を残す。保存済みの値が無ければ保存に失敗し、その項目を示す
- `/notifications/test` で test 通知
- `/notifications/status` で sink / runtime 状態確認

### A.5.9　Bot Defense

`paths.bot_defense_file` の既定は `conf/bot-defense.json`。

API と管理 UI は `challenge_secret` を `[redacted]` と表示する。`[redacted]` のまま
保存すると、保存済みの値を残す。

主な機能:

- suspicious UA challenge
- behavioral detection
- browser / device telemetry cookie
- first-request header signals
- direct HTTPS 向け TLS fingerprint heuristic
- repeated-strike quarantine
- path-aware override
- global / per-flow `dry_run`

challenge、signal の検査、behavior の集計は、`GET` request だけが対象。
quarantine は、`quarantine.status_code` の status で client を拒否し、すべての
method に効く。1.7.3 より前は、quarantine 中の client も、`POST`、`PUT`、
`DELETE` など `GET` 以外の request は送れた。`path_prefixes`、`exempt_cidrs`、
`dry_run` は、どの method でも同じように quarantine を限定する。

`path_prefixes` の対象になるのは、request path の読み方
（A.5.14）のいずれかが prefix の下にあるときである。読み方によって違う
path-aware override（`path_policies`）に合うときは、設定ごとに厳しい方の
値を使う。

### A.5.10　Semantic Security

`paths.semantic_file` の既定は `conf/semantic.json`。

- enforcement stage: `off` / `log_only` / `challenge` / `block`
- request が scoring を省かれるのは、request path の読み方
  （A.5.14）がすべて `exempt_path_prefixes` のいずれかの下にあるときだけ
- temporal signal を含む request scoring
- `semantic_anomaly` log には `reason_list` と `score_breakdown`

### A.5.11　Security Audit Trail

`security_audit` は **request-level の署名付き audit trail** を追加します。

- decision-chain JSON: `paths.security_audit_file`
- encrypted evidence blob: `paths.security_audit_blob_dir`
- body retention は **opt-in かつ bounded**
- integrity verify: `/logs/security-audit/verify`

### A.5.12　Rules / CRS Editing

- `/rules` は Coraza CRS asset と base WAF rule asset を runtime 順に表示
- active な DB-backed base rule asset を編集
- base WAF rule asset は disable できる。disable された asset は編集可能
  なまま、live WAF load set から外れる
- logical `rules/crs/rules/*.conf` 名の DB-backed CRS asset を toggle
- save 成功時は WAF hot reload。reload failure 時は **auto rollback**

### A.5.13　Client Address Behind Proxies

`server.forwarded_client_ip` は、rate limit、IP reputation、bot defense、
semantic、`client_ip` hash policy、ログ、country 解決が使う client の
アドレスを決める。

- **既定は無効**。client のアドレスは接続元、`server.proxy_protocol` を
  有効にした場合は PROXY protocol の送信元。client が送った
  `X-Forwarded-For`、`X-Real-IP`、`X-Country-Code` は使わない。
  `X-Forwarded-For` と `X-Real-IP` が届いたときは、1 分に 1 回まで警告を
  ログに出す（`X-Country-Code` では出ない）
- PROXY protocol を送らない **HTTP の load balancer の後ろ**では、
  `enabled: true` にして proxy のアドレスを `trusted_cidrs` に並べる。
  設定しないと全 client が proxy のアドレスになり、rate limit を全員で
  共有し、proxy がプライベートアドレスなら bot defense の対象からも外れる
- 読むのは接続元が `trusted_cidrs` に入るものだけで、読むヘッダーは
  `header` で選んだ 1 つ（既定 `X-Forwarded-For`、または `X-Real-IP`）。
  `X-Forwarded-For` は右から読み、信頼するアドレスを飛ばして最初に現れた
  それ以外のアドレスを client とする。ヘッダーが無いとき、または右から読んで
  client が見つかる前に IP でない値に当たったときは proxy のアドレス。すべて信頼する
  アドレスなら一番左の値。右の 32 個までを読む。`X-Real-IP` は 1 行の
  ときだけ読む
- 信頼する proxy は、`X-Forwarded-For` に client のアドレスを書き足すか
  上書きする（`X-Real-IP` を選んだ場合は上書きする）。client が送った
  ヘッダーをそのまま通す proxy では、client が自分のアドレスを選べる
- `X-Country-Code` も信頼する proxy からだけ使うので、proxy 側で設定または
  上書きする
- route の `access.*` の CIDR は引き続き接続元を使う
- listener の設定なので **restart が必要**

### A.5.14　Request Path の照合

1.7.3 から、path を指定する policy file は、request の path を 2 通りに読み、
escape が二重に書かれているときは 3 通り目でも読む。

- **受信したまま**: `%XX` を 1 回だけ decode し、ほかは変えない。`/a%2Fb` は
  `/a/b`、`//a` は `//a` のまま、`/a/../b` も `/a/../b` のまま
- **正規化**: 上に加えて、`\` と `%5C` を `/` として読み、各 segment の
  `;parameters` を取り除き、連続する `/` を 1 つにまとめ、`.` と `..` の
  segment を解決する（RFC 3986 section 5.2.4）。`/a/..%2Fb;x=1//c` は
  `/b/c`。末尾の `/` は残す
- **二重 escape の解決**: escape が二重に書かれている（`%252e`）ときだけ。その escape も
  decode した path の正規化。path を 2 回 decode する application が読む
  path にあたる。`/a/%252e%252e/b` は `/b`

前の 2 つの読み方では escape を 1 回だけ decode する。`%252e` は `.` ではなく
文字列 `%2e`。

どの読み方が合う必要があるかは、rule の働きで決まる。

| rule | request に適用する条件 |
| --- | --- |
| rate limit の rule（`exact`、`prefix`、`regex`） | いずれかの読み方が合う。読み方によって合う rule が違うときは、そのすべてで数える |
| bot defense の対象（`path_prefixes`） | いずれかの読み方が prefix の下にある |
| bot defense の `path_policies` | 読み方ごとに policy を選ぶ。違う policy になったときは、設定ごとに厳しい方の値を使う |
| WAF bypass entry（完全 bypass、`extra_rule`、`request_body`） | すべての読み方が合う |
| semantic の `exempt_path_prefixes` | すべての読み方が prefix の下にある |
| route（`match.path`）（1.7.5 から） | いずれかの読み方が合う。`priority` の順で、最初に合った route を選ぶ |
| route の `access`（1.7.5 から） | 読み方ごとに選ばれる route のすべてが、client を許可する必要がある |
| cache rule（1.7.5 から） | すべての読み方が同じ `ALLOW` rule を選ぶときだけ、response を保存する。いずれかの読み方が `DENY` rule に合えば保存しない |
| Runtime App の access rule（1.7.5 から） | 読み方ごとに、最初に合った rule を使う。1 つでも拒否すれば拒否する |

request を制限する rule は、同じ path の別の書き方にも適用される。除外は、
すべての読み方で除外の範囲の中にある path にだけ効く。`/static/a%2Fb` と
`/static//a` は、どの読み方でも `/static/` の entry の下にあるので除外の
ままで、`/static/..%2Fadmin` は除外されない。

照合の種類の意味は変わらない。`/` で終わる entry は prefix、それ以外の entry は
1 つの path を指す（bypass entry は、request 側の連続した `/` と、
末尾の `/` 1 つも許す）。
大文字と小文字は区別する。bypass entry は、読み込むときに 1 回だけエスケープ
された path として読むので、`/a%2Fb/` と `/a/b/` は同じ entry になる。1.7.5 より
前は、route の照合、route の `access`、cache rule、Runtime App の access rule は、
受信したままの path だけを読んでいた。

1.7.5 から、`exact` の rate limit rule、`exact` の `DENY` の cache rule、`exact` の
route の `access` は、末尾の `/` の有無を区別しない。`/login` の rule は `/login/`
にも適用される。route そのものは、これまでどおり、完全に一致する path でだけ
選ばれる。

1.7.5 から、どの読み方でも安全に転送できない path には、Gateway が `400` を返す。

| `reason` | path |
| --- | --- |
| `dot_segment` | `.` または `..` の segment を含む。escape した形（`%2e%2e`）、二重に escape した形（`%252e%252e`）、parameter が付いた形（`..;x`）も同じ |
| `control_character` | `%00` や `%0a` など、escape した制御文字を含む |
| `asterisk_target` | `OPTIONS` 以外の method で、request target が `*` |
| `route_prefix` | `path_rewrite` を持つ route で、受信した path の prefix が `/` で区切られていない（prefix が `/a` のときの `/a%2Fb` など） |

判定は WAF が先になる。WAF の rule が検知する攻撃は、これまでどおりの status と
`waf_block` event になる。path を理由に拒否した request は、`reason` を付けて
`proxy_request_path_block` として記録し、Status 画面では Route Access に数える。
ブラウザーや一般的な HTTP library は、dot segment を解決してから request を送る。

## A.6　Logs と Cache

### A.6.1　Log Retrieval

```bash
curl -s -H "Authorization: Bearer <your-personal-access-token>" \
     "http://<host>/tukuyomi-api/logs/read?tail=100&country=JP" | jq .
```

### A.6.2　Cache Feature

cache rules と internal cache store 設定は **DB table で version 管理**
されます。`data/conf/cache-rules.json` は空 DB 向けの seed / import
material のままです。internal cache store 設定は normalized row が無い
時に DB default から seed され、`data/conf/cache-store.json` は明示的な
no-DB fallback 実行時だけ意味を持ちます。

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

- host ごとの cache scope は default scope に **merge されず、match 時は
  置き換わる**
- match した response は internal file-backed cache に保存可能
- Gateway はディスクに保存した応答をファイルから順に送る。
  送信中にキャッシュを消去しても、その応答は最後まで届く
- `memory_enabled` を有効にすると、本文が `memory_max_bytes` 以下の応答を
  L1 メモリーキャッシュにも保存する
- 本文を `Content-Length` の分だけ送り終え、転送エラーがなければ、
  直後にクライアントが切断しても応答をキャッシュできる
- `POST /tukuyomi-api/cache-store/clear` で即時全削除
- cache store 設定の検証では `store_dir` を作らない。有効な設定を適用するときに
  Gateway が作成し、作成できなければ設定を拒否する
- cache を使えるのは、body の無い `GET` と `HEAD` だけ
- Gateway の管理画面用の cookie を取り除いた後、`Cookie` または
  `Authorization` header が 1 つでも残っていれば cache を使わない。
  `Set-Cookie` を含む response は保存しない
- upstream が `Cache-Control: no-cache` や `max-age=0` を返しても、一致した
  rule の `ttl` が有効期間になる。`no-store` または `private` があれば保存しない
- response の body が cache の `max_bytes` を超えても、client は最後まで
  受け取れる。Gateway は上限を超えた時点でコピーをやめ、一時ファイルを削除する
- 1.7.3 から、Gateway が `store_dir` から削除するのは、自分が書いたファイル
  だけ。16 進数 64 桁で `.json` または `.body` で終わる名前のファイルと、
  一時ファイルが該当する。以前は、設定の適用時に、cache の entry として読めない
  ほかの `.json` ファイルも削除していた。
- 1.7.3 から、`max_bytes` には、保存した response ごとに、キーと header の
  大きさと、1 件あたり 4 KiB（2 つのファイルとメモリー上の記録の分）も数える。
  `204`、`302`、`404`、`HEAD` の response のように body の無いものも数える。
  この大きさより小さい `max_bytes` では何も保存されない。status の
  `cache_size_bytes` も同じ合計になる。アップグレード後の最初の起動で、
  既存の cache が `max_bytes` を超えていれば、最近使われていないものから削除する
- 1.7.3 から、保存した response は、upstream の `Vary` header の条件に合う
  request にだけ返す。値ごとに保存するには、rule の `vary` にその header を書く。
  省略した場合は cache のキーごとに 1 つだけ保存する
- Gateway が `Vary` にある request header の値を変えて upstream に送った場合、
  その response は保存しない。`X-Forwarded-Proto` と `X-Forwarded-Host` は、
  scheme と host が cache のキーに含まれているので、保存の妨げにならない
- 1.7.3 から、`Range` 付きの request は upstream へ送る。HTTP と HTTPS の
  response は別々に保存する

確認用 header:

- `X-Tukuyomi-Cacheable: 1`
- `X-Accel-Expires: <seconds>`
- `X-Tukuyomi-Cache: MISS|HIT`
