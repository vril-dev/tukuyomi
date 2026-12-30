# 第16章　IoT / Edge デバイス登録

本章では、tukuyomi がオプションとして持っている **IoT / Edge
デバイス登録（device-auth-enrollment）** を扱います。これは、Tukuyomi
Gateway から **Tukuyomi Center へ device identity を登録する** ための
ワークフローで、edge / device 向けの制御が必要な環境向けの
機能です。

## 16.1　この機能を有効にすべき範囲

最初に大事な前置きです。

> **すべての Web / VPS 環境で IoT / Edge mode を有効にする必要は
> ありません。**

通常の Web / VPS 環境は、`IoT / Edge Mode` を **OFF のまま** で
構いません。本章で扱う device authentication / Center 承認は、

- 設置先で初期登録し、Center 側で承認してから使い始める **edge ゲートウェイ**
- 多数の **IoT デバイス** を Center 承認のもとでまとめて管理する **fleet 運用**

といった、環境単位で **device identity を中央で確認したい** ケースの
ための機能です。Web の前段に WAF + reverse proxy として置く一般用途では、
本章の手順は読み飛ばして構いません。

![Center login 画面](../../images/ui-samples/22-center-login.png)

## 16.2　役割

仕組みを動かす登場人物は次の 3 つです。

- **Center**
  - **enrollment token** を発行する
  - pending な device enrollment request を **承認または拒否** する
- **Gateway**
  - **local device identity**、**private key**、**enrollment request** を
    所有する
- **enrollment token**
  - 一時的な登録 secret
  - Gateway は Center へ **一度送信するだけ** で、ローカルには保存しない

`Gateway` が「**自分は誰か（identity）**」を所有し、`Center` が「**この
Gateway を信用するかどうか**」を決める、という分担です。

## 16.3　運用フロー

`Center` 側と `Gateway` 側を行ったり来たりするので、順番を間違えないよう
注意してください。

![Center の Device Approvals 画面](../../images/ui-samples/24-center-device-approvals.png)

1. Center を起動または開く
2. `Device Approvals` を開く
3. **`Create enrollment token`** で enrollment token を作成する
4. **token をすぐ控える**。Center は full token を再表示しない
5. Gateway の `Options` を開く
6. **`IoT / Edge Mode` を有効** にする
7. mode を保存し、**Gateway を再起動** して実行中 process に
   `edge.enabled=true` を読み込ませる
8. `Center Enrollment` に **Center URL** と **enrollment token** を入力する
9. 固定の ID が必要でなければ `Device ID` は **空のまま** にする
10. 複数 key を意図的に管理しない限り `Key ID` は **`default` のまま** に
    する
11. **`Request Center approval`** を実行する
12. Center の `Device Approvals` へ戻る
13. pending device を **承認または拒否** する

承認する前に、承認待ちの一覧を確認してください。**登録済みのデバイスの
公開鍵が置き換わる**場合は、その `Device ID` と警告が表示されます。
Gateway の管理者とフィンガープリントを照合し、予定していた鍵の変更である
ことを確かめてから承認します。

同じデバイスを再登録するときは、登録済みの ID と表記をそろえます。
`Edge-1` と `EDGE-1` のように、表記が異なる ID を MySQL が同じとみなす場合、
Center は承認を拒否して HTTP `409` を返します。別のデバイスには異なる ID を
使ってください。

申請送信後、Gateway の status は Center で承認されるまで **`pending`** に
なります。

### 16.3.1　承認済みになるまで proxy はロックされる

`edge.enabled=true` かつ device approval が必須の場合、**Gateway の public
proxy は local Center status が `approved` のときだけ開きます**。

Gateway 自身がローカル DB に書き込んだ承認状態は、すぐにプロキシに反映されます。
別のプロセスが同じ DB を更新した場合は、反映まで最大 1 秒かかります。
Center への問い合わせ間隔は別に設定します。

具体的には、次のいずれかの状態では proxy の request path は **`503` を返し
ます**。

- `pending`
- `rejected`
- `revoked`
- `product_changed`
- `failed`
- unknown
- identity 未設定

通常の Web / VPS 環境は `IoT / Edge Mode` を OFF のままにするため、
この `503` には **当たりません**。

### 16.3.2　承認後のステータス更新

![Center の Status 画面](../../images/ui-samples/23-center-status.png)

Center でデバイスを承認したあとは、Gateway が Center をポーリングし、
ローカルにキャッシュしているデバイスステータスを更新します。既定の間隔は
30 秒です。すぐ反映したい場合は、Gateway の `Options > Center Enrollment`
に戻り、**`Check Center status`** を実行してください。Gateway は Center へ
**署名付きステータスリクエスト** を送り、ローカルキャッシュを更新します。

このステータス更新経路は、今後の **承認解除** や **product ID / token
切り替え** にも使います。現在の認可状態は **Center が所有** します。
Gateway は更新後のステータスが `approved` 以外であれば、プロキシを
**ロック** します。

### 16.3.3　Center 管理のデバイス画面

登録済みデバイスを管理するには、**`Device Approvals > Registered devices > Manage`** を開きます。
対象デバイスを選択すると、左メニューの `Device Approvals` 配下に、そのデバイス専用の管理画面が表示されます。

![Center の Device Status 画面](../../images/ui-samples/26-center-device-status.png)

`Device Status` では、承認状態、最後のステータス確認時刻、Gateway から報告されたプラットフォーム情報、設定スナップショットの履歴を確認できます。
スナップショット表には、マスク済みの Gateway JSON ペイロードが上限付きで保存され、必要に応じて表示またはダウンロードできます。

Gateway は、スナップショットを送る前に、シークレットを `[redacted]` に置き換えます。対象は、通知の認証情報とヘッダーの値、bot defense の challenge secret、定期タスクと仮想ホストの `env` の値と引数、定期タスクのコマンド、仮想ホストの PHP 設定、アップストリーム URL・フィード URL・各エンドポイント URL の認証情報、認証情報らしい名前のプロキシヘッダーとクエリパラメーター、アプリケーション設定のシークレットです。Gateway が設定を読めなかったときは、スナップショットにエラーを引用せず、定型の文だけを入れます。以前のバージョンの Gateway が送ったスナップショットには、シークレットが平文で残っている可能性があります。更新後に、表からそのスナップショットを削除し、それらのシークレットを変更してください。Center は、デバイスごとに新しいスナップショット 50 件を残し、それより古いものを削除します。`Proxy Rules` 画面で現在のプロキシルールを取り込むと、除かれた値が `[redacted]` と表示されます。検証と割り当ての前に、`[redacted]` を実際の値に置き換えてください。`[redacted]` を含んだままのルールは、Center も Gateway も受け付けません。

この Center スナップショットは、Gateway Status の `Download config` で取得するファイルとは別物です。`Download config` の出力は seed／restore に使う `config-bundle.json` artifact です。一方、Center スナップショットはデバイス identity、revision metadata、domain ごとの `etag`／`raw` を持つ署名付き fleet status payload です。

![Center の Runtime 画面](../../images/ui-samples/27-center-runtime.png)

`Runtime` では、Gateway から報告されたプラットフォームターゲットに対応するランタイム配布物を管理します。Center は、そのターゲット向けに PHP-FPM または PSGI のランタイム配布物をビルドし、圧縮済み artifact として保存したうえで Gateway に割り当てることができます。ビルドのたびに公式ベースイメージの最新版を取得するため、Center のホストからコンテナーレジストリ（既定では Docker Hub）へ接続できる必要があります。
同じプラットフォームターゲット向けの artifact がすでに作成済みであれば、再ビルドせずに既存の artifact を選択して割り当てることもできます。

ランタイムのアーカイブは DB と一緒にバックアップしてください。ファイルが失われたり壊れたりすると、Gateway はそのランタイムをインストールできません。Center は既定で `data/persistent/center/runtime-artifacts/` の下にファイルを保存します。

ファイルを復元するには、保存したときと同じアーカイブを `POST /center-api/runtime-artifacts/import` でもう一度取り込みます。JSON の `artifact_b64` にアーカイブを指定してください。Center はサイズとハッシュを確かめてファイルを復元します。DB にレコードが残っているため、応答の status は `duplicate` です。ビルドし直したアーカイブは、リビジョンが同じでもハッシュが違えば復元には使えません。Center の画面ではアーカイブを取り込めません。Center 自身がビルドしたアーカイブは画面からダウンロードできないため、バックアップから復元してください。

Runtime の変更は、Center UI/API の操作だけでは Gateway に即時反映されません。Center には **pending runtime requests** として登録され、Gateway が署名付きステータスのポーリングで取得したタイミングで処理されます。
Gateway は、受け取った変更要求の artifact metadata とプラットフォームターゲットを検証し、圧縮済み artifact をダウンロードしたうえで、Gateway ローカルの runtime をインストールまたは削除します。pending request は、Gateway が取得する前であれば Center から取り消せます。
runtime の削除は、Center と Gateway の両側で安全確認を行います。Center UI は最新の `Runtime inventory` をもとに危険な削除要求を無効化し、Gateway 側でもローカルの runtime ファイルを削除する直前に、Runtime App からの参照と実行中プロセスの有無を再確認します。

runtime が稼働中のとき、Gateway はインストールのために一度停止し、完了後に起動し直します。停止後にインストールが失敗した場合も runtime を起動し直し、失敗は apply status として報告します。

`Runtime App Deploy` は、`php-fpm`、`psgi`、`daemon` の Runtime Apps へ小さなアプリケーションパッケージを配信する試験的なデバイス画面です。運用者は deployment root（配備ルート）を定義し、ZIP package を Center へアップロードし、package 間の差分を確認してから、1 回限りの deploy または rollback request を作成します。必要に応じて、切り替え前後に Gateway 上でシェルスクリプトを実行できます。ただし、root で動作している Gateway は、スクリプトを含む request を拒否します。各スクリプトは専用のプロセスグループでタイムアウト付き（既定は 60 秒、最大 900 秒）で実行され、タイムアウトになると Gateway は子プロセスを含むグループ全体を停止します。スクリプトが終了した後に Gateway が出力を読む時間は最大 5 秒です。スクリプトが残した子プロセスがステータス更新を止めることはありませんが、常駐サービスの起動にスクリプトは使わないでください。

アプリのパッケージが失われたり壊れたりしたときは、同じデバイスの同じアプリに元の ZIP をもう一度アップロードしてください。Center はリビジョンを変えずにファイルを復元します。ハッシュが異なる ZIP は別のリビジョンになります。

この画面は Center 管理を前提にしています。package 履歴、deployment profile、差分 preview、手動 rollback の選択は Center に残り、Gateway は検証済み request を実行します。baseline adoption（初回採用）は明示的な操作です。デバイスが登録された、または Runtime App を報告しただけで、Center が Gateway のソースを黙って取得することはありません。

Gateway はアプリ単位で 1 つの deployment root を使います。

```text
data/app-deployments/<app-id>/
  releases/<package-revision>/
  current -> releases/<package-revision>
  deploy-state.json
```

複数の論理ルートは、この 1 つの `current` symlink 配下に配置されます。たとえば PHP-FPM package では `public/` を `current/public` に、PSGI package では `app/` と `static/` を `current/app` と `current/static` に割り当てられます。daemon package では `app/` を `current/app` へ割り当てます。Gateway は、対象 Runtime App が期待する Center 管理パスを向いていない場合、deploy と rollback をブロックします。これにより、Center が任意の `document_root` や `app_root` を置き換えることを防ぎます。

Gateway とは別の `run_user` でも、Center から新たに配布したアプリの
リリースディレクトリに入れます。Gateway はこのディレクトリと、Center から
インストールする PHP-FPM、PSGI の各バンドルの最上位ディレクトリに `0755` を
設定します。以前の版で入れなかったリリースも、もう一度配布すると直ります。
上位のディレクトリの権限は変えないので、`run_user` で入れることを確認してください。

baseline adoption または最初の Center 管理 deploy が成功すると、Gateway は対象 Runtime Apps の参照先を書き換えます。PHP-FPM では、`document_root` が元の `data/runtime-sites/<app-id>/...` 配下から、通常は `data/app-deployments/<app-id>/current/public` へ変わります。PSGI では、`app_root` や `document_root` が対応する `current/<runtime-subpath>` へ変わります。daemon app では、`app_root` が `data/app-deployments/<app-id>/current/app` へ変わり、設定済みの `persistent_paths` は `data/app-deployments/<app-id>/persistent/` 配下の安定ディレクトリへ symlink されます。切り替え後の元 `data/runtime-sites/<app-id>/...` ディレクトリは、初回採用時のソースであり、以後の反映先ではありません。以後の変更は Center へ新しい package をアップロードして配備します。ローカル管理へ戻す場合は、Runtime Apps の参照先を意図的にローカルパスへ戻してください。

daemon の `command` には、シンボリックリンクをたどった先も `app_root` 内にある
通常ファイルを指定してください。永続化先など `app_root` の外を指す場合は、
Gateway がリリースの切り替えを中止します。

baseline adoption が読み取る採用元は、Gateway ローカルの相対パス `data/runtime-sites/` 配下だけです。Center 管理へ採用する前に、対象アプリのソースツリーを `data/runtime-sites/<app-id>/` 配下へ配置してください。

`daemon` Runtime App では、Gateway が supervisor log のライフサイクルも管理します。書き込み中のログは `data/daemon-apps/<ログのディレクトリ>/daemon-supervisor.log` です。アプリ名に空白などを含むとディレクトリ名にハッシュが付くので、実際のパスは Gateway の `/runtime-apps` で確認してください。Gateway はログを圧縮済みアーカイブへローテーションします。Center と連携していない Gateway は、そのアーカイブをローカルに保持するだけです。Center に承認済みの Gateway は、署名付きステータスポーリングの中で閉じたアーカイブをアップロードします。Center 側では対象デバイスの `Runtime App Deploy` 画面からダウンロードまたは削除できます。書き込み中のログ本体はアップロードしません。

この機能は Center 側の `TUKUYOMI_CENTER_EXPERIMENTAL_APP_DEPLOY_ENABLED` で保護されています。中核となる Gateway / Center 登録経路を変えずに、運用画面から試験機能だけを外せるようにするためです。

Center の左メニューの `OpenAPI Rules`（デバイスの配下ではありません）では、OpenAPI の仕様書から許可リスト型の WAF ルールを作れます。
Center がルールファイルとリクエストボディ用の JSON Schema を作り、デバイスの今の WAF rule bundle に加えて、`WAF Rules` 画面と同じ WAF rule 要求をキューに入れます。
まず detect で配布してログを確かめ、enforce に切り替えてから配布し直します。
検査の内容、上書き設定、ルール ID の割り当ては `docs/operations/openapi-allow-rules.ja.md` にまとめています。
1.7.0 で生成したルールは、1.7.1 以降の Gateway では宣言したパスに合わず、enforce ではスコープの下が `404` になります。
Center を先に更新し、ルールを生成し直して配布してから Gateway を更新してください（同じ文書の「1.7.0 からの更新」）。
1.7.3〜1.7.5 で生成したルールも、同じ順に更新してください。1.7.6 以降の Gateway では、パスの中のエンコードされたスラッシュとバックスラッシュを拒否しなくなるためです（同じ文書の「1.7.6 への更新」）。

同じデバイスに続けて配布するときは、先の要求が適用されるまで待ってください。
先の要求が待機中の間、次の配布には HTTP `409` が返ります。
ルールセットを削除するときは、先にすべてのデバイスから取り外してください。

1.7.3 以降で生成したルールでは、`requestBody` の無い操作に届いたボディを検出できます。
既定の `policy.undeclared_body: deny` では、enforce で `400` を返します。
ルールを生成し直したら、enforce に切り替える前に detect のログを見て、仕様書に `requestBody` の記載漏れがないか確認してください。

`application/octet-stream` などのアップロードにサイズの上限を適用するには、操作ごとに `body.require_content_length: true` を指定して `Content-Length` を必須にできます。
どちらの検査でも、HTTP/2 や HTTP/3 で `Content-Length` の無いボディを検出するには、1.7.3 以降の Gateway が必要です。

ボディが空であることを明示するには、`Content-Length: 0` を指定します。
HTTP/2 や HTTP/3 の `POST`・`PUT`・`PATCH` で長さが分からず、`Content-Type` があり、WAF がボディを検査しない場合は、空のまま通信が終わっても、どちらの検査でもボディがあるものとして扱います。
検査対象外の形式のほか、検査が `off` の場合や、バイパスエントリで `request_body` を `skip` にしたパスも同じです。

### 16.3.4　署名付きのアップロードと更新の順番

設定スナップショット、ルールの artifact、アプリ配布の baseline、daemon のログアーカイブは、Gateway から Center への大きなアップロードです。1.6.7 から Gateway は、これらに **JSON の本文だけでなくリクエストヘッダーでも署名** します。Center は、**本文を読む前に** デバイスとその承認を確かめられます。Gateway と Center の間にリバースプロキシを置く場合は、`X-Tukuyomi-*` のリクエストヘッダーを変更せずに通してください。`center-protected` のルートは、そのまま通します。

1.6.7 より前の Gateway は、本文にだけ署名します。1.8.0 から、Center は既定でこのアップロードを拒否します。**Center より先に、その Gateway を更新してください**。先に更新できない場合は、すべての Gateway が 1.6.7 以降になるまで、Center に `TUKUYOMI_CENTER_REQUIRE_SIGNED_DEVICE_UPLOAD_HEADERS=false` を設定します。1.6.7 以降の Gateway と Center は、どちらから更新してもかまいません。

Center は、署名付きのリクエストをそれぞれ 1 回だけ受け付け、同じリクエストがもう一度届くと `409` を返します。

Center は、これらのアップロードを同時に読む数も制限します。上限を超えたスナップショット、ルール、ログのアップロードには `503` を返し、Gateway は後のステータス更新で送り直します。baseline のアップロードは、代わりに短い待ち行列で待たせます。待てなかったものは、その採用の依頼が失敗になるので、依頼し直してください。

## 16.4　Preview URL

fleet preview で Gateway 設定と Center token / approval 状態を再起動後も
残したい場合は、**両方の preview DB を永続化** します。

```bash
GATEWAY_PREVIEW_PERSIST=1 CENTER_PREVIEW_PERSIST=1 make fleet-preview-up
```

`INSTALL_ROLE=center-protected` と同じ構成を preview する場合は、Center
protected preview を有効にします。

```bash
CENTER_PROTECTED_PREVIEW=1 \
GATEWAY_PREVIEW_PERSIST=1 \
CENTER_PREVIEW_PERSIST=1 \
make fleet-preview-up
```

このモードでは、Center は別プロセスのまま動き、Gateway が `/center-ui`、
operator 向けの `/center-manage-api`、Gateway/device 向けの `/center-api` path を
共有 Docker preview ネットワーク上の Center へ転送する route を初期投入します。
remote Gateway は `/center-api/v1` 配下をポーリングします。
Center は Gateway 経由の `http://localhost:9090/center-ui` から
開きます。protected preview では Gateway の IoT / Edge mode も有効化し、preview
Center DB に対する Center 承認も初期登録します。

`CENTER_PREVIEW_API_BASE_PATH` は Center UI が使う管理 API path、
`CENTER_PREVIEW_GATEWAY_API_BASE_PATH` は Gateway/device 向けに公開する API path
です。

`GATEWAY_PREVIEW_PERSIST=1` の場合、この protected route は Gateway preview
DB が作成されるタイミングでのみ初期投入されます。既存の永続 Gateway preview
DB がすでにある場合は、その preview DB をリセットするか、`Proxy Rules` から
route を追加してください。

Gateway が preview コンテナ内で動いている場合、**Center URL に
`http://localhost:9092` を指定しない** でください。Gateway コンテナ内の
`localhost` は **Gateway 自身を指す** からです。

preview では、host 側から到達できる Center URL を使います。

```text
http://host.docker.internal:9092
```

Docker runtime が `host.docker.internal` を提供しない場合は、preview /
コンテナ側に **host-gateway mapping を設定** するか、到達可能な Center
アドレスを指定してください。Gateway の preview は
`admin.allow_insecure_defaults` を有効にして起動するので、この `http://` の
アドレスを受け付けます。

## 16.5　Center URL ルール

Gateway が受け付ける Center URL には、いくつかの制約があります。

- **HTTPS**。`http://` を使えるのは、`localhost` と loopback アドレス、または
  local test 用に `admin.allow_insecure_defaults` を `true` にした場合だけ
- **userinfo credential は指定不可**
- path は **空 / `/` / `/v1/enroll`** のほか、Center の Gateway 向け API の
  基底 path（既定は `/center-api`）や、手前のリバースプロキシで付けた基底
  path も指定できる。末尾が `/v1/enroll` なら取り除いて扱う。query と
  fragment は指定できない
- Gateway は enrollment request の送信先を Center の **`/v1/enroll`** へ
  正規化する
- Gateway は、Center URL と **scheme、host、port が同じ** redirect だけを
  たどる。それ以外の redirect では enrollment に失敗する。`http://` の URL
  が `https://` へ redirect する場合は、最初から `https://` の URL を指定
  すること
- enrollment の後、Gateway は status、upload、download の request について、
  scheme、host、port が同じ redirect と、同じ host 名で `http://` から
  `https://` への redirect だけをたどる。別の host への redirect では request
  が失敗する。POST request への `301`、`302`、`303` の redirect も、本文のない
  request として届いてしまうため失敗する

1.8.0 より前は、どの `http://` のアドレスも指定できました。そのような Gateway
は、更新すると **Center に接続しなくなります**。proxy と WAF は動き続けます。
Center に HTTPS で接続できるようにしてから、`Options > Center Enrollment` を
開き、`https://` の URL を入力して `Center URL を変更` を押してください。ホスト名は
変えられません。承認はそのまま残り、登録トークンは不要です。

## 16.6　Identity と Fingerprint

local identity が存在しない場合、Gateway は **Ed25519 key pair** を生成
します。

- **private key**: Gateway DB に保存
- **public key**: enrollment request で Center へ送る

`Public key fingerprint` は次の形式です。

```text
Ed25519 public key
 -> x509 PKIX DER
 -> SHA-256
 -> lowercase hex
```

つまり、**raw の Ed25519 32 bytes ではなく、PKIX DER public key bytes の
SHA-256 hash** です。Center 側でも同じ計算で fingerprint を確認できる
ように、形式が固定されています。

## 16.7　Local Identity の制約

Gateway は現在、**1 つの local device identity** を所有します。local
identity がすでにある場合、後続の enrollment request は **同じ `Device ID`
と `Key ID`** を使う必要があります。

別値を指定した場合、Gateway は **device private key を黙って差し替えない**
ため、enrollment request を **拒否** します。これは「気づかないうちに鍵が
入れ替わる」事故を防ぐための設計です。

## 16.8　Token の扱い

enrollment token を扱うときの方針は次のとおりです。

- enrollment token は **secret として扱う**
- factory batch や rollout batch では、**`Expires at` を必ず入れ、use count も
  台数に合わせて絞った** token を使う。Center の既定では、`Expires at` を
  入れない token に期限はない（Center の `Settings` の `Enrollment token
  defaults` にある `Default token TTL days` を設定すると、期限が付く）
- **期限が切れた token や、use count を使い切った token は、revoke せずに
  そのまま置く**。新しい登録には使えず、画面には `Cannot enroll` と表示
  される。**token を revoke すると、その token で承認したすべての device も
  `revoked` になり、Gateway は次の status 確認で public proxy を `503` に
  し、Remote SSH の session も終了する**。revoke するのは、token が漏れた
  など、登録を止める必要があるときだけにする。`revoked` になった device は、
  新しい token を作り、各 Gateway の `Center Enrollment` で承認を申請し
  直し、Center で承認するまで戻らない
- **Gateway は Center URL と local identity state を保存するが、enrollment
  token は保存しない**
- enrollment token は **登録時の proof** であり、**runtime authorization
  は Gateway が cache する Center device status で判断する**

つまり、enrollment token は「**最初の登録 1 回限りの鍵**」であり、承認後の
authorization 判定には使われません。ただし、token を revoke すると、その token
で承認した device の status が `revoked` に変わります。

## 16.9　Troubleshooting

実運用でよく見るエラーと対処を、まとめておきます。

| 症状 | 原因と対処 |
|---|---|
| `localhost:9092` で `connect: connection refused` | Gateway が container 内で自分自身へ接続している。**`host.docker.internal:9092`** または到達可能な Center address を使う |
| `edge device authentication is not enabled in the running process` | `IoT / Edge Mode` を保存後、**Gateway を再起動** していない |
| `enrollment token is required` | Center で作成した token を Gateway の **`Center Enrollment`** に貼り付けていない |
| `invalid enrollment token` | token が誤り / revoke 済み / 期限切れ / use count 上限到達 / 別 Center DB の token のいずれか |
| `local device identity already exists with a different device_id`（`key_id` が違う場合は末尾が `different key_id`） | 既存 local identity の値を使うか、意図的に **local Gateway identity state を reset** する |

通常の外部 Center 登録では、supported operator entrypoint は Gateway の
**`Options > Center Enrollment`** 画面、または同画面が使う admin API です。
`INSTALL_ROLE=center-protected` と `CENTER_PROTECTED_PREVIEW=1` は同一 owner の
ローカル構成だけの例外で、enrollment token なしに Gateway identity と Center
承認を初期登録します。

## 16.10　ここまでの整理

- 通常の Web / VPS 環境では **IoT / Edge Mode は OFF のまま**。
- enrollment は **Center が token 発行 → Gateway が申請 → Center が承認**
  の 3 ステップ。
- `edge.enabled=true` かつ未承認なら、Gateway の **public proxy は `503`** を
  返す。
- Gateway は **Ed25519 key pair** を local 生成。fingerprint は **PKIX DER
  → SHA-256 → lowercase hex**。
- enrollment token は **登録時の proof のみ**。runtime authorization は
  Center 由来の device status で行う。

## 16.11　次章への橋渡し

次の第17章では、本章で扱った Center 管理のデバイスフローの上に乗る
**Remote SSH** を扱います。Gateway のインバウンド SSH ポートを開けず、Center 経由で
短時間の保守接続を行うための運用導線です。
