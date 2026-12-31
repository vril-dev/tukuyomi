[English](device-auth-enrollment.md) | [日本語](device-auth-enrollment.ja.md)

# IoT ／ Edge デバイス登録

この文書は、Tukuyomi Gateway から Tukuyomi Center へデバイス識別子を登録する、現在の登録ワークフローをまとめたものです。

現時点の実装は、Gateway が所有するデバイス識別子を Center 承認付きで登録し、承認後に Gateway が署名付きの設定スナップショットを Center へ送信するところまでです。すべての Web ／ VPS 配備で IoT ／ Edge モードを有効化することを意図したものではありません。
エッジ／デバイス向けの制御が必要な配備でのみ有効にしてください。

## 役割

- Center は登録トークンを発行し、保留中のデバイス登録申請を承認または拒否します
- Gateway はローカルのデバイス識別子、秘密鍵、登録申請を所有します
- 登録トークンは一時的な登録用シークレットです。Gateway は Center へ一度送信するだけで、ローカルには保存しません

## 運用フロー

1. Center を起動する、または開く
2. `Device Approvals` を開く
3. `Create enrollment token` で登録トークンを作成する
4. トークンをすぐに控える。Center はトークン全体を再表示しません
5. Gateway の `Options` を開く
6. `IoT / Edge Mode` を有効にする
7. モードを保存し、Gateway を再起動して稼働中プロセスに `edge.enabled=true` を読み込ませる
8. `Center Enrollment` に Center の URL と登録トークンを入力する
9. 固定の ID が必要でなければ、`Device ID` は空のままにする
10. 複数の鍵を意図的に管理しない限り、`Key ID` は `default` のままにする
11. `Request Center approval` を実行する
12. Center の `Device Approvals` へ戻る
13. 保留中のデバイスを承認、または拒否する

承認すると登録済みのデバイスの公開鍵が置き換わる場合は、承認待ちの一覧にその `Device ID` と警告が表示されます。承認する前に、Gateway の管理者とフィンガープリントを照合してください。どの DB でも、Center 管理 API の `GET /devices/enrollments?status=pending` で対象の ID を `replaces_device_id` から確認できます。

同じデバイスを再登録するときは、登録済みの ID と表記をそろえてください。大文字と小文字やアクセントの違いなどで、表記が異なる ID を MySQL が同じとみなす場合、Center は承認を拒否して HTTP `409` を返します。登録済みのデバイスに変更はありません。別のデバイスには異なる ID を使ってください。

申請送信後、Gateway のステータスは Center で承認されるまで `pending` になります。

`edge.enabled=true` かつデバイス承認が必須となっている場合、Gateway の公開プロキシは、ローカルにキャッシュされた Center ステータスが `approved` のときのみ開きます。`pending`、`rejected`、`revoked`、`product_changed`、`failed`、未知、識別子が未設定の状態では、プロキシのリクエスト経路は `503` を返します。通常の Web ／ VPS 配備では `IoT / Edge Mode` を OFF のままにするため、影響は受けません。

Gateway 自身がローカル DB に書き込んだ承認状態は、すぐにプロキシに反映されます。
別のプロセスが同じ DB を更新した場合は、反映まで最大 1 秒かかります。
Center への問い合わせ間隔は別に設定します。

Center でデバイスを承認した後、Gateway は Center をポーリングしてローカルキャッシュのステータスを更新します。既定の間隔は 30 秒で、`edge.device_auth.status_refresh_interval_sec` で調整できます。`0` を指定した場合のみ手動更新になります。即座に反映したい場合は、Gateway の `Options > Center Enrollment` で `Check Center status` を実行してください。このステータス経路は、今後の承認解除や、product ID ／トークンの切り替えにも使用します。現在の認可状態は Center が所有しており、Gateway は更新後のステータスが `approved` 以外であれば、プロキシをロックします。

## Center のデバイス画面

デバイス登録後は、Center の `Device Approvals > Registered devices > Manage` から対象デバイスの管理画面へ移動します。`Device Status` では、承認状態、最後のステータス確認時刻、Gateway から報告されたプラットフォーム情報、設定スナップショットの履歴を確認できます。snapshot table では、マスク済みの Gateway JSON payload を上限付きで表示またはダウンロードできます。

`FP Tuner` では、Gateway の WAF が最近何をブロックしたかを確認できます。Gateway で送信を有効にした場合だけ表示されます。ここから除外の提案を作成し、承認することもできます。詳しくは `docs/operations/fp-tuner-api.ja.md` の「Center での WAF のブロックの表示」を参照してください。

`Runtime` では、Gateway の runtime deployment target、runtime inventory、pending runtime requests、compatible artifacts を確認できます。Gateway は署名付きステータスポーリングの経路で platform metadata と runtime inventory を報告するため、Center はデバイスの OS、architecture、distro、distro version に合う artifact を選別できます。

Center runtime build は、Center host 側の builder support を前提にします。たとえば Docker を使う PHP-FPM ／ PSGI build flow です。Center deployment のために Gateway 側へ Docker は不要です。Gateway はポーリングで pending request を受け取り、artifact metadata と target を検証し、圧縮済み artifact をダウンロードして Gateway ローカルの runtime をインストールまたは削除します。

ランタイムのアーカイブは DB と一緒にバックアップしてください。ファイルが失われたり壊れたりすると、Gateway はそのランタイムをインストールできません。Center は既定で `data/persistent/center/runtime-artifacts/` の下にファイルを保存します。

ファイルを復元するには、保存したときと同じアーカイブを `POST /center-api/runtime-artifacts/import` でもう一度取り込みます。JSON の `artifact_b64` にアーカイブを指定してください。Center はサイズとハッシュを確かめてファイルを復元します。DB にレコードが残っているため、応答の status は `duplicate` です。ビルドし直したアーカイブは、リビジョンが同じでもハッシュが違えば復元には使えません。Center の画面ではアーカイブを取り込めません。Center 自身がビルドしたアーカイブは画面からダウンロードできないため、バックアップから復元してください。

使わなくなった artifact は、`POST /center-api/runtime-artifacts/<artifact の revision>/delete` で削除して容量を空けられます。Center UI には、このボタンはありません。デバイスに割り当て中の artifact には `409` を返します。その artifact をインストール済みの Gateway では、runtime がそのまま残ります。

runtime request は配信キューです。Gateway が取得する前であれば取り消せます。dispatch 後は、Gateway 側の apply status と runtime inventory を正とします。runtime 削除は Center と Gateway の両側で安全確認を行います。Center は最新の usage state から削除可能な場合だけ操作を有効化し、Gateway も local runtime file を削除する直前に Runtime App 参照と実行中プロセスを再確認します。

runtime が稼働中のとき、Gateway はインストールのために一度停止し、完了後に起動し直します。停止後にインストールが失敗した場合も runtime を起動し直し、失敗は apply status として報告します。

`Runtime App Deploy` は、`php-fpm`、`psgi`、`daemon` の Runtime Apps へ小さなアプリケーションパッケージを配信する試験的なデバイス画面です。Center は deployment profile、変更不可の ZIP package、file manifest、差分 preview、配備履歴を保存します。Gateway はポーリングで pending app deploy request を 1 件ずつ取得し、署名付き package をダウンロードして洗い替え用の release として展開します。その後、アプリ単位の `current` symlink を切り替え、指定に応じて runtime を reload / restart します。

アプリのパッケージが失われたり壊れたりしたときは、同じデバイスの同じアプリに元の ZIP をもう一度アップロードしてください。Center はリビジョンを変えずにファイルを復元します。ハッシュが異なる ZIP は別のリビジョンになります。

各 profile は複数の論理ルートを持てますが、Gateway が切り替える symlink はアプリ単位で 1 つです。

```text
data/app-deployments/<app-id>/current
```

PHP-FPM では、通常 package 内の `public/` を `current/public` へ配置します。PSGI では、`app/` と `static/` を同じ `current` release 配下の別パスへ割り当てる運用ができます。daemon app では、`app/` を `current/app` へ割り当てます。Gateway は、対象 Runtime App が期待する Center 管理パスを向いていない場合、deploy と rollback をブロックします。これにより、Center が任意のディレクトリを置き換えることを防ぎます。

Gateway とは別の `run_user` でも、Center から新たに配布したアプリの
リリースディレクトリに入れます。Gateway はこのディレクトリと、Center から
インストールする PHP-FPM、PSGI の各バンドルの最上位ディレクトリに `0755` を
設定します。以前の版で入れなかったリリースも、もう一度配布すると直ります。
上位のディレクトリの権限は変えないので、`run_user` で入れることを確認してください。

baseline adoption（初回採用）または最初の Center 管理 deploy が成功すると、Gateway は対象 Runtime Apps の参照先を書き換えます。PHP-FPM では、`document_root` が元の `data/runtime-sites/<app-id>/...` 配下から、通常は次のパスへ変わります。

```text
data/app-deployments/<app-id>/current/public
```

PSGI では、`app_root` や `document_root` が対応する `current/<runtime-subpath>` へ変わります。daemon app では、`app_root` が `data/app-deployments/<app-id>/current/app` へ変わり、設定済みの `persistent_paths` は `data/app-deployments/<app-id>/persistent/` 配下の安定ディレクトリへ symlink されます。切り替え後の元 `data/runtime-sites/<app-id>/...` ディレクトリは、初回採用時のソースであり、以後の反映先ではありません。Center 管理を続ける場合は、Center へ新しい package をアップロードして配備します。ローカル管理へ戻す場合は、Runtime Apps の参照先を意図的にローカルパスへ戻してから運用してください。

daemon の `command` には、シンボリックリンクをたどった先も `app_root` 内にある
通常ファイルを指定してください。永続化先など `app_root` の外を指す場合は、
Gateway がリリースの切り替えを中止します。

baseline adoption が読み取る採用元は、Gateway ローカルの相対パス `data/runtime-sites/` 配下だけです。Center 管理へ採用する前に、対象アプリのソースツリーを `data/runtime-sites/<app-id>/` 配下へ移動またはコピーしてください。

baseline adoption は明示的な操作です。Gateway が現在のソースを Center が認識する最初の package としてアップロードするには、Center 側で adoption request を作成する必要があります。rollback は手動です。古い saved package を選び、差分を確認してから rollback request を確定します。自動 rollback は行いません。

## プレビュー URL

fleet プレビューで、Gateway 設定と Center のトークン／承認状態を再起動後も保持したい場合は、両方のプレビュー DB を永続化します。

```bash
GATEWAY_PREVIEW_PERSIST=1 CENTER_PREVIEW_PERSIST=1 make fleet-preview-up
```

`INSTALL_ROLE=center-protected` と同じ形をプレビューする場合は、Center
protected preview を有効にして起動します。

```bash
CENTER_PROTECTED_PREVIEW=1 \
GATEWAY_PREVIEW_PERSIST=1 \
CENTER_PREVIEW_PERSIST=1 \
make fleet-preview-up
```

この mode では、Center は独立した preview process として動きますが、Gateway
側に `/center-ui`、operator 向けの `/center-manage-api`、Gateway/device 向けの
`/center-api` path の route が seed され、共有 Docker preview network 経由で
Center preview へ転送されます。remote Gateway は `/center-api/v1` 配下を
ポーリングします。Center は Gateway 経由の
`http://localhost:9090/center-ui` から開きます。protected preview では Gateway の
IoT / Edge mode も有効化し、preview Center DB に対する Center 承認も bootstrap
します。

`CENTER_PREVIEW_API_BASE_PATH` は Center UI が使う管理 API path、
`CENTER_PREVIEW_GATEWAY_API_BASE_PATH` は Gateway/device 向けに公開する API path
です。

`GATEWAY_PREVIEW_PERSIST=1` の場合、この protected route は Gateway preview
DB が作成されるタイミングでのみ seed されます。既存の永続 Gateway preview
DB がすでにある場合は、その preview DB をリセットするか、`Proxy Rules` から
route を追加してください。

Gateway がプレビューコンテナ内で動作している場合、Center URL に `http://localhost:9092` を指定しないでください。Gateway コンテナ内の `localhost` は、Gateway 自身を指してしまいます。

プレビューでは、ホスト側から到達可能な Center URL を使用します。

```text
http://host.docker.internal:9092
```

Docker ランタイムが `host.docker.internal` を提供しない場合は、プレビュー／コンテナ側に host-gateway マッピングを設定するか、到達可能な Center のアドレスを指定してください。Gateway のプレビューは `admin.allow_insecure_defaults` を `true` にして起動するので、この `http://` のアドレスを受け付けます。

## Center URL のルール

Gateway が受け付ける Center URL は HTTPS です。`http://` は、`localhost` とループバックアドレスだけで使えます。ほかのアドレスでローカルの試験をするときは、`conf/config.json` の `admin.allow_insecure_defaults` を `true` にして Gateway を再起動してください。HTTP では、通信経路の途中で Center の応答を書き換えられます。Center の応答は、Gateway に設定やプログラムを入れるために使われます。

userinfo のクレデンシャルは指定できません。パスは、空、`/`、`/v1/enroll` のほか、Center の Gateway 向け API の基底パス（既定は `/center-api`）や、手前のリバースプロキシで付けた基底パスも指定できます。末尾が `/v1/enroll` なら取り除いて扱います。クエリとフラグメントは指定できません。
Gateway は登録申請の送信先を、Center の `/v1/enroll` へ正規化します。

Gateway がたどるリダイレクトは、Center URL とスキーム、ホスト、ポートが同じものだけです。それ以外のリダイレクトでは登録に失敗します。`http://` のアドレスが `https://` へリダイレクトする場合は、最初から `https://` の URL を指定してください。

登録後、Gateway はステータス、アップロード、ダウンロードを同じ Center URL へ送ります。これらのリクエストでは、スキーム、ホスト、ポートが同じリダイレクトと、同じホスト名で `http://` から `https://` へのリダイレクトだけをたどります。それ以外のリダイレクトは、リダイレクトを示すエラーでリクエストが失敗します。リクエストには署名があり、本文を持つものも多いため、別のホストへ送ってはならないからです。POST リクエストへの `301`、`302`、`303` のリダイレクトも失敗します。リクエストが本文のない GET として届いてしまうためです。`307` と `308` はメソッドと本文を保ちます。Center URL には、Center のリダイレクト先のアドレスを指定してください。

### 更新後に http の Center URL を変更する

1.8.0 より前の Gateway は、どの `http://` の Center URL も受け付けていました。そのような Gateway は、更新すると Center に接続しなくなり、割り当ての受け取りもステータスの送信も止まります。プロキシと WAF は動き続けます。`Options > Center Enrollment` に理由が表示され、同じ Center の `https://` の URL を入力できます。

1. Center に HTTPS で接続できるようにします。証明書がプライベート CA のものなら、その CA を Gateway の `remote_ssh.gateway.center_tls_ca_bundle_file` に設定し、Gateway を再起動します。
2. `Options > Center Enrollment` を開き、`https://` の URL を入力して `Center URL を変更` を押します。Gateway は新しいアドレスの Center にデバイスのステータスを問い合わせ、応答があったときだけアドレスを保存します。

ホスト名やアドレスは変えられません。ポートは変えられます。パスは、保存されているパス、パスなし、`/center-api` のどれかです。保存されている URL が IP アドレスの場合など、Center の証明書のホスト名が URL と違うときは、`remote_ssh.gateway.center_tls_server_name` に証明書のホスト名を設定してください。

デバイスの識別子と承認はそのまま残り、登録トークンは不要です。管理 API では、`center_url` だけを本文に入れて `POST /edge/device-auth/enroll` を送ります。

別のホスト名に移す場合は、登録し直します。承認を必須にしている Gateway では、手順 3 が終わるまでプロキシが止まります。

1. `conf/config.json` の `admin.allow_insecure_defaults` を `true` にして Gateway を再起動し、もう一度、元のアドレスの Center に接続できるようにします。
2. Center でデバイスを失効し、Gateway で `Center 状態を確認` を押します。
3. `admin.allow_insecure_defaults` を `false` に戻して Gateway を再起動し、新しい URL と新しい登録トークンで承認を申請します。

## 識別子とフィンガープリント

ローカル識別子が存在しない場合、Gateway は Ed25519 鍵ペアを生成します。
秘密鍵は Gateway の DB に保存され、公開鍵は登録申請として Center へ送信されます。

`Public key fingerprint` は次の形式です。

```text
Ed25519 public key
 -> x509 PKIX DER
 -> SHA-256
 -> lowercase hex
```

Ed25519 の生 32 バイトではなく、PKIX DER の公開鍵バイト列の SHA-256 ハッシュです。

## ローカル識別子の制約

Gateway は現在、1 つのローカルデバイス識別子のみを所有します。ローカル識別子が既に存在する場合、後続の登録申請でも同じ `Device ID` と `Key ID` を使用する必要があります。
異なる値を指定した場合、デバイス秘密鍵を黙って差し替えることを避けるため、Gateway は申請を拒否します。

## トークンの取り扱い

- 登録トークンはシークレットとして扱ってください
- 出荷バッチやロールアウトバッチでは、`Expires at` を必ず入れ、利用回数も台数に合わせて絞ったトークンを使ってください。Center の既定では、`Expires at` を入れないトークンに期限はありません（Center の `Settings` の `Enrollment token defaults` にある `Default token TTL days` を設定すると、期限が付きます）
- 期限が切れたトークンや、利用回数を使い切ったトークンは、revoke せずにそのまま置いてください。新しい登録には使えず、画面には `Cannot enroll` と表示されます。revoke するのは、トークンが漏れたなど、登録を止める必要があるときだけにしてください
- 登録トークンを revoke すると、そのトークンで承認済みとなった登録済みデバイスも `revoked` になります。Center は監査用にデバイスレコードを残しますが、Gateway は次回の `Check Center status` 後にプロキシのトラフィックをロックします。同じトークンに紐づく保留中の登録申請も同時に reject されるため、後から承認されることはありません。そのデバイスの待機中と実行中の Remote SSH セッションもすぐに終了します。revoke されたデバイスは、新しいトークンを作り、各 Gateway の `Center Enrollment` で承認を申請し直し、Center で承認するまで戻りません
- revoke または archive 済みのデバイスは、ステータス要求への応答で自分の状態を受け取れますが、Center は報告内容を保存しなくなります。最終確認時刻、プラットフォームとランタイムの一覧、プロキシルール・WAF ルール・アプリ配布の適用ステータスは、revoke した時点のまま変わりません
- Gateway は Center URL とローカルの識別子状態を保存しますが、登録トークンは保存しません
- 登録トークンは登録時の証明用です。実行時の認可は、Gateway がキャッシュしている Center のデバイスステータスで判定します

## ステータスポーリング

Gateway はプロキシのリクエストごとに Center へ問い合わせを行いません。リクエスト経路ではローカルキャッシュ済みのデバイスステータスだけを参照します。バックグラウンドのポーラーは、次の条件をすべて満たす場合のみ、上限付きの間隔でそのキャッシュを更新します。

- `edge.enabled=true`
- `edge.device_auth.enabled=true`
- `edge.device_auth.status_refresh_interval_sec > 0`
- ローカルにデバイス識別子が存在する
- ローカル識別子に Center URL が設定されている

ポーラーは起動時に 1 回即時実行され、登録申請の成功直後にも即時に起動されます。
そのため、新規登録済みの Gateway が初回の Center ステータスチェックまで、設定間隔全体を待つことはありません。

承認や revoke を操作しながら確認する場合は短い間隔を、多数の Gateway を 1 つの Center に集約する場合は長めの間隔を設定してください。

## 設定スナップショットの同期

更新後の Center ステータスが `approved` の場合、Gateway は現在の Gateway 設定から、上限付きでマスク済みの JSON スナップショットを作成し、同じ署名付きデバイスチャネルで Center へ送信します。
スナップショットはリビジョンが変化した場合のみ送信されます。

この同期は、プロキシのホットパスから切り離されています。

- Gateway はリクエストごとに Center へ問い合わせを行いません
- プロキシのリクエスト経路は、ローカルキャッシュの承認状態のみを参照します
- スナップショットの送信は、承認後の Center ステータス更新の経路で実行されます
- スナップショットの送信に失敗した場合、Gateway のデバイス認証ステータスにエラーを記録しますが、デバイス承認を迂回したり、プロキシのトラフィックをアンロックしたりはしません

Center は登録済みデバイスごとに最新のスナップショットを保持します。デバイスがスナップショットを送信済みであれば、Center の `Device Approvals > Registered devices > Manage > Device Status > Config snapshots` から表示またはダウンロードできます。

スナップショットのペイロードは 2 MiB が上限です。fleet 検査に必要なランタイム／設定ドメインは含めますが、登録トークンやローカルのデバイス秘密鍵は含めません。

Gateway は、スナップショットを送る前に、シークレットを `[redacted]` に置き換えます。マスクのルールがない設定ドメインは送信しません。ルールの対象は次のとおりです。

- `app_config`: 管理画面のセッションシークレット、セキュリティ監査の鍵、FP Tuner の API キー、データベースの DSN、FP Tuner・トレーシング・S3・Azure Blob ストレージの各エンドポイントのユーザー情報とクエリ
- `proxy`: アップストリーム URL とエラー時のリダイレクト URL のユーザー情報とクエリ。ヘルスチェックのヘッダー、ルートが設定または追加するリクエストヘッダー、ルートが設定または追加するクエリパラメーターは、名前が認証情報らしい場合にその値。名前は大文字小文字を区別せずに比較し、`auth`、`token`、`secret`、`key`、`pass`、`pwd`、`pw`、`credential`、`cookie`、`session`、`sig`、`bearer`、`jwt`、`hmac`、`code`、`otp`、`private`、`sas`、`verify` のいずれかを含むとマスクします。名前が似ているだけの値もマスクされるので、その場合は値を入力し直してください
- `sites`: `default_upstream` のユーザー情報とクエリ
- `notification_rules`: Webhook の URL、ヘッダーの値、SMTP のユーザー名とパスワード
- `bot_defense_rules`: `challenge_secret`
- `ip_reputation_rules`: フィード URL のユーザー情報とクエリ
- `scheduled_tasks`: `env` の値、`command`、`args`
- `vhosts`: `env`、`php_value`、`php_admin_value` の値、daemon の `args`、Basic 認証のパスワードハッシュ

URL のスキーム、ホスト、パスは残します。設定の名前は大文字小文字を区別せずに照合します。Gateway が設定のドメインを読めなかったときは、スナップショットにエラーの内容ではなく短い定型の文を入れます。設定のエラーには設定値が含まれることがあるためです。

これらのフィールドをマスクするバージョンへ Gateway を更新すると、スナップショットの内容が変わるため、その Gateway は新しいスナップショットを 1 回送信します。以前のバージョンの Gateway が送ったスナップショットには、シークレットが平文で残っている可能性があります。`Config snapshots` の表から削除してください。Center に登録した Gateway に設定していた SMTP のパスワード、Webhook の URL とトークン、bot defense の challenge secret、環境変数のシークレットは、更新後に変更してください。

`Proxy Rules > Import current` では、シークレットを除いた箇所が `[redacted]` と表示されます。`[redacted]` を含んだままのプロキシルールを、Center はバンドルとして作成も割り当てもしません。検証でフィールドが示されるので、`[redacted]` を実際の値に置き換えてください。Gateway も同様のバンドルを拒否するため、Gateway が保持するシークレットが `[redacted]` で上書きされることはありません。

この Center snapshot は、Gateway Status の `Download config` で取得するファイルとは別物です。Status export は seed／restore 用の `config-bundle.json` artifact で、Center snapshot はデバイス identity、revision metadata、domain ごとの `etag`／`raw` を持つ署名付き fleet status payload です。

## 署名付きのデバイスアップロード

Gateway は、Center への次の 4 つのアップロードについて、JSON の本文に加えてリクエストヘッダーでも署名します: `/v1/device-config-snapshot`、`/v1/rule-artifact-bundle`、`/v1/app-deploy-baseline-upload`、`/v1/daemon-log-archive-upload`。
Center は、本文を読む前にヘッダー、デバイスの承認、署名を確かめ、その後で本文が署名済みのコンテンツハッシュと一致することを確かめます。
ヘッダーは `X-Tukuyomi-Device-ID`、`X-Tukuyomi-Key-ID`、`X-Tukuyomi-Public-Key-Fingerprint-SHA256`、`X-Tukuyomi-Timestamp`、`X-Tukuyomi-Nonce`、`X-Tukuyomi-Content-SHA256`、`X-Tukuyomi-Body-Hash`、`X-Tukuyomi-Signature` です。
Gateway と Center の間にリバースプロキシを置く場合は、これらのヘッダーを変更せずに通してください。同梱の `center-protected` の Gateway のルートは、そのまま通します。

`/v1/waf-blocks-upload` と `/v1/fp-tuner-result-upload` は、`fp_tuner.center_enabled` を有効にした Gateway だけが使います。署名はリクエストヘッダーだけに付け、Center は常にこの署名を必須とします。

1.6.7 より前の Gateway は、JSON の本文だけに署名します。Center はこのアップロードを、本文を読む前に `401` で拒否します。先にその Gateway を更新するか、更新が済むまで Center に `TUKUYOMI_CENTER_REQUIRE_SIGNED_DEVICE_UPLOAD_HEADERS=false` を設定してください。設定している間、Center はこのアップロードを受け付け、1 分に 1 回まで警告をログに出します。

Center は、Gateway の署名付きリクエストをそれぞれ 1 回だけ受け付けます。署名は、そのリクエストの有効期間が終わるまで保存し、同じリクエストがもう一度届くと `409` を返します。Gateway は、送るたびに署名し直します。

## Center に保存されるデータ

Center は、デバイスごとに、新しい設定スナップショット 50 件と、Gateway が報告した新しい WAF のルールバンドル 10 件、それに使用中のものを残します。それより古いものは、新しいものを受け取ったときと、Center の起動時に削除します。

次のものは、それぞれの表から削除できます。使用中のものには `削除` ボタンが無いか、リクエストに `409` を返します。

| 対象 | 画面 | 削除できない間 |
| --- | --- | --- |
| 設定スナップショット | `Device Status` | 現在のスナップショットである |
| プロキシのルールバンドル | `Proxy Rules` | 割り当て中、またはデバイスに最後に適用を依頼したもの |
| WAF のルールバンドル | `WAF Rules` | 割り当て中、デバイスで動作中、または OpenAPI ルールの配布に使われている |
| アプリのパッケージ | `Runtime App Deploy` | デバイスに配布を依頼中、またはデバイスで動作中 |

API のパスは、それぞれのパスの末尾に `/delete` を付けたもので、`POST` で送ります。削除したものは、ロールバックには使えません。

Center が同時に読むアップロードは、設定スナップショットとルールの artifact を合わせて 4 件まで、daemon のログアーカイブは 1 件までです。
それを超えたこれらのアップロードには `Retry-After` 付きの `503` を返します。Gateway はそのアップロードを未送信のまま残し、後のステータス更新で送り直します。
アプリ配布の baseline は同時に 1 件だけ読み、ほかに 8 件まで最長 5 分待たせます。待てなかった baseline のアップロードには `503` を返し、その adoption request は失敗になるので、adoption を依頼し直してください。

## トラブルシューティング

- `localhost:9092` で `connect: connection refused`: Gateway がコンテナ内で自分自身へ接続しようとしています。`host.docker.internal:9092` または到達可能な Center のアドレスを使用してください
- `edge device authentication is not enabled in the running process`: `IoT / Edge Mode` を保存後に、Gateway を再起動してください
- `enrollment token is required`: Center で作成したトークンを、Gateway の `Center Enrollment` に貼り付けてください
- `center URL must use https`: 「Center URL のルール」を確認してください
- `device request replay rejected`（`409`）: 同じ署名付きリクエストが Center に 2 回届きました。Gateway と Center の間のプロキシが、リクエストを送り直していないか確認してください
- `invalid enrollment token`: トークンが誤っている、revoke 済み、期限切れ、利用回数の上限に到達済み、または別の Center DB のトークンです
- `local device identity already exists with a different device_id`（`key_id` が違う場合は末尾が `different key_id`）: 既存のローカル識別子の値を使うか、意図的にローカル Gateway の識別子状態をリセットしてください
- `center status response exceeds the size limit`: Gateway が読むステータス応答は最大 2 MiB です。全体を読めなかった応答の割り当ては適用しません。Center が送る応答はこれよりずっと小さく、アプリ配布の切り替え前後のスクリプトは各 64 KiB までです。Gateway と Center の間にある機器と、Gateway が Runtime App について報告するルートの大きさを確認してください

通常の外部 Center 登録でサポートしているオペレーターの操作起点は、Gateway の `Options > Center Enrollment`、またはその画面が使用する管理 API です。`INSTALL_ROLE=center-protected` と `CENTER_PROTECTED_PREVIEW=1` は同一 owner のローカル構成だけの例外で、enrollment token なしに Gateway identity と Center 承認を bootstrap します。
