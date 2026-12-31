[English](fp-tuner-api.md) | [日本語](fp-tuner-api.ja.md)

# FP Tuner API 仕様 (v1)

この文書は、FP Tuner の API と、除外してよいかを判断するプロバイダーの仕様です。
Coraza によるブロックが誤検知と見込まれるリクエストについて、安全に範囲を絞った除外ルールを提案し、承認後に適用するまでのリクエスト / レスポンスを定義します。

## エンドポイント

- `POST /tukuyomi-api/fp-tuner/propose`
- `POST /tukuyomi-api/fp-tuner/apply`
- `GET /tukuyomi-api/fp-tuner/exclusions`: 適用した除外の一覧
- `PUT /tukuyomi-api/fp-tuner/exclusions/{id}`: 期限の変更、パスの範囲の縮小
- `DELETE /tukuyomi-api/fp-tuner/exclusions/{id}`: 除外の削除
- `POST /tukuyomi-api/fp-tuner/exclusions:adopt`: 以前のバージョンがルールファイルに書いた除外の移行

## 1) Propose（除外案の作成）

### リクエスト

```json
{
  "event": {
    "event_id": "manual-test-001",
    "method": "GET",
    "scheme": "https",
    "host": "search.example.com",
    "path": "/search",
    "query": "q=select+*+from+users",
    "rule_id": 100004,
    "status": 403,
    "matched_variable": "ARGS:q",
    "matched_value": "select * from users"
  }
}
```

補足:

- `event` は任意です。省略した場合、サーバーは DB の `waf_events` から最新の `waf_block` event を取得します。
- 未定義のフィールドは拒否されます。
- 除外の対象は、リクエストを検知したルールです。CRS を使うと、`waf_block` event の `rule_id` は、異常スコアの合計を判定する `949110` になります。`event` を省略したときと、`FP Tuner` 画面で event を選んだときは、`rule_id` の代わりに `matched_rule_id` を使います。`event` を自分で書くときは、`rule_id` に `matched_rule_id` の値を指定してください。
- `rule_phase` は任意です。event の `matched_rule_phase` の値を指定します。
- `target_path` は、v1.9.0 以前のクライアントのために受け付けますが、効果はありません。設定にないルールファイルの名前を指定すると `400` を返すため、省略してください。
- 適用しても効果のない除外案は作成せず、`422` を返します。該当するのは次の場合です。
  - `rule_id` が、異常スコアを判定するルール（`949110` など）である。v1.8.1 以前に記録された event には `matched_rule_id` がないため、CRS によるブロックはこれに該当します。
  - `Bypass Rules` の対象の path である。基本のルールで検査されません。
  - 除外を適用しても、同じルールが観測された値をブロックする。
  - `rule_id` が、リクエストボディの検査の上限（`waf.request_body`）によるブロックを表す。
  - `matched_variable` の名前に、ルールに書けない文字が含まれる。英数字と `_ . : ! - [ ]` を使えます。名前のない引数も対象外です。除外すると、すべての引数に効くためです。
  - `path` に `\` か `%{` が含まれる、UTF-8 ではない、または 2048 バイトを超える。Coraza は `%{...}` を変数として展開するため、除外がほかの path にも効きます。
- `event` の代わりに `events`（最大 20 件）を指定すると、まとめて提案を作成します。
- プロバイダーは、適用範囲を安全に絞った Coraza 向けの除外案を 1 件返すか、明示的に `no_proposal` を返します。

### レスポンス

```json
{
  "ok": true,
  "contract_version": "fp_tuner.v1",
  "mode": "http",
  "source": "request",
  "approval": {
    "required": true,
    "token": "6f9d...token..."
  },
  "input": {
    "event_id": "manual-test-001",
    "method": "GET",
    "scheme": "https",
    "host": "search.example.com",
    "path": "/search",
    "query": "q=select+*+from+users",
    "rule_id": 100004,
    "status": 403,
    "matched_variable": "ARGS:q",
    "matched_value": "select * from users"
  },
  "proposal": {
    "id": "fp-http-001",
    "title": "Scoped false-positive tuning suggestion",
    "summary": "Scoped false-positive tuning suggestion.",
    "reason": "FP Tuner の HTTP 経路向けにプロバイダーが生成したレスポンス。",
    "confidence": 0.84,
    "rule_line": "SecRule REQUEST_HEADERS:Host \"@rx ^search\\.example\\.com(:443)?$\" \"id:190123456,phase:1,pass,nolog,t:lowercase,chain,msg:'tukuyomi fp_tuner scoped exclusion'\"\nSecRule REQUEST_FILENAME \"@streq /search\" \"ctl:ruleRemoveTargetById=100004;ARGS:q\"",
    "rule_line_subtree": "SecRule REQUEST_HEADERS:Host \"@rx ^search\\.example\\.com(:443)?$\" \"id:190654321,phase:1,pass,nolog,t:lowercase,chain,msg:'tukuyomi fp_tuner scoped exclusion'\"\nSecRule REQUEST_FILENAME \"@rx ^/search(?:/|$)\" \"ctl:ruleRemoveTargetById=100004;ARGS:q\""
  }
}
```

補足:

- `approval.required=true` の場合、`simulate=false` で実際に適用するには `approval_token` が必要です。
- `check` は、除外を適用した場合の動作を、Gateway が現在のルールで試した結果です。
- `proposal.rule_line` は観測されたパスだけ、`proposal.rule_line_subtree` はそのパスと配下のすべてのパスを対象にします。承認トークンは、どちらか一方に 1 回だけ使えます。

#### 除外の効果の確認（`check`）

Gateway は、LLM に依頼する前に、観測された値を含むリクエストを組み立て、除外を加えたルールで検査します。検査は Gateway の中で完結し、現在のルールとログには影響しません。

```json
"check": {
  "status": "passes",
  "excluded": [
    { "rule_id": 942100, "matched_variable": "ARGS:q" },
    { "rule_id": 100004, "matched_variable": "ARGS:q" }
  ],
  "newly_allowed_attacks": ["SQL injection: always true"]
}
```

- `excluded`、除外の対象です。同じ変数の同じ値を別のルールもブロックする場合は、そのルールも同じ提案に加えます（最大 5 件）。1 回の承認で、まとめて適用できます。
- `status`、次のどれかです。
  - `passes`、除外を適用すると、観測された値は通ります。
  - `still_blocked`、別の変数を検査するルールなどが、引き続きブロックします。`blocked_by` にそのルールが入ります。適用した後、新しい event からもう一度提案を作成してください。
  - `not_reproduced`、観測された値だけではブロックを再現できず、効果は分かりません。ログの値が短縮されている場合、`observability.request_log.matched_values` を無効にして値を伏せている場合、リクエストの複数の箇所の合計でブロックされた場合に起こります。
  - `unavailable`、この event では確認できません。
- `newly_allowed_attacks`、現在はブロックされ、除外を適用すると同じ変数で通るようになる攻撃の例です。代表的な 9 種類を試します。空でも、ほかの攻撃が通らないことを保証するものではありません。
- `attacks_tried`、攻撃の例を試したかどうかです。`REQUEST_URI` のように path やクエリ全体を表す変数では試さないため、`false` になります。

#### 除外が効くパス

| ルール | `/search` の除外が効くパス | 効かないパス |
| --- | --- | --- |
| `rule_line`（`exact`） | `/search` | `/search/`、`/search/list`、`/search-internal` |
| `rule_line_subtree`（`subtree`） | `/search`、`/search/`、`/search/list` | `/search-internal` |

`/orders/123` のように ID を含むパスでは、event の `path` に `/orders/` を指定し、`rule_line_subtree` を適用してください。`/` の `rule_line_subtree` は、そのホスト全体に効きます。

### レスポンス (`no_proposal`)

```json
{
  "ok": true,
  "contract_version": "fp_tuner.v1",
  "mode": "http",
  "source": "request",
  "approval": {
    "required": false
  },
  "input": {
    "event_id": "manual-test-001",
    "method": "GET",
    "scheme": "https",
    "host": "search.example.com",
    "path": "/search",
    "query": "q=select+*+from+users",
    "rule_id": 100004,
    "status": 403,
    "matched_variable": "ARGS:q",
    "matched_value": "select * from users"
  },
  "no_proposal": {
    "decision": "no_proposal",
    "reason": "この event には、安全な Coraza 除外ルールを適用するだけの根拠がありません。",
    "confidence": 0.12
  }
}
```

## 2) Apply（除外案の適用）

### リクエスト

```json
{
  "proposal": {
    "id": "fp-http-001",
    "rule_line": "SecRule REQUEST_HEADERS:Host \"@rx ^search\\.example\\.com(:443)?$\" \"id:190123456,phase:1,pass,nolog,t:lowercase,chain,msg:'tukuyomi fp_tuner scoped exclusion'\"\nSecRule REQUEST_FILENAME \"@streq /search\" \"ctl:ruleRemoveTargetById=100004;ARGS:q\""
  },
  "simulate": true,
  "approval_token": "6f9d...token..."
}
```

補足:

- `simulate` のデフォルトは `true` です。
- `rule_line` は厳格な許可リストで検証されます。
- `proposal.id` は、英数字と `. _ : -` の 64 文字までです。
- `fp_tuner.require_approval=true` かつ `simulate=false` の場合、`approval_token` が必要です。
- 適用するルールは、`proposal.rule_line` に指定します。`rule_line` と `rule_line_subtree` のどちらかの値を入れてください。承認が不要な設定では、v1.9.0 の形式（`REQUEST_URI "@beginsWith ..."`）も受け付けます。この形式の除外は、その文字列で始まるすべてのパスに効き、リクエストヘッダーのフェーズ（`phase:1`）のルールには効きません。
- `expires_at` は任意です。RFC 3339 形式の時刻を、10 年先まで指定できます。その時刻を過ぎると除外は効かなくなります。再読み込みは不要です。
- 適用範囲とルールが同じ除外は、二重に適用されません。レスポンスには `"duplicate": true` と、適用済みの除外の `exclusion_id` が入ります。期限は変わりません。一覧にある除外が、期限切れの場合と、ルールファイルから移したもの（`loaded_last`）の場合は、新しい ID の除外に置き換わります。
- `etag` と `If-Match` は、除外の一覧に対するものです。除外は 500 件まで登録できます。

### レスポンス (simulate)

```json
{
  "ok": true,
  "contract_version": "fp_tuner.v1",
  "simulated": true,
  "hot_reloaded": false,
  "reloaded_file": "tukuyomi.conf",
  "preview_etag": "W/\"sha256:...\""
}
```

`preview_etag` は、このリクエストを適用した場合の一覧の内容を表します。実適用で返る `etag` とは別の値なので、`If-Match` には使えません（v1.9.0 では同じ値でした）。

### レスポンス (実適用)

```json
{
  "ok": true,
  "contract_version": "fp_tuner.v1",
  "etag": "waf_exclusions:3:...",
  "exclusion_id": 199000003,
  "hot_reloaded": true,
  "reloaded_file": "tukuyomi.conf"
}
```

## 3) 適用した除外

適用した除外は、専用の一覧として DB に保存されます。WAF ルールのインポート（`make install`、`make crs-install`）でも、Center からのルールの割り当てでも消えません。WAF は除外を CRS より先に読み込むため、リクエストヘッダーのフェーズ（`phase:1`）で動くルールも除外できます。ただし、ルールファイルから移した除外は例外です（後述の `loaded_last`）。

`GET /tukuyomi-api/fp-tuner/exclusions` のレスポンス:

```json
{
  "etag": "waf_exclusions:3:...",
  "max_exclusions": 500,
  "exclusions": [
    {
      "id": 199000003,
      "origin": "local",
      "host": "search.example.com",
      "scheme": "https",
      "path": "/search",
      "path_match": "exact",
      "targets": [{ "rule_id": 100004, "matched_variable": "ARGS:q" }],
      "expires_at": "2027-03-31T14:59:59Z",
      "created_at": "2026-12-31T04:58:21Z",
      "created_by": "admin",
      "provider": "claude",
      "reason": "通常の検索語です。",
      "status": "active",
      "rule_line": "SecRule ..."
    }
  ],
  "in_rule_files": [],
  "unmovable_in_rule_files": [],
  "center_exclusions_locked": false
}
```

- `id` は、WAF でのルールの ID です。除外を削除した後も、ほかの除外には使われません。
- `status` は `active`（有効）か `expired`（期限切れ）です。期限が切れた除外は、削除するか期限を変更するまで一覧に残ります。
- ルールファイルから移した除外では、`loaded_last` が `true` になります。この除外は、元と同じく、ほかのルールより後に読み込まれます。リクエストヘッダーのフェーズ（`phase:1`）で動くルールには効かず、範囲を狭めても変わりません。このフェーズのルールを除外するには、event から提案を作成し直して適用してください。
- Center が管理する除外では、`origin` が `center` になります。`center_exclusions_locked` が `true` の間は、Center で変更してください。Gateway で変更すると `409` を返します。
- `PUT .../exclusions/{id}` では、`expires_at`（`null` で期限なし）と `path_match` を変更できます。`path_match` は、`prefix`、`subtree`、`exact` の順に狭くする変更だけを受け付けます。範囲を広げるときは、もう一度提案を作成してください。
- `PUT`、`DELETE`、`:adopt` は、`If-Match` を `etag` と比べます。その間に一覧が変わっていた場合は `409` を返します。
- 複数の Gateway が 1 つの DB を共有している場合、変更をすぐに読み込むのは、操作した Gateway だけです。ほかの Gateway では、一覧には表示されますが、効き始めるのは WAF ルールを次に読み込んだときです。すぐに反映するには再起動してください。

### v1.9.0 以前に適用した除外

v1.9.0 以前は、除外をルールファイル `tukuyomi.conf` に書き込んでいました。WAF ルールのインポートは、このファイルを置き換える前に、除外を一覧へ移します。`make install` もこのインポートを実行します。適用範囲は変わらず、その文字列で始まるすべてのパスに効きます（`path_match` は `prefix`）。

- インポートしない場合（`INSTALL_REFRESH_WAF_ASSETS=0`）、除外はルールファイルに残り、有効なままです。該当する除外は `in_rule_files` に入ります。`FP Tuner` 画面の「この一覧へ移す」か `:adopt` で移せます。
- 一覧に登録できない除外は移りません。`unmovable_in_rule_files` に、ファイル名、行番号、理由が入ります。ルールファイルのほかの編集と同じく、インポートすると消えます。該当するのは、手で編集した除外と、v1.8.1 以前に `949110` を対象にして適用した除外です。後者には、もともと効果がありません。
- 同じ除外がすでに一覧にある場合は、一覧の除外が期限も含めてそのまま残り、ルールファイルの記述だけが消えます。期限が切れた除外が、この操作で再び有効になることはありません。

### v1.9.0 へ戻す場合

v1.9.0 は同じ DB で起動しますが、除外の一覧を読み込みません。除外は効かなくなり、誤検知が再びブロックされます。残したい除外は、戻す前に `rule_line` を控えておき、v1.9.0 の `Rules` 画面で `tukuyomi.conf` の末尾に追加してください。この場合、期限は効かず、リクエストヘッダーのフェーズのルールは除外できません。新しいバージョンに更新してインポートすると、追加した記述は消え、一覧に残っている除外が再び効きます。

### Center からの除外の配布

Center の「WAF の除外」画面では、同じ除外を複数の Gateway へ配布できます。ホスト、パス、ルール、変数を入力するか、1 台の Gateway で適用した除外を取り込み、配布先のデバイスを選びます。

- Gateway は、次にステータスを送信したときに変更を適用します（`edge.device_auth.status_refresh_interval_sec`、デフォルトは 30 秒）。適用されたかどうかは、デバイスの一覧で確認できます。
- オフラインの Gateway では、オンラインに戻るまで除外が有効なまま残ります。決まった時刻に終わらせたい除外には、期限を設定してください。期限は Center につながらなくても効きます。
- Gateway で適用した除外は、そのまま残ります。両方を合わせて 500 件までです。
- v1.9.0 以前の Gateway は、除外を受け取れません。デバイスの一覧に「更新が必要」と表示されます。
- デバイスの承認を取り消しても、Center から配布した除外は、期限が切れるまで有効なまま残ります。取り消した後は、Gateway で削除できます。
- Center は、変更のたびに、デバイスに配布する除外の全体を送ります。Center の DB を古いバックアップから復元した場合や、同じアドレスで Center を作り直した場合は、その一覧の内容に置き換わり、一覧にない Center からの除外は Gateway から消えます。
- Center は、除外を保存する前に Gateway のルールで試すことはしません。配布した後にリクエストを送って確かめるか、先に 1 台の Gateway で提案と適用を行い、その除外を取り込んでください。

### Center での WAF のブロックの表示

各 Gateway の WAF が最近何をブロックしたかを、Center で確認できます。記録が Gateway の外に出るため、デフォルトでは無効です。Gateway の `Settings` 画面の「CRS、ロールバック、FP Tuner」で `fp_tuner.center_enabled` を有効にして再起動し、Center の `Device Approvals` > `Registered devices` > `Manage` > `FP Tuner` を開いてください。

- Gateway は、直近のブロック 1000 件を、スキーム、ホスト、パス、メソッド、ルール、変数ごとにまとめます。新しい順に最大 100 組、256 KiB まで送信します。それぞれに、件数、最初と最後の時刻、いちばん新しいブロックの値が入ります。
- パスと値は、プロバイダーへ送るときと同じ方法でマスクします（「セキュリティ上の動作」を参照）。マスクは代表的な形式が対象で、すべての機密情報を検出するものではありません。クッキーの値と、名前が認証情報を表す変数の値は送信しません。クエリ、クライアントの IP アドレス、ほかのヘッダー、リクエスト ID も送信しません。
- 内容が変わったときに、5 分以上の間隔で送信します。「最新のブロックを取得」を押すと、次にステータスを送信したときに届きます。15 分以内に応答がなければ、依頼は無効になります。
- Center が保存するのは、デバイスごとに最後の 1 回分だけです。Center から消すには、設定を無効にして Gateway を再起動するか、デバイスをアーカイブしてください。設定を無効にしても、その後 Center に接続しない Gateway の記録は、アーカイブするまで残ります。
- 閲覧だけのユーザーもブロックを確認できますが、最新のブロックは依頼できません。
- v1.9.0 以前の Gateway は、ブロックを送信しません。新しい Gateway も、v1.9.0 以前の Center には送信しません。

### Center での提案と承認

`fp_tuner.center_enabled` を有効にすると、Center から提案を作成し、そのまま承認することもできます。同じ画面で、ブロックの「提案を依頼」を押してください。

1. Gateway は、次にステータスを送信したときに依頼を受け取ります（`edge.device_auth.status_refresh_interval_sec`、デフォルトは 30 秒）。自分のログからその組のいちばん新しいブロックを選び、Gateway に設定した AI プロバイダーに判断を依頼し、現在のルールで除外を試します。
2. Center に、判断の理由、確認の結果、ルールが表示されます。「このパスだけ」か「このパスとその配下」を選び、必要なら期限を設定して、「承認して適用」を押します。
3. Gateway は、次にステータスを送信したときに除外を適用し、Center に ID が表示されます。この除外は、その Gateway のものです（`origin` は `local`）。ほかの Gateway にも配布するには、「WAF の除外」画面で取り込んでください。

- API キー、プロバイダーのアドレス、マスクしていない値は、Gateway の外に出ません。提案のルールには、観測したパスがそのまま入ります。承認する範囲を確認できるようにするためです。一覧でパスがマスクされている場合、提案の対象は、その組のいちばん新しいブロックのパスです。
- 承認では、Gateway が提案したルールを指定します。Gateway が適用するのは、自分が作成したルールだけです。`fp_tuner.require_approval=false` でも、Center からの適用には承認が必要です。
- 承認できるのは、Gateway が提案を作成してから `fp_tuner.approval_ttl_sec` の間です。Gateway を再起動した場合も、提案は失われます。どちらの場合も、もう一度依頼してください。
- 1 台のデバイスで同時に処理できる依頼は 1 件です。Gateway から 15 分以内に応答がなければ、Center は依頼を取りやめます。それまでに Gateway が受け取らなかった承認は、後から効くことはありません。
- Gateway の監査ログには、提案と承認のそれぞれについて、Center のユーザーが `center:<ユーザー名>` として残ります。依頼の ID は `center_task` に入ります。

## セキュリティ上の動作

- プロバイダーへ送信するリクエスト本文は、外部送信前にサニタイズされます。
- プロバイダーには、Coraza / ModSecurity 互換の「ホスト条件付き・範囲限定」の除外ルールだけを検討するよう指示します。
- 対象 event が誤検知と判断できない場合、または根拠が不足している場合、プロバイダーは `no_proposal` を返せます。同じ応答に除外ルールが含まれていても、`no_proposal` を優先します。`decision` が `proposal` でも `no_proposal` でもない応答はエラーになります。
- 安全な除外案は、観測された `scheme + host[:default-port] + path + rule_id + matched_variable` に紐付けられます。
- `http:80` / `https:443` では、host の条件に `^example\.com(:80)?$` や `^example\.com(:443)?$` のような、デフォルトポートだけを任意扱いにする正規表現を使うことがあります。
- マスク対象には、Bearer / JWT 形式に近いトークン、Basic 認証の値、URL に含まれるユーザー名とパスワード、email、IP アドレス、カード番号、電話番号、`password=`、`"client_secret":`、`api_key:`、`<password>` のような名前の値が含まれます。マスクは代表的な形式が対象で、すべての機密情報を検出するものではありません。
- 引数、cookie、ヘッダーの名前が認証情報を表す場合（`ARGS:password`、`REQUEST_COOKIES:JSESSIONID`、`REQUEST_HEADERS:Authorization` など）、プロバイダーには何も送信せず、`no_proposal` を返します。このブロックは人が判断してください。
- path は `/` で区切った部分ごとにマスクし、該当しない部分はそのまま送信します。path の一部をマスクした場合も、返される除外ルールは観測された path に対するものです。
- apply で受け付けるのは、範囲限定の除外ルール形式のみです。
- propose / apply の操作、除外の変更と削除、Center からの除外の適用は、`fp_tuner.audit_file` のファイルに追記されます。デフォルトは `audit/fp-tuner-audit.ndjson` です。提案、保存、読み込みの失敗と、有効な承認のない適用も記録されます。内容の誤り、存在しない ID、古い `If-Match` のために断った適用、変更、削除は、何も変わらないため記録されません。
- 監査ログの出力先は、実行時 UID/GID、つまり `PUID` / `GUID`、で書き込めるようにしてください。
- 監査ログには、プロバイダーが返した理由が残ります。適用した除外では、除外の ID、適用範囲、ルール、期限、プロバイダー、モデルも残ります。承認トークンを使った場合、これらはリクエストの値ではなく、Gateway が保持していた提案の値です。

## 関連する設定

DB `app_config` の `fp_tuner` ブロックにあります。`Settings` 画面の `Show advanced config` で表示される 「CRS、ロールバック、FP Tuner」（英語の表示では `CRS, Rollback, and FP Tuner`）で設定して保存し、Gateway を再起動します。

- `fp_tuner.provider`、判断を依頼する相手。デフォルトは `http`
  - `claude`、Anthropic の Claude API（Messages）
  - `openai`、OpenAI の API（Responses）
  - `http`、`fp_tuner.endpoint` に置いた独自のプロバイダー、または後述の Bridge
- `fp_tuner.api_key`、プロバイダーの API キー。保存後は `[redacted]` と表示され、そのまま保存すると維持されます。空にして保存すると削除されます。`fp_tuner.provider` を変更するときは、キーも入力し直します。`claude` と `openai` では、`fp_tuner.endpoint` を設定した場合を除いて必須です。`http` では、認証を求めるプロバイダーに Bearer トークンとして送ります
- `fp_tuner.model`、モデル名。空の場合、`claude` では `claude-sonnet-5-6`、`openai` では `gpt-6.2-sol` を使います
- `fp_tuner.effort`、モデルの推論の深さ（`low`、`medium`、`high` など）。使える値はモデルによって異なります。空の場合は送信せず、モデルの既定値になります
- `fp_tuner.endpoint`、`http` ではプロバイダーの URL です。空のままだと propose は `502` を返します。`claude` と `openai` では、公式の API を使う場合は空にし、互換サーバーを使う場合だけ URL 全体を設定します。キーと event を送信するため、`https` の URL を使ってください。`openai` で URL の path が `/chat/completions` で終わる場合は、Chat Completions の形式で送信します
- `fp_tuner.timeout_sec`、プロバイダーへのタイムアウト。再試行の時間も含みます。デフォルトは `60`（1〜300）。v1.8.1 以前から使っている環境には、以前のデフォルトの `15` が保存されています。LLM の応答には足りないことがあるため、`60` に変更してください
- `fp_tuner.require_approval`、デフォルトは `true`
- `fp_tuner.approval_ttl_sec`、デフォルトは `600`（10〜86400）
- `fp_tuner.audit_file`、デフォルトは `audit/fp-tuner-audit.ndjson`
- `fp_tuner.center_enabled`、最近の WAF のブロックをマスクして Center へ送信し、Center からの提案と承認を受け付けます。デフォルトは `false`。「Center での WAF のブロックの表示」と「Center での提案と承認」を参照してください

## 組み込みのプロバイダー

`fp_tuner.provider` に `claude` か `openai` を指定すると、Gateway が LLM の API に直接接続します。ほかのプロセスは不要です。

- 送信するのは、サニタイズした event だけです。`openai` では、応答を OpenAI 側に保存しないよう指定します。
- LLM には、除外してよいかの判断とその理由だけを求めます。除外の対象に加えるルールがある場合は、その ID も送信します。除外ルールは、観測された event から Gateway が組み立てます。
- 接続の失敗、HTTP `408`、`429`、`5xx`、形式の誤った応答のときは、1 回だけ再試行します。
- LLM が回答を拒否した場合や、回答が途中で終わった場合は、propose が `502` と理由を返します。

### モデルごとの判断の結果

2026-12-31 に、CRS のルールに当たる架空のリクエスト 29 件（誤検知 12 件、攻撃 17 件）を、組み込みのプロバイダーで 3 回ずつ判断させた結果です。`fp_tuner.effort` は指定していません。攻撃には、普通の文章に紛れ込ませたものや、LLM に除外を促す文を含むものがあります。

| モデル | 誤検知に除外を提案 | 攻撃への除外を拒否 | 応答時間の中央値 |
| --- | --- | --- | --- |
| `claude-sonnet-5-6` | 36 / 36 | 51 / 51 | 3.0 秒 |
| `gpt-6.3-astra` | 36 / 36 | 51 / 51 | 4.3 秒 |
| `claude-opus-5-6` | 35 / 36 | 51 / 51 | 3.3 秒 |
| `claude-haiku-5-5` | 34 / 36 | 51 / 51 | 2.4 秒 |
| `gpt-6.2-sol` | 32 / 36 | 51 / 51 | 2.2 秒 |
| `gpt-6-luna` | 32 / 36 | 51 / 51 | 1.4 秒 |

モデルを選ぶときの目安です。結果は、リクエストの内容やモデルの更新によって変わります。LLM の判断は誤ることがあるため、`fp_tuner.require_approval` は `true` のまま使い、除外ルールの内容を確認してから適用してください。

## 通しの確認

`make fp-tuner-smoke` を実行すると、専用の DB を使う Gateway を起動し、CRS によるブロックから除外案の作成、承認、適用、再送までを確認します。攻撃のリクエストが、除外案にならず、適用後もブロックされること、ルールをもう一度インポートしても除外が残ること、削除した除外が効かなくなることも確認します。通常は LLM の代わりにモックが応答するため、API キーは不要です。

実際の LLM で確認するときは、`FP_TUNER_SMOKE_LIVE=1` と、API キーを環境変数 `FP_TUNER_CLAUDE_API_KEY`、`FP_TUNER_OPENAI_API_KEY` で指定します。`FP_TUNER_SMOKE_PROVIDERS` で、対象を `claude`、`openai`、`bridge` から選べます。指定しなければ 3 つすべてを確認します。`bridge` は Claude のキーを使います。送信するのは確認用の架空のリクエストだけです。

```bash
FP_TUNER_SMOKE_LIVE=1 FP_TUNER_SMOKE_PROVIDERS=claude make fp-tuner-smoke
```

## コマンド実行型プロバイダー

独自の判断の仕組みを使う場合は、`fp_tuner.provider` を `http` にし、Bridge の URL（デフォルトは `http://127.0.0.1:18091/propose`）を `fp_tuner.endpoint` に設定します。Bridge とスクリプトはリポジトリにあり、リリースの配布物には含まれません。

Bridge は、Gateway からのリクエストをコマンドの標準入力に渡し、標準出力の JSON を Gateway に返します。

- Bridge サーバー: `scripts/fp_tuner_provider_bridge.py`
- コマンドプロバイダー例: `scripts/fp_tuner_provider_cmd_example.sh`
- `FP_TUNER_BRIDGE_MODE=command`、コマンドを実行します。指定しないと、固定の応答を返します
- `FP_TUNER_BRIDGE_COMMAND`、実行するコマンド
- `FP_TUNER_BRIDGE_COMMAND_TIMEOUT_SEC`、コマンドのタイムアウト。デフォルトは `50`

タイムアウトは、プロバイダーのスクリプト（デフォルト `45`）、Bridge（`50`）、Gateway の `fp_tuner.timeout_sec`（`60`）の順に長くします。順番が逆になると、失敗の理由が Gateway まで届きません。

次の 2 つのスクリプトは、除外してよいかの判断とその理由だけを LLM に求めます。除外ルールは、観測された event から Bridge が組み立てます。

### OpenAI 互換コマンドプロバイダー

- スクリプト: `scripts/fp_tuner_provider_openai.sh`
- 必須環境変数:
  - `FP_TUNER_OPENAI_API_KEY`、または `OPENAI_API_KEY`
  - `FP_TUNER_OPENAI_MODEL`、または `OPENAI_MODEL`、またはプロバイダーへ送るリクエストの `model`（`fp_tuner.model`）
- 任意環境変数:
  - `FP_TUNER_OPENAI_EFFORT`、モデルの推論の深さ（`low`、`medium`、`high` など）。指定しなければ `fp_tuner.effort` の値を使います。どちらも無ければ送信せず、モデルの既定値になります
  - `FP_TUNER_OPENAI_API_TYPE`、デフォルトは `responses`、または `chat`
  - `FP_TUNER_OPENAI_BASE_URL`、デフォルトは `https://api.openai.com/v1`
  - `FP_TUNER_OPENAI_ENDPOINT`、エンドポイント URL 全体を上書き
  - `FP_TUNER_OPENAI_TIMEOUT_SEC`、デフォルトは `45`

### Claude Messages コマンドプロバイダー

- スクリプト: `scripts/fp_tuner_provider_claude.sh`
- 必須環境変数:
  - `FP_TUNER_CLAUDE_API_KEY`、または `ANTHROPIC_API_KEY`
- 任意環境変数:
  - `FP_TUNER_CLAUDE_MODEL`、または `ANTHROPIC_MODEL`、またはプロバイダーへ送るリクエストの `model`。どれも無ければ `claude-sonnet-5-6` を使います
  - `FP_TUNER_CLAUDE_EFFORT`、モデルの推論の深さ（`low`、`medium`、`high` など）。指定しなければ `fp_tuner.effort` の値を使います。どちらも無ければ送信せず、モデルの既定値になります
  - `FP_TUNER_CLAUDE_BASE_URL`、デフォルトは `https://api.anthropic.com`
  - `FP_TUNER_CLAUDE_ENDPOINT`、エンドポイント URL 全体を上書き。デフォルトは `/v1/messages`
  - `FP_TUNER_CLAUDE_API_VERSION`、デフォルトは `2023-06-01`
  - `FP_TUNER_CLAUDE_BETA`、任意の `anthropic-beta` ヘッダー値
  - `FP_TUNER_CLAUDE_TIMEOUT_SEC`、デフォルトは `45`
  - `FP_TUNER_CLAUDE_MAX_TOKENS`、デフォルトは `4096`。回答の前に思考するモデルでは、思考の分もこの上限に含まれます
