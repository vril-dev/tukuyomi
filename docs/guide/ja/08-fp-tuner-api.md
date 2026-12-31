# 第8章　FP Tuner API と AI 連携

第7章では operator が **手で** WAF 誤検知を tune するフローを扱いました。
本章では、tukuyomi が提供する **FP Tuner（False-Positive Tuner）** を扱います。
FP Tuner は、観測された WAF block event が誤検知かどうかを AI provider に
判断させ、**安全に scope された Coraza exclusion rule** を Gateway が組み立て、
operator の承認のもとで適用する仕組みです。

![FP Tuner 画面](../../images/ui-samples/10-fp-tuner.png)

本章で扱うのは v1 の API contract です。Coraza の false-positive exclusion tuning
flow について、Propose と Apply の 2 つの endpoint、approval token、audit、
OpenAI / Claude との接続の設定、独自の provider をつなぐ command provider までを
まとめます。

## 8.1　なぜ FP Tuner が要るのか

第7章のフローを真面目に踏むと、誤検知 1 件あたりに **証跡採取・影響範囲の
切り分け・狭い rule の起案・検証** という相応の手間がかかります。誤検知の
ほとんどは、見ればわかる「特定 host・特定 path・特定 parameter で発火する、
特定 rule_id」の組み合わせなのに、**毎回ゼロから rule を書くのは割に合わない**
という現実があります。

FP Tuner は、

- 観測された block event を入力として渡す
- AI provider が誤検知かどうかを判断し、Gateway が **scoped exclusion rule** を
  組み立てて、効き目を確かめる
- operator が **承認** したうえで apply する。適用した除外は一覧で管理し、期限を
  付けたり、削除したりできる

という 3 ステップに圧縮します。AI が rule を書いたり、書き換えたりすることはなく、
**承認なしの apply は本番反映できない** のが基本契約です。

## 8.2　Endpoints

FP Tuner v1 の中心になるのは、次の 2 つの endpoint です。

- `POST /tukuyomi-api/fp-tuner/propose`
- `POST /tukuyomi-api/fp-tuner/apply`

`propose` は AI provider の判断をもとに proposal を作る、`apply` はそれを
実環境に適用する、という分担です。適用した除外は
`/tukuyomi-api/fp-tuner/exclusions` で一覧、変更、削除できます（8.5 節）。

## 8.3　Propose

### 8.3.1　Request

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

注意点:

- `event` は **optional** です。省略した場合、server は DB `waf_events`
  から最新の `waf_block` event を探します。
- **unknown field は reject** されます。
- 除外の対象は、request を **検知した rule** です。CRS を使うと、event の
  `rule_id` は anomaly score の合計を判定する `949110` になります。`event` を
  省略したときと `FP Tuner` 画面で event を選んだときは、`matched_rule_id` を
  使います。`event` を自分で書くときは、`rule_id` に `matched_rule_id` の値を
  指定してください。
- **apply しても効果のない proposal は作らず、`422` を返します**。anomaly score を
  判定する rule と、名前に rule へ書けない文字を含む variable が該当します。
  条件の詳細は `docs/operations/fp-tuner-api.ja.md` にあります。
- provider は、安全な scoped Coraza exclusion proposal を **1 件**、または
  明示的な `no_proposal` を返す前提で動きます。

### 8.3.2　Response（proposal あり）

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
    "reason": "HTTP FP tuner flow の provider-generated response.",
    "confidence": 0.84,
    "rule_line": "SecRule REQUEST_HEADERS:Host \"@rx ^search\\.example\\.com(:443)?$\" \"id:190123456,phase:1,pass,nolog,t:lowercase,chain,msg:'tukuyomi fp_tuner scoped exclusion'\"\nSecRule REQUEST_FILENAME \"@streq /search\" \"ctl:ruleRemoveTargetById=100004;ARGS:q\"",
    "rule_line_subtree": "SecRule REQUEST_HEADERS:Host \"@rx ^search\\.example\\.com(:443)?$\" \"id:190654321,phase:1,pass,nolog,t:lowercase,chain,msg:'tukuyomi fp_tuner scoped exclusion'\"\nSecRule REQUEST_FILENAME \"@rx ^/search(?:/|$)\" \"ctl:ruleRemoveTargetById=100004;ARGS:q\""
  }
}
```

ポイントは次のとおりです。

- `approval.required=true` の場合、**simulate しない apply には
  `approval_token` が必要** です。
- `proposal.rule_line` は `SecRule` の chain です。host を narrow に
  match させ、`@streq /search` で path を絞り、`ctl:ruleRemoveTargetById`
  で **対象 rule の対象 variable だけ** を外しています。
- `proposal.rule_line` は観測された path **だけ**、`proposal.rule_line_subtree` は
  その path と **配下のすべての path** に効きます。画面では、承認の前にどちらかを
  選びます。どちらも、`/search-internal` のように名前が似た path には効きません。
- `confidence` は provider が返す主観 score です。これだけで自動 apply は
  しません（承認の根拠の 1 つ）。

**承認の前に、除外の効き目を確認できます。** Gateway は LLM に依頼する前に、観測
された値を含む request を組み立て、除外を加えた rule で検査して、結果を `check` に
入れます。`FP Tuner` 画面では proposal の上に表示されます。

- 除外を適用すると **通るか、まだ block されるか** が分かります。
- 同じ値を別の rule も block する場合は、その rule も同じ proposal に加わります。
  **1 回の承認** でまとめて適用できます。
- 除外の **適用範囲** が分かります。配下も含めて `/` を除外すると、その host 全体に
  効きます。
- その除外で **新たに通ってしまう攻撃の例** が表示されます。例えば「SQL インジェク
  ション（常に真の条件）」と出た場合は、その parameter を安全に扱う実装かどうかを
  確認してから承認してください。

項目の詳細は `docs/operations/fp-tuner-api.ja.md` にあります。

### 8.3.3　Response（`no_proposal`）

provider が「安全な exclusion を正当化する根拠が無い」と判断した場合は、
proposal を返さず、`no_proposal` を返します。

```json
{
  "ok": true,
  "contract_version": "fp_tuner.v1",
  "mode": "http",
  "source": "request",
  "approval": { "required": false },
  "input": { /* 上と同じ */ },
  "no_proposal": {
    "decision": "no_proposal",
    "reason": "この event には安全な Coraza scoped exclusion を正当化する根拠が不足しています。",
    "confidence": 0.12
  }
}
```

これは「block は妥当である」「事実上の攻撃 pattern かもしれない」「scope が
切れない」といった場合に返ります。**FP Tuner は無理に exclusion を作ら
ない**、というのが安全側の基本動作です。

## 8.4　Apply

### 8.4.1　Request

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

注意点:

- **`simulate` の default は `true`** です。明示的に `false` にしない限り、
  本番反映はされません。
- `rule_line` は **strict な allow-list pattern** で validation されます。
  許容されるのは scoped exclusion 形式のみです。任意の `SecRule` を流し込む
  ような使い方はできません。
- `fp_tuner.require_approval=true` かつ `simulate=false` の場合は、
  **`approval_token` が必須** です。
- `expires_at` に時刻（RFC 3339）を指定すると、除外に **期限** を付けられます。
  省略した場合は期限なしです。

### 8.4.2　Response（simulate）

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

simulate では何も保存されません。`preview_etag` は、適用した場合の内容を
区別するための弱 etag です。real apply で返る `etag` とは別の値なので、
`If-Match` には使えません。

### 8.4.3　Response（real apply）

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

`hot_reloaded=true` は、WAF が除外を読み込み直したことを表します。
`exclusion_id` は、適用した除外の ID です。`target_path` と `reloaded_file` は
v1.9.0 以前の client のために残してある項目で、除外の保存先には影響しません。

## 8.5　適用した除外の管理

適用した除外は、rule file ではなく **専用の一覧** として DB に保存されます。
`FP Tuner` 画面の「適用した除外」で、適用範囲、対象の rule、期限、適用した人と
日時、AI provider が返した理由を確認できます。

- **`make install` や CRS の更新でも消えません。** Center から rule を割り当てた
  場合も残ります。
- **期限の変更と削除** ができます。パスの範囲は狭くする変更だけができます。広げる
  ときは、もう一度 propose から始めます。
- WAF は除外を CRS より先に読み込むため、request header の phase（`phase:1`）で
  動く rule も除外できます。ただし、v1.9.0 以前の除外を移したものは、この phase の
  rule には効きません。範囲を狭めても同じです。
- 期限が切れた除外は、その時刻から効かなくなります。再起動や再読み込みは要りません。

v1.9.0 以前に適用した除外は、`tukuyomi.conf` に書き込まれています。更新のときに
`make install` を実行すると、**適用範囲を変えずに** この一覧へ移ります。v1.9.0 以前の
除外は、`/search` なら `/search-internal` にも効く形です。移した後に、画面で範囲を
狭めることを勧めます。

v1.9.0 へ戻すと、この一覧は読み込まれず、誤検知が再びブロックされます。戻す場合の
手順は `docs/operations/fp-tuner-api.ja.md` にあります。

### 8.5.1　Center から複数の Gateway へ配布する

同じ application を複数の Gateway で公開しているときは、Center の「WAF の除外」
画面から、同じ除外をまとめて配布できます。1 台の Gateway で propose と apply を
済ませ、効き目を確かめてから、その除外を Center に **取り込んで** ほかの Gateway へ
配布する流れを勧めます。

- 配布した除外は Center が管理します。Gateway の画面では変更も削除もできません。
- Gateway は、次に status を送信したときに変更を適用します。**offline の Gateway では、
  online に戻るまで除外が有効なまま残ります。** 決まった時刻に終わらせたい除外には、
  期限を設定してください。
- v1.9.0 以前の Gateway は受け取れません。先に Gateway を更新してください。

### 8.5.2　Center で各 Gateway のブロックを確認する

各 Gateway の WAF が最近何をブロックしたかも、Center で確認できます。ホスト、パス、
メソッド、rule、変数ごとにまとめて表示します。デバイスのメニューの `FP Tuner` を
開いてください。

記録が Gateway の外に出るため、**default では無効** です。Gateway で
`fp_tuner.center_enabled` を有効にして再起動します。パスと値は、AI provider へ送る
ときと同じ方法で mask し、query、client の IP address、request ID は送りません。
mask は代表的な形式が対象で、すべての機密情報を検出するものではありません。Center の
運用者に記録を見せてよいかを、先に確認してください。

設定を無効にすると、Gateway が次に Center へ接続したときに、Center の記録は消えます。

### 8.5.3　Center で提案を作成して承認する

同じ画面から、Gateway にサインインせずに、提案から適用までを進められます。

1. ブロックの「提案を依頼」を押します。Gateway が、自分に設定された AI provider に
   判断を依頼し、現在の rule で除外を試します。
2. 理由、確認の結果、rule を読みます。パスの範囲と期限を選んで「承認して適用」を
   押すか、却下します。
3. Gateway が除外を適用し、その ID を Center に知らせます。

Gateway は、次に status を送信したときにそれぞれの依頼を受け取るため、全体で数分
かかります。API key と mask していない値は **Gateway の外に出ません**。Gateway が
適用するのは、**自分が提案した rule だけ** です。承認した Center のユーザーは、
Gateway の audit log に残ります。

この除外は、その Gateway だけのものです。効き目を確かめてから、「WAF の除外」画面で
取り込み、ほかの Gateway へ配布してください（8.5.1 項）。

## 8.6　Security Behavior

FP Tuner の安全側の挙動は次のとおりです。

- **provider に渡す request payload は、外部送信前に sanitize される**。
- provider には、Coraza / ModSecurity-compatible な **host-aware scoped
  exclusion** だけを考えるように明示する。
- credible な false positive でないと判断した場合、または根拠不足の場合、
  provider は **`no_proposal` を返す前提**。
- 安全な proposal scope は、observed の `scheme + host[:default-port] +
  path + rule_id + matched_variable` に bind する。
- `http:80` / `https:443` のとき、host scope は `^example\.com(:80)?$` /
  `^example\.com(:443)?$` のような **narrow な optional-default-port regex**
  を使うことがある。
- mask 対象には次が含まれる: bearer / JWT-like token、Basic 認証の値、URL に
  含まれるユーザー名とパスワード、email、IP address、カード番号、電話番号、
  `password=` や `"password":` のような名前の値。mask は代表的な形式が対象で、
  すべての機密情報を検出するものではない。
- `ARGS:password` や `REQUEST_HEADERS:Authorization` のように、名前が認証情報を
  表す場合は、**provider に何も送らず** `no_proposal` を返す。人が判断する。
- path は `/` で区切った部分ごとに mask し、該当しない部分は
  そのまま送る。path の一部を mask した場合も、返される rule は観測された path に
  対するもの。
- **apply で受け付けるのは scoped exclusion format だけ**。任意の rule
  insertion はできない。
- propose / apply の action と、除外の変更、削除、Center からの適用は、
  **`fp_tuner.audit_file`**（default `audit/fp-tuner-audit.ndjson`）へ追記される。
  provider が返した理由も残る。
- audit path は runtime UID / GID（`PUID` / `GUID`）で書き込めるよう設定
  すること。

## 8.7　Related Settings

propose を使うには、判断を依頼する AI を `Settings` 画面で設定します。`Show
advanced config` を開き、「CRS、ロールバック、FP Tuner」（英語の表示では `CRS,
Rollback, and FP Tuner`）で次の値を入力して保存し、Gateway を再起動します。

| 設定 | default | 用途 |
|---|---|---|
| `fp_tuner.provider` | `http` | `claude`（Claude API）、`openai`（OpenAI の API）、`http`（独自の provider） |
| `fp_tuner.api_key` | 空 | provider の API key。`claude` と `openai` では必須（endpoint を設定した場合を除く）。保存後は `[redacted]` と表示され、そのまま保存すると維持される |
| `fp_tuner.model` | 空 | モデル名。空の場合、`claude` は `claude-sonnet-5-6`、`openai` は `gpt-6.2-sol` |
| `fp_tuner.effort` | 空 | モデルの推論の深さ。`low`、`medium`、`high` など。空の場合はモデルの既定値 |
| `fp_tuner.endpoint` | 空 | `http` では provider の URL（必須）。`claude` と `openai` では、互換 server を使うときだけ URL 全体を入力する |
| `fp_tuner.timeout_sec` | `60` | provider への timeout（秒、1〜300）。再試行の時間も含む |

`claude` か `openai` を選ぶと、Gateway が LLM の API に直接つながります。ほかの
process は要りません。送るのは sanitize した event だけで、LLM には「除外して
よいか」の判断とその理由だけを求めます。**rule は Gateway が event から組み立てる**
ため、LLM が書いた rule が適用されることはありません。

モデルは、まず既定のままで試してください。架空の request 29 件を 3 回ずつ判断させた
試験（2026-12-31）では、OpenAI と Claude の 6 モデルとも、攻撃への除外をすべて
拒否しました。誤検知に除外を提案した割合は、モデルによって 89〜100% です。モデル
ごとの結果は `docs/operations/fp-tuner-api.ja.md` にあります。LLM の判断は誤る
ことがあるので、**承認の前に rule の内容を確認する** 運用は変わりません。

v1.8.1 以前から使っている環境には、`fp_tuner.timeout_sec` の以前の既定値の 15 秒が
保存されています。LLM の応答には足りないことがあるため、60 秒に変更してください。

自社の判定 system を使うときは、`http` を選び、8.9 節の bridge か独自の provider の
URL を endpoint に設定します。

承認、audit、Center の設定は次の 4 つです。DB `app_config` の `fp_tuner` block に
あります。

| 設定 | default | 用途 |
|---|---|---|
| `fp_tuner.require_approval` | `true` | apply に approval token を必須にするか |
| `fp_tuner.approval_ttl_sec` | `600` | approval token の有効期間（秒、10〜86400） |
| `fp_tuner.audit_file` | `audit/fp-tuner-audit.ndjson` | audit 出力先 |
| `fp_tuner.center_enabled` | `false` | 最近の WAF のブロックを mask して Center へ送り、Center での提案と承認を受け付けるか |

approval token を切ると、operator が承認なしで apply を投げられます。本番
運用では **`true` のまま運用するのが安全側既定** です。

## 8.8　通しの確認

`make fp-tuner-smoke` は、専用の DB を使う Gateway を起動し、CRS による block から
propose、承認、apply、再送までを確認します。攻撃の request が proposal にならず、
apply の後も block されること、rule をもう一度 import しても除外が残ること、削除した
除外が効かなくなることも確認します。通常は LLM の代わりに mock が応答するため、
API key は不要です。

```bash
make fp-tuner-smoke
```

実際の LLM で確認するときは、`FP_TUNER_SMOKE_LIVE=1` と、環境変数
`FP_TUNER_CLAUDE_API_KEY`、`FP_TUNER_OPENAI_API_KEY` を指定します。次の例のように
`FP_TUNER_SMOKE_PROVIDERS` で対象を絞れます。送信するのは確認用の架空の request だけです。

```bash
FP_TUNER_SMOKE_LIVE=1 FP_TUNER_SMOKE_PROVIDERS=claude make fp-tuner-smoke
```

## 8.9　Command Provider

`fp_tuner.provider` を `http` にすると、独自の判定 system を **command-based
provider** としてつなげます。これは「shell command を 1 本起動して、stdin に
request を渡し、stdout で response を受け取る」という最小契約です。

`FP_TUNER_BRIDGE_MODE=command` と `FP_TUNER_BRIDGE_COMMAND` を付けて bridge を起動し、
その URL（既定は `http://127.0.0.1:18091/propose`）を endpoint に設定してください。
bridge と script は repository にあり、release の配布物には含まれません。

主な構成要素:

- Bridge server: `scripts/fp_tuner_provider_bridge.py`
- Example command provider: `scripts/fp_tuner_provider_cmd_example.sh`
- `FP_TUNER_BRIDGE_COMMAND` に provider command を指定する（`FP_TUNER_BRIDGE_MODE=command`
  のとき）
- `FP_TUNER_BRIDGE_COMMAND_TIMEOUT_SEC`（default `50`）で command の timeout を
  変えられる

timeout は、provider の script（default 45 秒）、bridge（50 秒）、Gateway の
`fp_tuner.timeout_sec`（60 秒）の順に長くします。順番が逆になると、失敗の理由が
Gateway まで届きません。

これにより、自社で持っている任意の AI / heuristic 判定 system を、
FP Tuner の provider として差し込めます。

次の 2 つの script は、除外してよいかの判断とその理由だけを LLM に求めます。
exclusion rule は、観測された event から bridge が組み立てます。

### 8.9.1　OpenAI 互換の Command Provider

OpenAI 互換 API（OpenAI、Azure OpenAI、互換 endpoint を提供する各種 LLM
ゲートウェイ）を呼ぶ provider が同梱されています。

- Script: `scripts/fp_tuner_provider_openai.sh`
- Required env:
  - `FP_TUNER_OPENAI_API_KEY`（または `OPENAI_API_KEY`）
  - `FP_TUNER_OPENAI_MODEL`（または `OPENAI_MODEL`、または provider request
    の `model`）
- Optional env:
  - `FP_TUNER_OPENAI_EFFORT`（モデルの推論の深さ。`low`、`medium`、`high`
    など。指定しなければ `fp_tuner.effort` を使う）
  - `FP_TUNER_OPENAI_API_TYPE`（default `responses`、または `chat`）
  - `FP_TUNER_OPENAI_BASE_URL`（default `https://api.openai.com/v1`）
  - `FP_TUNER_OPENAI_ENDPOINT`（full endpoint URL を override）
  - `FP_TUNER_OPENAI_TIMEOUT_SEC`（default `45`）

### 8.9.2　Claude Messages の Command Provider

Anthropic Claude Messages API を呼ぶ provider も同梱されています。

- Script: `scripts/fp_tuner_provider_claude.sh`
- Required env:
  - `FP_TUNER_CLAUDE_API_KEY`（または `ANTHROPIC_API_KEY`）
- Optional env:
  - `FP_TUNER_CLAUDE_MODEL`（または `ANTHROPIC_MODEL`、または provider
    request の `model`。どれも無ければ `claude-sonnet-5-6` を使う）
  - `FP_TUNER_CLAUDE_EFFORT`（モデルの推論の深さ。`low`、`medium`、`high`
    など。指定しなければ `fp_tuner.effort` を使う）
  - `FP_TUNER_CLAUDE_BASE_URL`（default `https://api.anthropic.com`）
  - `FP_TUNER_CLAUDE_ENDPOINT`（full endpoint URL を override。default
    `/v1/messages`）
  - `FP_TUNER_CLAUDE_API_VERSION`（default `2023-06-01`）
  - `FP_TUNER_CLAUDE_BETA`（optional な `anthropic-beta` header value）
  - `FP_TUNER_CLAUDE_TIMEOUT_SEC`（default `45`）
  - `FP_TUNER_CLAUDE_MAX_TOKENS`（default `4096`。回答の前に思考する
    モデルでは、思考の分も含む）

OpenAI / Claude のどちらの場合も、provider が出力する `proposal.rule_line`
は、本章の safety contract（scoped exclusion 形式 / strict allow-list /
approval token）に従います。**FP Tuner の安全境界は provider 種別に関係なく
同じ** という点が、本章で押さえておきたい設計ポイントです。

## 8.10　ここまでの整理

- FP Tuner は **AI が誤検知かどうかを判断し、Gateway が exclusion rule を
  組み立てて試し、operator が承認して apply する** 仕組み。
- propose / apply の 2 endpoint は **strict allow-list / approval token /
  audit ログ** で守る。
- OpenAI と Claude には Gateway が直接つながり、独自の provider にも差し替え
  られる。
- 適用した除外は専用の一覧に残り、期限の設定と削除ができる。Center からは複数の
  Gateway へ配布できる。
- 安全側 default は `simulate=true` と `fp_tuner.require_approval=true`。

## 8.11　次章への橋渡し

第7章・第8章で扱ったのは、Coraza WAF の検査結果に対する後処理（誤検知への
緩和）でした。次の第9章では、tukuyomi が **WAF とは別軸で持っている
request-time の security plugin model** ── plugin の interface、
`SecurityEvent` 契約、ordering、registration、最小実装例 ── を扱います。
