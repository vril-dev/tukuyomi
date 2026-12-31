[English](fp-tuner-api.md) | [日本語](fp-tuner-api.ja.md)

# FP Tuner API 仕様 (v1)

この文書は、FP Tuner の API と、除外してよいかを判断するプロバイダーの仕様です。
Coraza によるブロックが誤検知と見込まれるリクエストについて、安全に範囲を絞った除外ルールを提案し、承認後に適用するまでのリクエスト / レスポンスを定義します。

## エンドポイント

- `POST /tukuyomi-api/fp-tuner/propose`
- `POST /tukuyomi-api/fp-tuner/apply`

## 1) Propose（除外案の作成）

### リクエスト

```json
{
  "target_path": "tukuyomi.conf",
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
- 適用しても効果のない除外案は作成せず、`422` を返します。該当するのは次の場合です。
  - `rule_id` が、異常スコアを判定するルール（`949110` など）である。v1.8.1 以前に記録された event には `matched_rule_id` がないため、CRS によるブロックはこれに該当します。
  - ルールがリクエストヘッダーのフェーズ（`phase:1`）で動く。CRS のこのフェーズのルールは、`tukuyomi.conf` の除外ルールより先に動きます。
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
    "target_path": "tukuyomi.conf",
    "rule_line": "SecRule REQUEST_HEADERS:Host \"@rx ^search\\.example\\.com(:443)?$\" \"id:190123456,phase:1,pass,nolog,t:lowercase,chain,msg:'tukuyomi fp_tuner scoped exclusion'\"\nSecRule REQUEST_URI \"@beginsWith /search\" \"ctl:ruleRemoveTargetById=100004;ARGS:q\""
  }
}
```

補足:

- `approval.required=true` の場合、`simulate=false` で実際に適用するには `approval_token` が必要です。
- `check` は、除外を適用した場合の動作を、Gateway が現在のルールで試した結果です。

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

除外は、観測された path で始まるすべての path に効きます。`/search` の除外は `/search/admin` と `/search-internal` にも、`/` の除外はそのホスト全体に効きます。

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
    "target_path": "tukuyomi.conf",
    "rule_line": "SecRule REQUEST_HEADERS:Host \"@rx ^search\\.example\\.com(:443)?$\" \"id:190123456,phase:1,pass,nolog,t:lowercase,chain,msg:'tukuyomi fp_tuner scoped exclusion'\"\nSecRule REQUEST_URI \"@beginsWith /search\" \"ctl:ruleRemoveTargetById=100004;ARGS:q\""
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

### レスポンス (実適用)

```json
{
  "ok": true,
  "contract_version": "fp_tuner.v1",
  "etag": "W/\"sha256:...\"",
  "hot_reloaded": true,
  "reloaded_file": "tukuyomi.conf"
}
```

## セキュリティ上の動作

- プロバイダーへ送信するリクエスト本文は、外部送信前にサニタイズされます。
- プロバイダーには、Coraza / ModSecurity 互換の「ホスト条件付き・範囲限定」の除外ルールだけを検討するよう指示します。
- 対象 event が誤検知と判断できない場合、または根拠が不足している場合、プロバイダーは `no_proposal` を返せます。同じ応答に除外ルールが含まれていても、`no_proposal` を優先します。`decision` が `proposal` でも `no_proposal` でもない応答はエラーになります。
- 安全な除外案は、観測された `scheme + host[:default-port] + path + rule_id + matched_variable` に紐付けられます。
- `http:80` / `https:443` では、host の条件に `^example\.com(:80)?$` や `^example\.com(:443)?$` のような、デフォルトポートだけを任意扱いにする正規表現を使うことがあります。
- マスク対象には、Bearer / JWT 形式に近いトークン、email、IPv4、カード番号のような長い数字、`password=` や `client_secret=` のような名前の値が含まれます。マスクは代表的な形式が対象で、すべての機密情報を検出するものではありません。
- 引数、cookie、ヘッダーの名前が認証情報を表す場合（`ARGS:password`、`REQUEST_COOKIES:JSESSIONID`、`REQUEST_HEADERS:Authorization` など）、プロバイダーには何も送信せず、`no_proposal` を返します。このブロックは人が判断してください。
- path は `/` で区切った部分ごとにマスクし、該当しない部分はそのまま送信します。path の一部をマスクした場合も、返される除外ルールは観測された path に対するものです。
- apply で受け付けるのは、範囲限定の除外ルール形式のみです。
- propose / apply の操作は、失敗した場合も含めて `fp_tuner.audit_file` のファイルに追記されます。デフォルトは `audit/fp-tuner-audit.ndjson` です。
- 監査ログの出力先は、実行時 UID/GID、つまり `PUID` / `GUID`、で書き込めるようにしてください。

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

`make fp-tuner-smoke` を実行すると、専用の DB を使う Gateway を起動し、CRS によるブロックから除外案の作成、承認、適用、再送までを確認します。攻撃のリクエストが、除外案にならず、適用後もブロックされることも確認します。通常は LLM の代わりにモックが応答するため、API キーは不要です。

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
