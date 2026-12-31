[English](waf-tuning.md) | [日本語](waf-tuning.ja.md)

# WAF 誤検知チューニング手順

この文書は、tukuyomi + Coraza + CRS で発生した誤検知を、安全に減らすための運用手順です。

## 1. まず証跡を取る

1. 管理 API でログを取得し、`rule_id` と `path` を確認する。CRS を使うと、`waf_block` event の `rule_id` は、異常スコアの合計を判定する `949110` になる。緩和の対象は、リクエストを検知した `matched_rule_id` のルールである。
2. 同じ `req_id` を `/tukuyomi-api/logs/read?src=waf&req_id=<id>` で追跡し、クライアント条件（IP/UA/クエリ）を絞る。
3. 再現できる HTTP リクエスト（curl や E2E）を必ず残す。

## 2. 影響範囲を切り分ける

1. 単一エンドポイントだけで発生するか確認する。
2. 特定パラメータ・特定メソッドに限定されるか確認する。
3. 攻撃パターンではないと判断できる根拠（仕様、画面動作、バックエンド実装）を残す。

## 3. 緩和は狭く行う

推奨順序:

1. `Rules` 画面の基本のルールファイル（`Base WAF rules` の `tukuyomi.conf` など）に `ctl:ruleRemoveById` を書き、対象パスで対象 Rule だけを無効化する。
2. それで足りなければ、`Bypass Rules` で対象パスだけに `extra_rule` を指定する。そのパスは、基本のルールセットではなく、その snippet のルールだけで検査される。
3. 最終手段として広いパスのバイパスを使う。期限付きで実施し、後で必ず戻す。

`extra_rule` は、Coraza を前提にしたチューニング用の差し込み設定です。`extra_rule` を指定したパスでは、基本のルールセット（CRS と `tukuyomi.conf`）の代わりに、その snippet のルールだけで検査します。CRS はそのパスを検査しないので、そのパスに必要なルールはすべて snippet に書いてください。`Rules` > Advanced > `Bypass snippets` の snippet は、それを指定したパスでしか読み込まれないため、そこに書いた `ctl:ruleRemoveById` では基本のルールセットのルールを外せません。Coraza 以外の WAF engine を使っている場合は、
Coraza 用 snippet ではなく、full bypass entry か、その engine が提供するチューニング方式を使います。

Bypass Rules の JSON 例:

```json
{
  "default": {
    "entries": []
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

host scope の優先順は、完全一致の `host:port`、次に port を含まない `host`、最後に `default` です。host-specific scope は `default` と merge されず、該当 host の設定で置き換わります。

`Rules` で管理する `orders-preview.conf` の例:

```conf
SecRuleEngine On

SecRule ARGS:q "@rx (?i)(<script|union([[:space:]]+all)?[[:space:]]+select|benchmark\s*\(|sleep\s*\()" \
  "id:100001,phase:2,deny,status:403,log,msg:'suspicious search query'"
```

### リクエストボディによる誤検知

1.6.0 から、フォーム、multipart、JSON、XML のリクエストボディを検査します（`waf.request_body`）。ボディの引数が原因の遮断では、イベントの `matched_variable` がその引数（`ARGS_POST:comment` や `json.` で始まるキーなど）を指します。ボディの判定で決まったイベントには `request_body_reason` が付きます。

1. まず、その引数を対象に、基本のルールファイルに書く `ctl:ruleRemoveTargetById` でルールを調整します。`extra_rule` は、そのパスの基本のルールをすべて置き換えるので、この目的には向きません
2. 大きなアップロードを受けるエンドポイントなど、ボディを検査しないパスには、`"request_body": "skip"` を指定したバイパスエントリを追加します。そのパスの URL、ヘッダー、Cookie の検査は続きます
3. 調査中は `waf.request_body.mode = detect` にすると、ボディが原因の遮断を止めずに `waf_block_dry_run` イベントとして記録します。全ホストに効くため、期限を決めて使ってください
4. `waf.request_body.mode = off` はリクエストボディの検査をやめるもので、最終手段です

## 4. CRS設定の見直し

1. `rules/crs/crs-setup.conf` から取り込まれた DB 管理の CRS setup 設定で、Paranoia Level を確認する。
2. 初期導入時は `PL1` から開始し、段階的に上げる。
3. anomaly threshold を下げ過ぎていないか確認する。

## 5. 変更の検証

1. 誤検知が解消された再現リクエストを CI / 自動テストに追加する。
2. 代表的な攻撃ペイロード（XSS / SQLi）が引き続きブロックされることを確認する。
3. 変更後 24 時間はログを確認し、過検知や見逃しが増えていないか監視する。

## 6. 変更管理

1. チューニング内容は PR でレビューする。
2. 変更理由、対象パス、対象 Rule ID、有効期限を PR 説明に残す。
3. 一時回避を入れた場合は、削除期限を Issue として残す。
