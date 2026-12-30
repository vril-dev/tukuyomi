# OpenAPI 許可ルール

Center は、OpenAPI の仕様書から許可リスト型の WAF ルールを作れます。仕様書にあるパスとメソッドへの要求には、宣言どおりのパラメーターが宣言どおりの型で付いていることを求め、API のベースパスの下にある未定義のエンドポイントへの要求は拒否します。ルールは Center で作り、既存の WAF rule bundle に入れて Gateway へ送ります。Gateway に OpenAPI のパーサーは要りません。

生成したルールは OWASP CRS より前に動きます。`allow` は使わないので、ルールを通った要求も CRS が続けて検査します。CRS の検査から外すのは、整数や UUID のように、値の文字種が決まっていると確かめられたパラメーターだけです。

## 操作の流れ

Center の左のメニューで **OpenAPI Rules** を開きます。

1. **取り込む。** ルールセットに名前を付け、仕様書（YAML か JSON）を、`$ref` で参照しているファイルと一緒にアップロードします。Swagger 2.0 は OpenAPI 3 に変換して読みます。URL への参照は取りに行きません。同じ名前で取り込み直すと、新しいリビジョンとして追加し、上書き設定とルール ID を引き継ぎます。
2. **点検する。** 警告の一覧に、仕様書の緩すぎる箇所や、ルールにできない箇所が出ます。たとえば、`maxLength` の無い文字列、サイズの上限が無いボディ、宣言していないプロパティを受け付けるオブジェクト、Go の RE2 で動かせない `pattern`、対応していないパラメーターの形式です。仕様書を直すか、上書き設定で制限を決めます。
3. **プレビューを見る。** 生成したルールファイルの全文、前のリビジョンとの差分、中間表現（IR）、リクエストボディ用の JSON Schema、ロックファイルを確かめます。リビジョンごとにルールの数も出ます。
4. **detect で配布する。** デバイスを選んで配布します。Center は、デバイスの今の WAF rule bundle にルールファイルとスキーマを加え、デバイスの **WAF Rules** 画面と同じ WAF rule 要求をキューに入れます。detect では、どの検査も記録だけして通します。配布の一覧には、デバイスが配布したルールで動いているか（適用済み）、要求を待っているか（待機中）、適用できなかったか（失敗）、その後ほかのルールに変わったか（ほかのルールに置き換え済み）が出ます。まだ適用していない要求があるデバイスには、新しい要求を送れません。新しい要求は前の要求を含まずに作られるためです。適用を待つか、デバイスの **WAF Rules** 画面で要求を取り消してください。
5. **様子を見る。** 違反は WAF のログに、タグ `tukuyomi/openapi`、`OpenAPI:` で始まるメッセージ、ルール ID 付きで出ます。誤検知は、仕様書か上書き設定を直します。
6. **enforce に切り替える。** **Switch to enforce** を押すと、上書き設定に `policy.mode: enforce` を書き、新しいリビジョンを作ります。デバイスに反映するには、そのリビジョンを配布します。上書き設定で、一部の操作だけ detect のまま残すこともできます。

変更のたびに新しいリビジョンができます。前のリビジョンを開くと、見比べたり、配布し直したりできます。**Remove from device** は、ルールセットのファイルを除いた今の bundle をデバイスへ送ります。どのデバイスにも配布していないルールセットは削除できます。

同じデバイスへの配布要求が重なると、先の要求が待機中の間、後の要求には HTTP `409` が返ります。適用を待つか、**WAF Rules** 画面で先の要求を取り消してください。配布と削除が重なり、配布が先に済んだときも、削除には `409` が返ります。

配布には、デバイスの今の WAF rule bundle が Center に届いている必要があります。承認したばかりのデバイスは、次の状態更新のときに bundle をアップロードします。それまでは、デバイスのルールがまだ届いていないという応答になります。

## ルールが検査すること

ルールはすべて phase 2 で書き、パス、メソッド、検査の順に入れ子にしています。パスとメソッドが合い、検査を通った要求は、残りのパスの照合を飛ばして CRS に進みます。

| OpenAPI | ルール | 拒否 |
| --- | --- | --- |
| `paths` のパス | `REQUEST_FILENAME` に `t:normalisePath` と `@rx`（`\A` と `\z` で前後を固定）。パスパラメーターは `?` を含まない一つのセグメントで、二つの `@restpath` のルールで `ARGS_PATH` に読み込む | なし。固定のセグメントが多いパスから順に照合し、同じ数なら固定の文字が多いパスを先にする（`/files/{name}:cancel` は `/files/{name}` より先） |
| メソッド | `REQUEST_METHOD` に `@streq`（GET で HEAD も受けるときは `@rx`） | パスは合うがメソッドが合わないとき `405` |
| スコープの下で、どのパスにも合わない | `REQUEST_FILENAME` に `@rx` | `404` |
| スコープの下のパスに、エンコードされたスラッシュ（`%2F`）かバックスラッシュ（`%5C`）がある（クエリは対象外） | `REQUEST_FILENAME` に `@rx`、続けて `REQUEST_URI_RAW` に `@rx`（連鎖） | `404`（宣言にないエンドポイントと同じ扱い。`policy.unknown_endpoint`） |
| `integer`、`number`、`boolean`、`enum`、対応している `format` | 値に `@rx` | `400` |
| `pattern` | その `pattern` で `@rx` | `400` |
| 整数の `minimum` と `maximum` | `@lt` と `@gt` | `400` |
| 文字列の `maxLength` と `minLength` | `t:length` で調べ、そのあと `@rx` で文字数を数える | `400` |
| 必須のクエリパラメーター、ヘッダー、クッキー | `&ARGS_GET:x`、`&REQUEST_HEADERS:x`、`&REQUEST_COOKIES:x` が `@eq 0` | `400` |
| 宣言していないクエリパラメーター | `ARGS_GET_NAMES` に `@rx` | `400` |
| 配列でないクエリパラメーターが 2 回以上 | `&ARGS_GET:x` が `@gt 1` | `400` |
| 配列のクエリパラメーター（`form`、`explode: true`） | 値を一つずつ検査し、個数を `maxItems` で検査 | `400` |
| `requestBody` の無い操作 | `Content-Length` が `0` 以外、または `Transfer-Encoding` がある | 既定では enforce で `400` |
| `requestBody.required` | `Content-Length` が `0`。または、HTTP/1 の要求に `Content-Length` も `Transfer-Encoding` も無い | `400` |
| `body.require_content_length: true` | `Transfer-Encoding` があり、`Content-Length` が無い | `411` |
| リクエストボディのメディアタイプ | `REQUEST_HEADERS:Content-Type` に `@rx`。ボディがあるのに `Content-Type` が無い場合も拒否 | `415` |
| リクエストボディのサイズ | `REQUEST_HEADERS:Content-Length`、`REQUEST_BODY_LENGTH`、multipart では `FILES_COMBINED_SIZE`、JSON では `TX:json_request_body` の長さ | `413` |
| 解析できない JSON ボディ | `REQBODY_ERROR` | `400` |
| JSON ボディのスキーマ | `TX:json_request_body` に `@validateSchema` | `400` |
| `application/x-www-form-urlencoded` のフィールド | `ARGS_POST:x` にクエリパラメーターと同じ検査 | `400` |
| `apiKey` と `http` の `security` | ヘッダー、クエリパラメーター、クッキーがあるか | `400` |

認証情報の中身の検証はアプリケーションの役目で、ルールは有無だけを見ます。名前が `Accept`、`Content-Type`、`Authorization` のヘッダーパラメーターは、OpenAPI の定めどおり無視します。宣言していないヘッダーは拒否しません。プロキシやクライアントが独自のヘッダーを足すためです。

`maxLength` の無い文字列には `policy.default_max_length`（1000）を、リクエストボディには `policy.default_max_body_bytes`（8192）を当てます。OpenAPI にはボディのサイズを書く欄が無いためです。どちらも警告に出ます。

スコープ（ルールが受け持つパスの範囲）は、最初のサーバー URL のパス（Swagger 2.0 では `basePath`）から決めます。静的ファイルやヘルスチェックのような、スコープの外のパスには触れません。パスは `t:normalisePath` で整えてから比べるので、`//`、`/./`、`/../` でスコープやパスの照合を外れることはありません。大文字と小文字は、OpenAPI の定めどおり区別します。スコープの下のパスにエンコードされたスラッシュやバックスラッシュがあると、どの操作にも合わず、宣言にないエンドポイントと同じに扱います。パスのルールはデコード後のパスを読み、パスパラメーターは元のパスから読むためです。スコープはパスだけで決まるので、複数の仮想ホストを受ける Gateway では、どのホストでも同じパスの下の要求を検査します。

## Content-Length の無いボディ

1.7.3 以降の Gateway では、ボディを省略できる操作でも、HTTP/2 や HTTP/3 で `Content-Length` も `Content-Type` も付けずに送られたボディを検出できます。操作に受け付けるメディアタイプを列挙していれば、enforce では `415` を返します。1.7.1 や 1.7.2 で生成して配布したルールは、そのまま使えます。

Gateway は、長さが分からないボディがあることを `Transfer-Encoding: chunked` で WAF に伝えます。アップストリームへの要求には、このヘッダーを追加しません。1.7.3 より前の Gateway は、HTTP/2 や HTTP/3 で `Content-Length` の無いボディについて、`Content-Length` も `Transfer-Encoding` も WAF に渡さないので、ルールはボディがあることを判断できません。

WAF がサイズを測らない形式のアップロードにも `max_bytes` の上限を適用するには、操作ごとに `body.require_content_length: true` を指定します。enforce では、HTTP/1 のチャンク形式を含め、`Content-Length` の無いボディに `411` を返します。既定は `false` です。ボディを省略できる操作では、`true` にしても、ボディを送らない要求は拒否しません。ヘッダーだけを見るので、`waf.request_body.mode` のどのモードでも働きます。HTTP/2 と HTTP/3 でこの検査を使うには、1.7.3 以降の Gateway が必要です。

ボディが空であることを明示するには、`Content-Length: 0` を指定します。HTTP/2 や HTTP/3 の `POST`・`PUT`・`PATCH` で長さが分からず、`Content-Type` があり、WAF がボディを検査しない場合は、空のまま通信が終わってもボディがあるものとして扱います。検査対象外の形式のほか、検査が `off` の場合や、バイパスエントリで `request_body` を `skip` にしたパスも同じです。`body.require_content_length: true` なら、enforce で `411` を返します。

`application/octet-stream` など、WAF がサイズを測らない形式には、ルールを生成するときに `BODY_SIZE_NOT_MEASURED` の警告が出ます。`Content-Length` を必須にすると警告は消えます。ストリーミングでは、送信が終わるまでサイズが分からないことがあります。設定する前に、クライアントが長さを指定できるか確認してください。

## ボディを定義していない操作

`requestBody` の無い操作にボディが届いたときの扱いを、`policy.undeclared_body` で選べます。既定の `deny` では、enforce で `400` を返し、detect（既定）では記録だけして通します。enforce でも記録だけにするには `log`、この検査を省くには `pass` を指定します。ヘッダーだけを見るので、`waf.request_body.mode` のどのモードでも働きます。HTTP/2 や HTTP/3 で `Content-Length` の無いボディを検出するには、1.7.3 以降の Gateway が必要です。

`policy.undeclared_body` でも、上で説明した条件に当てはまる空のボディを検出します。`deny` なら、enforce で `400` を返します。

配布済みのルールセットにこの検査を加えるには、1.7.3 以降の Center または CLI でルールを生成し直し、配布します。新しいリビジョンを enforce で使う前に、まず detect でログを確認してください。ボディを受け付ける操作には、仕様書に `requestBody` を記載します。**Switch to enforce** も新しいリビジョンを作ります。1.7.2 以前に作ったルールセットでは、先に同じ名前で仕様書を取り込み直し、そのリビジョンを detect で配布してください。

## ファイルの置き場所

ルールファイルは CRS より前に動く必要があります。拒否を先に返すためと、CRS の検査から外す指定を CRS のルールに効かせるためです。Gateway は CRS のルールを base のルールファイルより先に読み込むので、Center はルールファイルを、デバイスの CRS のルールのフォルダーに `REQUEST-900-TUKUYOMI-OPENAPI-<名前>.conf` として置きます。`REQUEST-901-INITIALIZATION.conf` と同じフォルダーです。CRS では、900 番台は CRS より前に動く除外ルールの場所です。bundle に CRS のルールが無いデバイスでは、`rules/tukuyomi-openapi/<名前>.conf` に base のルールファイルとして置きます。

ボディのスキーマは `rules/tukuyomi-openapi/<名前>/schemas/` に置き、ルールはこのパスでスキーマを指します。`@validateSchema` が、WAF のルールアセットを相対パスでしか読めないためです。

CRS のルールが bundle にあっても、設定で CRS を無効にしているデバイスは、CRS のフォルダーのファイルを読み込みません。そのデバイスでは OpenAPI のルールも動きません。

## detect と enforce

detect では、enforce と同じルールを、`deny,status:NNN` を `pass,log` に置き換えて書きます。構造が同じなので、モードを切り替えても照合の結果は変わりません。どの検査も、トランザクション変数 `tx.tky_oas<base>_violation` も立てます。

- ボディの中身を読む検査（スキーマ、フォームのフィールド、解析の失敗、実際に測ったサイズ）で拒否するのは、WAF のリクエストボディのモード（`waf.request_body.mode`）が `enforce`（既定）のときだけです。`detect` では、ボディを見るほかのルールと同じく、ドライランとして記録します。ボディを検査するのは `inspect_limit_bytes` までなので、操作ごとの `max_bytes` はこの範囲に収めてください。
- ヘッダーだけを見る検査（`Content-Type`、`Content-Length` のサイズ、必須のボディが無いこと、`requestBody` の無い操作に届いたボディ、`body.require_content_length`）は、リクエストボディのどのモードでも拒否します。
- 解析できない JSON ボディは `400` で拒否します。tukuyomi が `inspect_limit_bytes` で切り詰めたボディも同じです。どちらもスキーマとサイズを検査できないためです。`max_bytes` は検査の上限の中に収めてください。上限を超える正しいボディも拒否されます。

## CRS の検査から外すもの

操作の検査をすべて通ったあと、値の文字種が決まっていると確かめられたパラメーターを、`ctl:ruleRemoveTargetByTag` で CRS のルールから外します。対象は `integer`、`number`、`boolean`、`enum` と、`format` が `uuid`、`date`、`date-time`、`ipv4`、`ipv6` の文字列です。自由な文字列は、これまでどおり CRS が検査します。タグは `policy.crs_exclusion_tags`（既定は、CRS のどのルールにも付いている `OWASP_CRS`）で決めます。

`ARGS:名前` は、同じ名前のクエリパラメーター、パスパラメーター、フォームのフィールドをまとめて指します。そのため、同じ名前で検査されない値が届かないときだけ、外す指定を書きます。

- その操作で、宣言していないクエリパラメーターを検査している。
- その操作が、フォーム、multipart、そのほかの JSON でないボディを受け付けない。
- その操作で、同じ名前のパラメーターがすべて文字種の決まった型である。
- 要求に、同じ名前のフォームのフィールドも、名前に ASCII 以外の文字を含むフォームのフィールドも無く、その操作の検査が一つも失敗していない。Coraza は名前を Unicode の規則で小文字にするので、`İd` という名前のフィールドは `id` として扱われます。detect では失敗した検査でも要求を通すので、この条件で CRS の検査を残します。

## 上書き設定

上書き設定は、ルールセットと一緒に保存する YAML ファイルです。仕様書ではなく IR を変えるので、仕様書を新しくしても消えません。知らない項目は誤りとして扱います。仕様書から消えた操作やパラメーターを指す上書きは、警告に出ます。

```yaml
policy:
  mode: enforce               # detect | enforce
  unknown_endpoint: deny      # deny（404）| log | pass
  unknown_method: deny        # deny（405）| log | pass
  unknown_query_param: deny   # deny（400）| log | pass
  undeclared_body: deny       # deny（400）| log | pass
  default_max_length: 1000
  default_max_body_bytes: 8192
  trailing_slash: strict      # strict | ignore
  allow_head_for_get: true
  rule_id_base: 60000
  crs_exclusion_tags: [OWASP_CRS]
scope_prefix: /api/v1         # servers から取ったスコープの代わりに使う
operations:
  GET /users/{id}:            # メソッドと、仕様書に書いたままのパス
    enforce: detect           # inherit | detect | enforce
    params:
      - in: query             # path | query | header | cookie | form
        name: fields
        max_length: 128
        pattern: "^[a-z,]+$"
      - in: query
        name: debug
        skip: true            # 名前は既知として扱い、検査はしない
  POST /users:
    body:
      max_bytes: 16384
      require_content_length: true  # Content-Length の無いボディに 411 を返す
      required: true
      validate_schema: false  # JSON Schema の検査をやめる
```

パラメーターの上書きでは、`required`、`format`、`enum`、`min_length`、`min`、`max` も使えます。配列のパラメーターでは、値の設定は要素に当たります。

## ルール ID とロックファイル

ルールセットは、`policy.rule_id_base` から始まる 10000 個のルール ID を使います（既定は 60000 なので 60000〜69999）。tukuyomi のルールは 100000〜199999 と 1090000 以上、CRS は 900000 以上を使います。範囲がこれらに重なる base は受け付けません。同じデバイスに載せるルールセットは、範囲を分ける必要があります。ほかのルールセットと範囲が重なる配布は、Center が断ります。

| ID | 用途 |
| --- | --- |
| base+1 | どのパスにも合わない（404） |
| base+100·k | k 番目のパスのパスのルール（k = 1〜89） |
| パス+10·j | 操作のメソッドのルール（j = 1〜8）。検査は +1〜+8、CRS から外す指定は +9 |
| パス+90、パス+91 | パスパラメーターを読み込むルール。二つ目は 1.7.0 の Gateway 用 |
| パス+98、パス+99 | メソッドが合わない（405）、残りのパスを飛ばす |
| base+9000〜base+9999 | 枠が埋まったときの予備 |

ロックファイルは、検査ごとの ID を記録します。たとえば `op GET /users/{id} | query:limit | value: 60114` です。記録は消しません。消えた検査も ID を持ち続けるので、その ID がほかの検査に回ることはなく、同じ検査が戻れば同じ ID を使います。`rule_id_base` を変えると新しいロックから始め、`LOCK_RESET` として知らせます。

予備の範囲が埋まると、枠の中で使われていない ID を割り当てるので、範囲全体を使い切るまで生成は失敗しません。一つの操作でおよそ 13 本のルールを使うので、一つのルールセットに入るのは約 700 操作です。仕様書の変更を重ねると、消えた検査の ID も予約されたままなので、入る数は減ります。これより大きい仕様書は、範囲を分けた複数のルールセットにしてください。

## 再現性

同じ仕様書、上書き設定、ロックファイルからは、いつもバイト単位で同じ出力ができます。ルールファイル、IR、ロックファイル、どのスキーマも、先頭に仕様書の sha256、生成器の版（`tukuyomi-openapi-rules/4`）、モードを書きます。アップロードしたファイルが一つなら、sha256 は `sha256sum` で求めた値と同じです。複数のときは、パスの順に、ファイルごとの名前、長さ、中身から求めます。

Center は、生成したルールが Coraza に読み込めることを確かめてから、リビジョンを保存します。

## Coraza の挙動と、ルールでの扱い

1.7.6 以降の Gateway は Coraza 3.9.0 を、1.7.1〜1.7.5 の Gateway は Coraza 3.8.2 を、1.7.0 の Gateway は Coraza 3.8.1 を使います。パスのルール、パラメーターの検査、CRS の検査から外す指定は、どの版でも同じに動くように書いてあるので、Center は版の混ざったデバイスに同じルールを配布できます。版によって挙動が違うところは、表に書き分けています。3.8.2 についての説明は、3.9.0 にも当てはまります。

| 挙動 | ルールでの扱い |
| --- | --- |
| 3.8.2 の `@restpath` は固定の文字をそのまま文字として扱い、先頭だけを固定する。3.8.1 は引数を正規表現として読み、前後を固定しないので、`/users/{id}` が `/x/users/1/y` にも合う | パスが合うかどうかは、`\A` と `\z` で前後を固定した `@rx` で決める。そのあと二つの `@restpath` のルールでパスパラメーターを読み込む。一つ目はテンプレートをそのまま書いた 3.8.2 用、二つ目は `\A`、`\z`、エスケープした固定の文字を使う 3.8.1 用。3.8.1 では二つ目が、一つ目が読み込んだ値を置き換え、3.8.2 では二つ目は合わない |
| `@restpath` はプレースホルダーの値を `ARGS_PATH` に入れる | パスパラメーターの検査に使う |
| プレースホルダーの値は、3.8.1 ではデコードした `?` で切れ、3.8.2 では切れない | パスパラメーターに `?` を含めないので、パラメーターに `%3F` があるパスはどのパスにも合わない |
| `{device-id}` のようなプレースホルダーは正規表現のグループ名にできず、コンパイルに失敗する | そのパラメーターは名前を変え（`device_id`）、`PATH_PARAM_RENAMED` として知らせる |
| `(x` のような固定の文字は、3.8.1 では壊れた正規表現になる | 1.7.0 の Gateway がルールファイル全体を受け付けなくなるので、生成を中止する |
| 3.8.1 は、ルールファイルに 65536 バイトより長い行があると、エラーを出さずにそこで読むのをやめる | そのようなルールは書かず、生成を中止する |
| 連鎖の先頭のルールの `setvar` は、残りの条件が合わなくても実行される | 違反を表す変数は、連鎖の最後のルールで立てる |
| 3.9.0 より前の `@rx` は `(?sm)` を付けるので、`^` と `$` が改行ごとに合う。3.9.0 は `(?s)` を付けるので、値の先頭と末尾だけに合う | 値の検査は `\A` と `\z` を使う。仕様書の `pattern` は `(?-sm)` を付けて動かす |
| 3.8.2 は `@rx` の中の `%{tx.name}` のようなマクロを展開する | 仕様書の `pattern` の `%` は `\x{25}` と書く |
| 3.8.2 では、`@rx` の `\s` が垂直タブにも合い、`(?i)` は ASCII の英字しか大文字と小文字を同一視しない | 仕様書の `pattern` の `\s` と `(?i)` はそのまま使うので、それらを含む `pattern` は、二つの版で受け付ける値がわずかに違うことがある |
| `t:length` はバイト数を数え、`maxLength` は文字数を数える | まずバイト数を調べ、上限を超えた値だけ `@rx` で文字数を数える。RE2 の上限の 1000 文字を超える長さは、上限の 4 倍のバイト数で調べる（`LENGTH_IN_BYTES`） |
| 3.8.1 の JSON のボディプロセッサでは `REQUEST_BODY_LENGTH` が `0` のまま | サイズの検査で `Content-Length` と `TX:json_request_body` の長さも見る。大きすぎる chunked の JSON のボディには、3.8.2 では `size` の検査が、3.8.1 では `size_json` の検査が `413` を返す。検査の上限で切れた JSON のボディは、3.8.2 では `413`、3.8.1 では `parse_error` の検査で `400` になる |
| `@validateSchema` はボディを `TX:json_request_body` から読み、違反のときに真を返す。解析できないボディでは何も返さない | 違反でルールが合う向きで書く。解析できないボディは、`REQBODY_ERROR` を見る別のルールで拒否する |
| `REQUEST_FILENAME` は `//` や `/./` をそのまま持つ | パスのルールに `t:normalisePath` を付ける |
| 3.8.2 の `@restpath` は、`%` を含むパスでは元のパスからセグメントを取るので、パスの固定部分にエンコードされたスラッシュがあると、パスパラメーターを読まず、その検査が働かない | スコープの下のパス（クエリは除く）に `%2F` か `%5C` があれば、パスのルールの前に、宣言にないエンドポイントとして拒否する。3.9.0 は `REQUEST_URI` をデコードするので、このルールは `REQUEST_URI_RAW` を読む |
| `ARGS:id` を `ctl:ruleRemoveTargetByTag` で外すと `ARGS:ID` も外れる | フォームのフィールドを CRS に残すための検査は、大文字と小文字を区別しない |
| Coraza は引数の名前を Unicode の規則で小文字にするので、`ARGS:id` を外すと `İd` という名前のフィールドも外れる。`(?i)` はこれに合わず、3.8.2 では ASCII の英字しか大文字と小文字を同一視しない | フォームのフィールドを CRS に残すための検査は、名前に ASCII 以外の文字を含むフィールドにも合う |
| `@validateSchema` は `format` を注記として扱い、検査しない | 対応している `format` は、スキーマに `pattern` として足す |
| `@validateSchema` はスキーマファイルを、ルールアセットから相対パスでしか読めない | ルールは `rules/tukuyomi-openapi/<名前>/schemas/...` を指す |

tukuyomi が組み込む版の Coraza の挙動は、`server/internal/openapirules/coraza_behavior_test.go` の試験で固定しています。Coraza を上げて挙動が変われば、試験が失敗します。

## 1.7.6 への更新

1.7.3〜1.7.5 で生成したルール（ルールファイルの先頭に `tukuyomi-openapi-rules/3` とあるもの）は、1.7.6 以降の Gateway では検査が一つ働かなくなります。`%2F` や `%5C` を含むパスを拒否しなくなり、そのパスパラメーターの検査も働かないことがあります。Coraza 3.9.0 がデコードする `REQUEST_URI` で、エンコードされた文字を探しているためです。ほかの検査は、これまでどおり働きます。

1.7.6 で生成したルールは `REQUEST_URI_RAW` を調べるので、1.7.0 以降のどの Gateway でも働きます。次の節と同じ順に、Center、すべてのルールセットの新しいリビジョン、Gateway の順で更新してください。Center を使わない場合は、1.7.6 の `tukuyomi openapi-rules` で、同じ `-lock` を渡してファイルを作り直し、Gateway を再起動する前に取り込みます。

## 1.7.0 からの更新

1.7.0 で生成したルール（ルールファイルの先頭に `tukuyomi-openapi-rules/1` とあるもの）は、1.7.1 以降の Gateway では働きません。Coraza 3.8.2 がパスのルールを別の意味に読むため、宣言したパスにどの要求も合わなくなります。enforce では、スコープの下のすべての要求が `404` になり、detect では、そのすべてが記録されます。1.7.1 で生成したルールは、どちらの版の Gateway でも働きます。次の順に更新してください。

1. Center を更新します。
2. どのルールセットも、同じ名前で仕様書を取り込み直します。新しいリビジョンは、上書き設定とルール ID を引き継ぎます。それを、ルールセットを載せているすべてのデバイスに配布し、配布の状態が `applied` になるまで待ちます。
3. Gateway を更新します。

1.7.0 で生成したリビジョンは、リビジョンの一覧に残ります。リビジョンの **Generator** の欄に `tukuyomi-openapi-rules/1` と出ます。1.7.1 以降の Gateway には配布しないでください。

Center を使わない場合は、1.7.1 の `tukuyomi openapi-rules` で、同じ `-lock` を渡してファイルを作り直し、付録のとおりに取り込みます。それまでは同じように `404` になります。

## 制限

- multipart、XML、そのほかの JSON でないボディは、メディアタイプとサイズだけを検査します（`BODY_NOT_VALIDATED`）。
- `Content-Length` が無いとき、`max_bytes` でサイズを確認できるのは WAF が検査した範囲だけです。対象は JSON、XML、URL エンコードしたフォーム、multipart で、検査の上限までです。ほかの形式や、ボディの検査を無効にした場合にも上限を適用するには、`body.require_content_length` を使います。
- HTTP/2 や HTTP/3 の要求に `Content-Length` が無いとき、Gateway は検査の結果でボディの有無を判断し、ボディを検査しない要求では先頭の 1 バイトが届くかどうかで確かめます。ただし、`Content-Type` のある `POST`・`PUT`・`PATCH` で検査しない場合は、ボディがあるものとして扱います。クライアントがデータを送る前にアプリケーションが応答できるようにするためです。
- POST、PUT、PATCH でボディが空だと分かると、Gateway は WAF に `Content-Length: 0` を渡します。HTTP/2 や HTTP/3 のほかのメソッドでは、必須のボディが空であることを検出できるのは、クライアントが `Content-Length: 0` を送った場合だけです。
- CRS は、受け付けるメディアタイプの一覧を別に持ち、一覧に無いものを `403` で拒否します。`application/octet-stream` のように一覧に無い形式を受け付ける操作があるときは、`crs-setup.conf` の `tx.allowed_request_content_type` に加えてください。
- 一つのルールの長さは 65536 バイトまでです。Coraza 3.8.1（1.7.0 の Gateway）が読める一行の上限だからです。`enum` や `pattern` がこれより長くなるパラメーターがあると、操作の名前を示して生成を中止します。
- `oauth2`、`openIdConnect`、`mutualTLS` の `security` と、複数の認証情報をそろえる必要がある選択肢は検査しません（`SECURITY_NOT_CHECKED`）。
- `deepObject` と、`explode: true` のオブジェクトのクエリパラメーターは名前を列挙できないので、その操作では宣言していないクエリパラメーターを検査しません。
- ヘッダー、パス、クッキーの配列と、`explode: true` の `form` でないクエリパラメーターの配列は、一つの文字列として検査します。
- 小数を取る `number` の範囲は検査しません。Coraza の `@lt` と `@gt` が整数で比べるためです。
- パスや操作に書いた `servers` は無視します。
- Center はルールセットをデータベースに保存します。Center の WAF rule 配布と同じく、SQLite、MySQL、PostgreSQL で動きます。

## 警告のコード

| コード | 意味 |
| --- | --- |
| `SPEC_INVALID` | 仕様書の検証に失敗した。ルールは生成した |
| `NO_MAX_LENGTH` | 文字列に `maxLength` が無く、既定値を当てた |
| `NO_MAX_BODY_BYTES` | ボディのサイズに既定値を当てた |
| `LENGTH_IN_BYTES` | 1000 を超える長さをバイト数で検査する |
| `PATTERN_NOT_RE2` | `pattern` を RE2 で動かせず、検査しない |
| `UNKNOWN_FORMAT` | その `format` は検査しない |
| `UNTYPED_PARAM` | 型が一つに決まらず、文字列として検査する |
| `OPEN_OBJECT` | 宣言していないプロパティを受け付けるオブジェクト |
| `NUMBER_RANGE_NOT_ENFORCED` | 小数の範囲は検査しない |
| `UNSUPPORTED_PARAM_STYLE` | パラメーターの形式に対応しておらず、文字列として検査するか、検査しない |
| `UNSUPPORTED_PARAM_NAME` | 名前にルールで扱えない文字がある |
| `UNSUPPORTED_PATH` | パスやメソッドをルールにできず、対象から外した |
| `BODY_NOT_VALIDATED` | そのボディはメディアタイプとサイズだけを検査する |
| `BODY_SIZE_NOT_MEASURED` | このメディアタイプでは、`Content-Length` が無いと WAF がサイズを確認できない |
| `SECURITY_NOT_CHECKED` | `security` の要件を検査しない |
| `MULTIPLE_SERVER_PATHS` | サーバーのパスが複数あり、最初のものをスコープにした |
| `SERVER_VARIABLE` | サーバー URL の変数に既定値を使った |
| `SERVERS_IGNORED` | パスや操作の `servers` を無視した |
| `SCOPE_IS_ROOT` | スコープがサイト全体になっている |
| `PATH_PARAM_RENAMED` | パスパラメーターの名前をルールの中で変えた |
| `OVERRIDE_UNMATCHED` | 上書き設定が、仕様書に無いものを指している |
| `RULE_ID_OVERFLOW` | 一部の ID を予備の範囲から割り当てた |
| `LOCK_RESET` | `rule_id_base` が変わり、すべてのルールに新しい ID を割り当てた |

## 付録: Center を使わない場合

Center を置かずに動かす Gateway でも、同じルールを使えます。`tukuyomi openapi-rules` でルールを作り、ほかの WAF のルールアセットと一緒に取り込みます。

1. ファイルを作ります。使うのは `tukuyomi` のバイナリーだけなので、どのホストで実行してもかまいません。

   ```bash
   tukuyomi openapi-rules -name device-api -out openapi-out \
     [-overrides overrides.yaml] \
     [-lock openapi-out/device-api.lock.yaml] \
     openapi.yaml [参照するファイル ...]
   ```

   ```text
   openapi-out/
     rules/crs/rules/REQUEST-900-TUKUYOMI-OPENAPI-device-api.conf
     rules/crs/tukuyomi-openapi/device-api/schemas/*.json
     device-api.lock.yaml
     device-api.ir.yaml
   ```

   - 最初に書いたファイルを仕様書として読みます。`$ref` で参照するファイルはその後ろにすべて並べるか、`-main` で仕様書を指定します。
   - 警告は標準エラーに出ます。`device-api.ir.yaml` は確認用の IR です。
   - ルールは detect で始まります。enforce に切り替えるには、上書き設定のファイルに `policy.mode: enforce` を書きます。
   - ロックファイルは上書き設定と一緒に保管し、次からは毎回 `-lock` で渡してください。ルール ID が変わらずに済みます。`-lock` を付けないと、出力先にあるロックファイルを上書きせずに止まります。
   - Gateway の `paths.crs_rules_dir` が `rules/crs/rules` でないときは、`-crs-rules-dir` で指定します。
2. 取り込みます。[binary-deployment.ja.md](../build/binary-deployment.ja.md) の「OWASP CRS の更新」にある「ローカルでルールを編集していない場合」の手順に従います。`stage_waf_rule_assets.sh` の行のすぐ後に、出力の `rules` フォルダーを取り込み用のフォルダーへ写す行を、ほかの行と同じく `&&` でつないで足します。

   ```bash
   sudo cp -R <出力先のフォルダー>/rules "$STAGE"/ &&
   ```

   そのあとは、同じ手順どおりに取り込んで再起動します。取り込みでは、`Rules` 画面で直したルールも含めて、WAF のルールアセットがすべて置き換わります。残したいときは、同じ節の「ローカルでルールを編集している場合」を見てください。
3. ログで、`rules/crs/rules/REQUEST-900-TUKUYOMI-OPENAPI-device-api.conf` が `REQUEST-901-INITIALIZATION.conf` より前に読み込まれていることと、違反がタグ `tukuyomi/openapi` 付きで WAF のログに出ることを確かめます。

ルールを変えるときは、`-lock` を付けて作り直し、もう一度取り込みます。外すときは、写したファイルを入れずに取り込み直します。Center が WAF のルールを割り当てている Gateway では、ここまでの説明のとおり、Center からルールを配布してください。
