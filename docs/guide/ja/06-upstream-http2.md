# 第6章　Upstream HTTP/2 と h2c

第5章で routing の組み立てを通り抜けたので、本章では tukuyomi が
**選んだ upstream に対してどの HTTP プロトコルで話すか** を扱います。

具体的には、

- `force_http2` / `h2c_upstream` という runtime-wide のスイッチ
- `upstreams[].http2_mode` による named upstream 単位の制御
- HTTP / HTTPS が混在する topology の作り方

を順に整理します。HTTP/2 を「どこまで強く要求するか」「cleartext で話すか
TLS で話すか」を、レイヤーごとに分けて指定する設計が tukuyomi の特徴です。

## 6.1　モード一覧

`tukuyomi` は以前から `force_http2` を持っていましたが、これは「HTTP/2 へ
**厳密に固定** するスイッチ」と誤解されやすい設定でした。現在の operator
model では、次の 3 種類のモードを使い分けます。

### 6.1.1　`force_http2=false`

- dial、TLS、request write、response parse、connection reuse、trailers、
  Upgrade tunnel に **Tukuyomi native HTTP/1.1 upstream transport** を使う
- HTTPS upstream は、選択された upstream mode が HTTP/2 を明示しない限り
  **HTTP/1.1 のまま**
- HTTP upstream は HTTP/1.1 のまま

つまり「runtime-wide では HTTP/2 を要求しない」状態で、key を書かないときは
この値になります。同梱の seed の設定は `force_http2=true` です。

### 6.1.2　`force_http2=true`

- HTTPS の ALPN negotiation に **Tukuyomi native HTTP/2 upstream transport**
  を使う
- `h2` と `http/1.1` を明示的に提示し、upstream が `h2` を選ばない場合は、
  **Go の client transport へ暗黙委譲しない**。代わりに、native HTTP/1.1
  transport へ **明示 fallback** する
- これは HTTPS upstream で HTTP/2 をより強く優先する設定であり、
  **すべての upstream request が必ず HTTP/2 になることを保証するものでは
  ありません**

つまり「HTTPS upstream は ALPN で `h2` が取れたら HTTP/2、取れなければ
HTTP/1.1」の挙動です。

### 6.1.3　`h2c_upstream=true`

- upstream transport を **Tukuyomi native prior-knowledge cleartext HTTP/2**
  に切り替える
- 影響対象は **runtime 配下の upstream traffic 全体**
  - primary upstream
  - named upstream
  - active health check
- 設定される upstream は **すべて `http://` scheme** である必要がある
- upstream の TLS 設定（runtime-wide と per-upstream の両方）や
  `upstreams[].http2_mode` とは併用できない
- 1 つの runtime で `http://` と `https://` を混在させる topology は
  **サポートしません**

`h2c_upstream` は、**trusted internal network 上で upstream が cleartext
HTTP/2 を明示的に期待しているとき** だけ使う想定です。HTTP/1.1 upgrade 方式
ではなく、最初から prior-knowledge で h2c を話します。

## 6.2　明示的な upstream mode による混在 topology

1 つの runtime で **HTTPS + ALPN と cleartext HTTP/2 を併用** したい場合は、
`h2c_upstream=false` を維持したまま、target に近い場所で mode を指定します。
これが現在の推奨パターンです。

### 6.2.1　named upstream の `http2_mode`

`upstreams[].http2_mode` を使います。

```json
{
  "upstreams": [
    { "name": "tls-app", "url": "https://tls.internal:8443", "enabled": true, "http2_mode": "force_attempt" },
    { "name": "h2c-app", "url": "http://h2c.internal:8080",  "enabled": true, "http2_mode": "h2c_prior_knowledge" }
  ]
}
```

`http2_mode` の値は次の 3 種類です。

| 値 | 挙動 |
|---|---|
| `default` | runtime-wide mode を継承する。`force_http2=false` では native HTTP/1.1 transport を使う |
| `force_attempt` | Tukuyomi native HTTP/2 ALPN transport を使い、ALPN で `h2` が選ばれない場合は native HTTP/1.1 へ明示 fallback |
| `h2c_prior_knowledge` | Tukuyomi native cleartext HTTP/2 transport を使う（`http://` upstream が必須） |

named upstream の mode は、active health check、passive health、retry、
`/status` の backend 情報まで一貫して追従します。`health_check_headers` や
`health_check_expected_body` / `health_check_expected_body_regex` を使う
active health check も、選ばれた backend と同じ mode に従います。

mode は route ではなく upstream に指定します。`action.upstream_http2_mode` に
`default` 以外を指定した route は、検証で拒否されます。

### 6.2.2　upstream TLS 制御

HTTPS upstream の TLS 挙動は、runtime-wide のデフォルトと named upstream の
override の 2 段階で指定できます。

runtime-wide の既定値:

- `tls_insecure_skip_verify`
- `tls_ca_bundle`
- `tls_min_version`
- `tls_max_version`
- `tls_client_cert` / `tls_client_key`
- `upstream_keepalive_sec`

named upstream 単位の override:

- `upstreams[].tls.server_name`
- `upstreams[].tls.ca_bundle`
- `upstreams[].tls.min_version`
- `upstreams[].tls.max_version`
- `upstreams[].tls.client_cert`
- `upstreams[].tls.client_key`

例として、runtime-wide で TLS 1.2+ と root CA を指定しつつ、特定の
`payments` upstream にだけ TLS 1.3 必須・client cert 付きの override を
入れる構成は次のようになります。

```json
{
  "tls_ca_bundle": "/etc/tukuyomi/pki/root-ca.pem",
  "tls_min_version": "tls1.2",
  "upstreams": [
    {
      "name": "payments",
      "url": "https://payments.internal:9443",
      "enabled": true,
      "http2_mode": "force_attempt",
      "tls": {
        "server_name": "payments.internal",
        "ca_bundle": "/etc/tukuyomi/pki/payments-ca.pem",
        "min_version": "tls1.3",
        "client_cert": "/etc/tukuyomi/pki/payments-client.pem",
        "client_key": "/etc/tukuyomi/pki/payments-client.key"
      }
    }
  ]
}
```

TLS 設定の前提は次のとおりです。

- runtime-wide TLS default は HTTPS upstream に適用され、named upstream の
  設定があればそれで上書きされる
- per-upstream TLS 設定は **`https://` upstream にだけ有効**
- `h2c_prior_knowledge` は引き続き `http://` 専用で、upstream TLS 設定は
  使わない

## 6.3　Runtime で見える項目

Status API では、現在の HTTP/2 / h2c 関連設定を次の field で確認できます。

- `proxy_force_http2`
- `proxy_h2c_upstream`
- `proxy_upstream_http2_mode`
- `proxy_upstream_keepalive_sec`

`proxy_upstream_http2_mode` の取り得る値は、

- `default`
- `force_attempt`
- `h2c_prior_knowledge`

の 3 種類です。

## 6.4　運用指針

混在 topology の組み立てに迷ったら、次の方針が出発点になります。

- 単純な runtime-wide HTTPS 調整なら、`force_http2=true` を使う
- `h2c_upstream=true` は、**runtime 配下の upstream がすべて cleartext HTTP/2
  に対応しているとき** だけ使う
- HTTP と HTTPS が混在する upstream topology では、`h2c_upstream=false` を
  維持し、**`upstreams[].http2_mode` を使う**
- retry、passive health、active health check、header 付き / body match 付き
  health check は、選ばれた live target と同じ transport mode に追従する
- `upstream_keepalive_sec` で HTTP/1.1 / HTTPS / h2c upstream dial の TCP
  keepalive 間隔を制御できる。reload 後の実効値は `/status` で確認すること
- idle の HTTP/1 upstream connection を再利用する前に、upstream がその
  connection を閉じていないかを確かめる。idle の後の request は、失敗せずに
  新しい connection を開く。確かめてから request を送るまでの間に upstream
  が閉じた connection や、NAT や firewall が黙って切った connection は、なお
  失敗しうる。`idle_conn_timeout`（既定 90 秒）は upstream の keep-alive の
  timeout より短くし、TCP keepalive は有効のままにすること
- Gateway は HTTP/1 と HTTP/2 のアップストリーム接続を、使われないまま
  `idle_conn_timeout` が過ぎると閉じる。HTTP/2 の PING ではこの時間を数え直さない。
  設定の再読み込みで使わなくなった接続や、GOAWAY を受けた接続は、
  処理中のリクエストが終わると閉じる
- `max_conns_per_host` に達しても、HTTP/2 のストリームに空きができれば、
  待っていたリクエストをその接続で送れる
- 復旧を確かめるための枠がすでに埋まっている場合は、次の候補を使う。
  送信前に飛ばした候補は再試行の回数に含めない
- retry（`retry_attempts`、`retry_methods`）は、pool の中の別の target に
  1 回ずつ送り直す。upstream が 1 つの route では再送しない。また、送り直す
  のは body をもう一度読める場合だけ。`buffer_request_body`（proxy 全体の
  設定）を有効にしているときか、body の無い request が当たる。それ以外は
  1 回だけ送り、最初の response を返す。
  1.7.3 からは、`Content-Length` も `Content-Type` も付けない HTTP/3 の
  request（browser の `GET` など）に body が無ければ、その path を WAF が
  検査するかどうかにかかわらず、body の無い request として扱う。送り直す
  ことも、response cache を使うこともできる
- HTTP/2 の upstream が GOAWAY または `REFUSED_STREAM` で「処理していない」と
  知らせた request は、`retry_attempts` の設定が無くても送り直す。
  1 回目はすぐに、その後は 10 ミリ秒、20 ミリ秒、40 ミリ秒…の間隔を空けて、
  最大 7 回。間隔の合計は 1 秒に満たない。body をもう一度読めない request と、
  エラーコード付きの GOAWAY を受けた connection の最初の request は送り直さない。
  upstream が処理したかもしれない request は、`net/http` と同じく、次をすべて
  満たす場合だけ 1 回送り直す。その connection で先に別の request を送っていた
  こと、response が 1 バイトも届く前に connection が終わったこと、body が無い
  こと、method が `GET`・`HEAD`・`OPTIONS`・`TRACE` のどれかであるか
  `Idempotency-Key`・`X-Idempotency-Key` header が付いていること。新しい request
  は、開いている HTTP/2 の connection を古いものから順に試す。送り直しで最初に
  試す connection は、送り直し 1 回ごとに（ほかの request の分も数えて）1 つずつ
  ずらす。nginx の `keepalive_requests` のように一定数の request で connection を
  閉じる upstream でも、断られた request が、次に閉じられる connection へ
  集中しないようにするため
- body の無い request は、body の framing を付けずに upstream へ送る。
  HTTP/1 の upstream には空の chunked body を送らず、HTTP/2 の upstream には
  空の DATA frame を送らない。body の無い `POST`、`PUT`、`PATCH` には
  `Content-Length: 0` を付ける
- request の trailer は、既定では転送しない。trailer は body の後に届くため、その
  ときには WAF の判定が終わり、request はすでに upstream に届いている。アプリが
  trailer を読む場合は `server.forward_request_trailers=true` を設定する（1.7.4〜1.7.6 は、
  HTTP/2 と HTTP/3 の client の trailer を常に転送していた）。gRPC が使う response の
  trailer には影響しない
- HTTP/2 のアップストリームに転送するトレーラーに、禁止された名前
  （`Te`、`Keep-Alive` など）があれば、Gateway は `400` を返す
- この設定を有効にした場合、HTTP/2 または HTTP/3 の client が `Trailer` header で予告した trailer は、
  body のデータの有無にかかわらず、HTTP/2 と HTTP/1 のどちらの upstream へも
  転送する。値は body の終わりで読むので、client が最後にしか分からない値
  （チェックサムや最終ステータスなど）も届く。trailer を予告した request は、
  HTTP/1 の upstream へは chunked body で、HTTP/2 の upstream へは
  `content-length` 無しで送る。予告の無い trailer は、upstream に届かないことが
  ある。trailer を予告しない request は、client が送った framing のまま送る。HTTP/1 の
  client の trailer は転送しない

## 6.5　次章への橋渡し

ここまでで、tukuyomi の **routing と upstream transport** に関する設計を
ひととおり押さえました。

第IV部「WAF と Request Security」では、第7章で **Coraza + CRS の誤検知を
どう運用上 tune するか**、第8章で AI 連携による **FP Tuner API** の使い方、
第9章で **request-time security plugin の plugin model** を扱います。
