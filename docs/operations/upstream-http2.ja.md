# 上流 HTTP/2 モード

`tukuyomi` は以前から `force_http2` によって、HTTPS 上流サーバーとの HTTP/2 交渉を扱っていました。ただし、この設定は「すべての上流接続を厳密に HTTP/2 へ固定するスイッチ」と誤解されやすい名前です。

この文書では、現在の運用モデル、runtime 全体へ適用する平文 HTTP/2 設定、HTTP と HTTPS の名前付き upstream を混在させる場合の考え方を整理します。

このページが扱うのは Gateway から upstream への transport です。client から
Gateway への受信側 HTTP/2 は、公開 HTTPS リスナー設定の `server.http2.enabled`
で別に制御します。

## モード

### `force_http2=false`

- 接続確立、TLS、リクエスト送信、レスポンス解析、接続再利用、trailer、Upgrade tunnel に Tukuyomi 組み込みの HTTP/1.1 上流向け transport を使う
- HTTPS upstream は、選択された upstream mode が HTTP/2 を明示しない限り HTTP/1.1 のまま通信する
- HTTP upstream も HTTP/1.1 のまま通信する

### `force_http2=true`

- HTTPS の ALPN 交渉に Tukuyomi 組み込みの HTTP/2 上流向け transport を使う
- `h2` と `http/1.1` を明示的に提示し、上流サーバーが `h2` を選ばない場合は Go 標準の client transport へ暗黙的に委譲せず、Tukuyomi 組み込みの HTTP/1.1 transport へ明示的にフォールバックする
- これは HTTPS upstream で HTTP/2 を強く優先する設定であり、すべての上流リクエストが必ず HTTP/2 になる保証ではない

### `h2c_upstream=true`

- upstream transport を Tukuyomi 組み込みの prior knowledge 方式の平文 HTTP/2、つまり h2c に切り替える
- 影響対象は runtime が扱う上流向け通信全体
  - primary upstream
  - 名前付き upstream
  - active health check
- 設定される upstream はすべて `http://` スキームである必要がある
- upstream の TLS 設定（runtime 全体と upstream 単位の両方）や `upstreams[].http2_mode` とは併用できない
- 1 つの runtime で `http://` と `https://` を混在させる構成はサポートしない

`h2c_upstream` は、信頼済みの内部ネットワーク上で、上流サーバーが平文 HTTP/2 を明示的に待ち受けている場合だけを想定しています。HTTP/1.1 の Upgrade 方式ではありません。

## 明示的な upstream mode による混在構成

1 つの runtime で HTTPS + ALPN と平文 HTTP/2 を併用したい場合は、`h2c_upstream=false` を維持したまま、接続先に近い単位で mode を指定します。

### 名前付き upstream

`upstreams[].http2_mode` を使います:

```json
{
  "upstreams": [
    { "name": "tls-app", "url": "https://tls.internal:8443", "enabled": true, "http2_mode": "force_attempt" },
    { "name": "h2c-app", "url": "http://h2c.internal:8080", "enabled": true, "http2_mode": "h2c_prior_knowledge" }
  ]
}
```

- `default` は runtime 全体の mode を継承する。`force_http2=false` では Tukuyomi 組み込みの HTTP/1.1 transport を使う
- `force_attempt` は Tukuyomi 組み込みの HTTP/2 ALPN transport を使い、ALPN で `h2` が選ばれない場合は HTTP/1.1 へ明示的にフォールバックする
- `h2c_prior_knowledge` は Tukuyomi 組み込みの平文 HTTP/2 transport を使うため、`http://` upstream が必要
- active health check、passive health、retry、`/status` の backend 情報は名前付き upstream の mode に追従する
- `health_check_headers` や `health_check_expected_body` / `health_check_expected_body_regex` を使う active health check も、選ばれた backend と同じ mode に従う

### upstream TLS 制御

runtime 全体の既定値:

- `tls_insecure_skip_verify`
- `tls_ca_bundle`
- `tls_min_version`
- `tls_max_version`
- `tls_client_cert` / `tls_client_key`
- `upstream_keepalive_sec`

名前付き upstream 単位の上書き:

- `upstreams[].tls.server_name`
- `upstreams[].tls.ca_bundle`
- `upstreams[].tls.min_version`
- `upstreams[].tls.max_version`
- `upstreams[].tls.client_cert`
- `upstreams[].tls.client_key`

例:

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

- runtime 全体の TLS 既定値は HTTPS upstream に適用される。名前付き upstream 側に TLS 設定があれば、その値で上書きされる
- upstream 単位の TLS 設定は `https://` upstream にだけ有効
- `h2c_prior_knowledge` は引き続き `http://` 専用で、upstream TLS 設定は使わない

## runtime で確認できる項目

Status API の主な項目:

- `proxy_force_http2`
- `proxy_h2c_upstream`
- `proxy_upstream_http2_mode`
- `proxy_upstream_keepalive_sec`

`proxy_upstream_http2_mode` の値:

- `default`
- `force_attempt`
- `h2c_prior_knowledge`

## 運用指針

- 単純に runtime 全体で HTTPS upstream の HTTP/2 優先度を上げたい場合は、`force_http2=true` を使う
- `h2c_upstream=true` は、runtime 配下の upstream がすべて平文 HTTP/2 に対応している時だけ使う
- HTTP と HTTPS が混在する upstream 構成では、`h2c_upstream=false` を維持し、`upstreams[].http2_mode` を使う
- mode は route ではなく upstream に指定する。`action.upstream_http2_mode` に `default` 以外を指定した route は、検証で拒否される
- retry、passive health、active health check は、実際に選ばれた接続先と同じ transport mode に追従する
- ヘッダー指定 / body 条件付き health check も、同じ transport mode に追従する
- `upstream_keepalive_sec` で HTTP/1.1 / HTTPS / h2c upstream への TCP keepalive 間隔を制御できます。reload 後の実効値は `/status` で確認してください
- アイドル状態の HTTP/1 の upstream 接続を再利用する前に、upstream がその接続を閉じていないかを確かめます。アイドルの後のリクエストは、失敗せずに新しい接続を開きます。確かめてからリクエストを送るまでの間に upstream が閉じた接続や、NAT やファイアウォールが黙って切った接続は、なお失敗することがあります。`idle_conn_timeout`（既定 90 秒）は upstream の keep-alive のタイムアウトより短くし、TCP keepalive は有効のままにしてください
- クライアントはアップロードの途中でも、HTTP/1 の upstream が返す `413` などの応答を受け取れます。アップロードが終わる前に応答が終わると、tukuyomi はその upstream への接続を閉じます
- HTTP/1 のクライアントは、tukuyomi がリクエストを読み終えた後なら、接続を切って upstream へのリクエストや接続待ちを取り消せます。送信側だけを閉じた場合も切断として扱います。tukuyomi は再試行せず、パッシブヘルスチェックとサーキットブレーカーで upstream の障害に数えません
- HTTP/2 の upstream への接続は、複数のリクエストが共有します。応答の時間切れ、アップロードの停滞、クライアントの切断、クライアントが読み取らない応答は、そのリクエストだけを終わらせ、同じ接続のほかのリクエストには影響しません。`response_header_timeout` は、リクエストを本文まで送り終えてから、応答のヘッダーを待つ時間です。時間切れの後は PING で接続を確かめ、応答がなければ接続を閉じます
- upstream が GOAWAY または `REFUSED_STREAM` で「処理していない」と知らせたリクエストは、`retry_attempts` の設定が無くても送り直します。1 回目はすぐに、その後は 10 ミリ秒、20 ミリ秒、40 ミリ秒…（それぞれ最大 10 % 加算）の間隔を空けて、最大 7 回です。間隔の合計は 1 秒に満たないので、すべて断る upstream でも、502 を返すまでや、`retry_attempts` で別の upstream に送るまでの時間はほとんど延びません。待っている間にクライアントが切断するか期限が来ると、そこで終わります。本文をもう一度読めないリクエストは送り直さず、失敗として扱います。エラーコード付きの GOAWAY を受けたときは、その接続の最初のリクエストを送り直しません
- upstream が処理したかもしれないリクエストは、`net/http` と同じく、次の条件をすべて満たす場合だけ 1 回送り直します。条件は、その接続で先に別のリクエストを送っていたこと、応答が 1 バイトも届く前に接続が終わったこと、リクエストに本文が無いこと、メソッドが `GET`、`HEAD`、`OPTIONS`、`TRACE` のどれかであるか `Idempotency-Key`・`X-Idempotency-Key` ヘッダーが付いていることです。それ以外は失敗として扱います
- 新しいリクエストは、upstream に開いている HTTP/2 の接続を古いものから順に試します。送り直しで最初に試す接続は、送り直し 1 回ごとに（ほかのリクエストの分も数えて）1 つずつずらします。nginx の `keepalive_requests` のように、一定数のリクエストで接続を閉じる upstream で、1 つの接続に断られたリクエストが、次に閉じられる接続へ集中しないようにするためです
- Gateway は、HTTP/1 と HTTP/2 のアップストリーム接続を、使われないまま `idle_conn_timeout` が過ぎると閉じます。HTTP/2 の PING ではこの時間を数え直しません。設定の再読み込みで使わなくなった接続や、GOAWAY を受けた接続は、処理中のリクエストが終わると閉じます。
- `max_conns_per_host` に達しても、HTTP/2 のストリームに空きができれば、待っていたリクエストをその接続で送れます。
- 復旧を確かめるための枠がすでに埋まっている場合は、次の候補を使います。送信前に飛ばした候補は再試行の回数に含めません。
- retry（`retry_attempts`、`retry_methods`）は、プールの中の別の接続先に 1 回ずつ送り直します。upstream が 1 つのルートでは再送しません。また、送り直すのは本文をもう一度読める場合だけです。`buffer_request_body`（プロキシ全体の設定）を有効にしているときか、本文の無いリクエストが当たります。それ以外は 1 回だけ送り、最初の応答を返します。1.7.3 からは、`Content-Length` も `Content-Type` も付けない HTTP/3 のリクエスト（ブラウザーの `GET` など）に本文が無ければ、そのパスを WAF が検査するかどうかにかかわらず、本文の無いリクエストとして扱います。送り直すことも、応答キャッシュを使うこともできます
- 本文の無いリクエストは、本文のフレーミングを付けずに upstream へ送ります。HTTP/1 の upstream には空のチャンク形式の本文を送らず、HTTP/2 の upstream には空の DATA フレームを送りません。本文の無い `POST`、`PUT`、`PATCH` には `Content-Length: 0` を付けます
- リクエストのトレーラーは、既定では転送しません。トレーラーは本文の後に届くため、そのときには WAF の判定が終わり、リクエストはすでに upstream に届いています。アプリケーションがトレーラーを読む場合は `server.forward_request_trailers=true` を設定してください（1.7.4〜1.7.6 は、HTTP/2 と HTTP/3 のクライアントのトレーラーを常に転送していました）。gRPC が使うレスポンスのトレーラーには影響しません
- HTTP/2 のアップストリームに転送するトレーラーに、禁止された名前（`Te`、`Keep-Alive` など）があれば、Gateway は `400` を返します。
- この設定を有効にした場合、HTTP/2 または HTTP/3 のクライアントが `Trailer` ヘッダーで予告したトレーラーは、本文のデータの有無にかかわらず、HTTP/2 と HTTP/1 のどちらの upstream へも転送します。値は本文の終わりで読むため、クライアントが最後にしか分からない値（チェックサムや最終ステータスなど）も届きます。トレーラーを予告したリクエストは、HTTP/1 の upstream へは chunked 形式の本文で、HTTP/2 の upstream へは `content-length` 無しで送ります。予告の無いトレーラーは、upstream に届かないことがあります。トレーラーを予告しないリクエストは、クライアントが送ったままの形式で送ります。HTTP/1 のクライアントのトレーラーは転送しません
