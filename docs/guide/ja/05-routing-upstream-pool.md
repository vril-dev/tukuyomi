# 第5章　ルーティング、Upstream、Backend Pool

第3・4 章で tukuyomi の **配備** をひととおり押さえました。本章からは、配備
した tukuyomi が **実際の HTTP request をどう routing するか** に踏み込みます。

tukuyomi の routing は、`Routes`、`Upstreams`、`Backend Pools` という
**3 つの構成要素** が、明確な役割分担をもって積み重なる形になっています。
本章ではまずこの 3 層モデルを概観し、それから request 1 本が tukuyomi の
内部でどの順で処理されるか、`Backends` 画面で何ができるか、Dynamic DNS
Discovery と Sticky Sessions の動作、`dry-run` の使い方までを見ていきます。

## 5.1　3 層モデル ── Routes / Upstreams / Backend Pools

tukuyomi の `Proxy Rules` 画面は、operator workflow を次の順で見せます。

1. **Upstreams**: direct backend node の catalog
2. **Backend Pools**: named upstream をまとめた route 単位の balancing group
3. **Routes** / **Default route**: host / path / method などの match と、
   その先の binding（pool または upstream）

それぞれの責務を 1 つずつ確認します。

### 5.1.1　Upstreams

`Upstreams` は、**Runtime Apps が所有しない direct backend node の catalog**
です。各行は次のいずれかを使います。

- 静的な `url`（例: `http://app.internal:8080`）
- DNS による `discovery`（5.5 節で扱います）

各 upstream は `name` を持ち、これが Backend Pool や Route から参照される
**唯一の identifier** になります。

最小の例は次のとおりです。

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

`Upstreams` の各行には専用の `Probe` ボタンがあり、**画面全体に対して
あいまいな target を撃つのではなく**、その行に書かれた configured upstream
1 件に対してだけ疎通確認を行います。誤検知の少ない operator UX を意識した
作りになっています。

なお、`Runtime Apps`（PHP-FPM / PSGI）が listen する target は、`Runtime
Apps` 側が server-owned で生成する **generated backend** として登場します。
これは `Upstreams` には現れず、また `Runtime Apps` は configured upstream URL
を書き換えません。`primary` という名の configured upstream は、Runtime Apps
で何かが生成されたあとも `Proxy Rules > Upstreams` に書いた URL のまま残り
ます。

### 5.1.2　Backend Pools

`Backend Pools` は、`Upstreams` で定義した **named upstream を組み合わせて
作る、route 単位の balancing group** です。`members[]` には upstream 名を
並べるだけで、URL や discovery 設定は再記述しません。

```json
{
  "backend_pools": [
    { "name": "site-localhost", "strategy": "round_robin", "members": ["localhost1", "localhost2"] },
    { "name": "site-app",       "strategy": "round_robin", "members": ["localhost3", "localhost4"] }
  ]
}
```

`strategy` は `round_robin` か `least_conn` です。同じ key の request を同じ
backend に振り分けたいときは、pool に `hash_policy`（`client_ip` / `header` /
`cookie` / `jwt_sub`）を書きます。`header` と `cookie` では、読む名前を
`hash_key` に書きます。`hash_policy` を書くと、`round_robin` の代わりに hash
で選びます。`least_conn` と併用した場合は `least_conn` が先に働き、
`hash_policy` は使われません。

### 5.1.3　Routes と Default route

`routes[]` は `priority` 昇順の **first-match** で評価されます。route 選択順
全体は次のとおりです。

1. explicit `routes[]`
2. DB `sites` domain 由来の generated host fallback route
3. `default_route`

`upstreams[]` は転送先のカタログです。route、generated site route、
または `default_route` から明示的に選択しない限り、公開トラフィックは
流れません。

route の match は、host と path の両方で書けます。

- host match: exact または `*.example.com` のサフィックス match
- path match: `exact` / `prefix` / `regex` の 3 種類。1.7.5 から、`/api` に対する
  `//api/x` のような、同じ path の別の書き方にも一致します（A.5.14）

route の binding は次のいずれかです。

- `action.backend_pool`: balancing 標準の binding
- `action.upstream`: direct upstream 名（`Upstreams` に書いた行）。
  server-generated Runtime App target はここでは route target として使いません。

加えて、route 単位で次の制御が書けます。

- `action.canary_upstream` と `action.canary_weight_percent`: route-level の
  canary
- `action.host_rewrite` / `action.path_rewrite.prefix` / `action.query_rewrite`:
  outbound rewrite
- `action.request_headers` / `action.response_headers`: bounded な header 制御
- `access.allow_cidrs` / `access.deny_cidrs`: route 単位の送信元 IP 許可／
  拒否リスト。拒否 CIDR が先に評価され、許可 CIDR が 1 件でもある場合は
  Gateway listener が見ている送信元 IP がそこに一致する必要があります。
  これは socket の送信元アドレスを使います。PROXY protocol を有効化している
  listener では、listener が受け付けた PROXY protocol の送信元を使います。
  特定の送信元だけを許可したい場合は `access.allow_cidrs` だけを設定し、
  `access.deny_cidrs` は空のままにします。`*` は使わず、全範囲を表す CIDR
  (`0.0.0.0/0` など) を deny 側に入れると、allow 側より優先されるため
  許可したい送信元も拒否されます。

最後に、**`response_header_sanitize`** が最終的な response-header safety gate
として効きます。これは bypass できない構造的な安全機構です。

### 5.1.4　最小 route-scoped backend pool 例

3 層がすべて揃った最小の例は次のようになります。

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

## 5.2　Request flow ── 1 本の request が辿る順序

route の match と binding をどう書くかを理解するうえで、request 1 本が
tukuyomi 内部で辿る順序を押さえておきます。

1. **request metadata resolution**
   - country など、request の付帯情報（resolved metadata）を決める。
     country は、`header` mode では信頼する proxy から届いた
     `X-Country-Code`、`mmdb` mode では MMDB の結果を使う（付録 A.5.2）
   - IP reputation はここでは決めず、手順 4 の request-security plugin の
     1 つが評価する
2. **route classification と rewrite planning**
   - `routes[]` の first-match を決定し、host / path / query rewrite を
     計画する
   - この時点で `proxy_route` log が emit される
   - `selected_upstream` / `selected_upstream_url` は **まだ確定していない**
     ので log には出さない
3. **route source access**
   - 選択された route に `access.allow_cidrs` または `access.deny_cidrs` が
     ある場合、Gateway は WAF や upstream 通信の前に、listener が見ている
     送信元 IP を評価する。path が 2 通り以上に読めるときは、それぞれの読み方で
     選ばれる route のすべてが送信元を許可する必要がある
4. **country block / request-security plugins / rate limit / WAF**
   - 順に request を検査する
   - 1.7.5 から、`..` の segment を含むなど、転送してはいけない path には、WAF の
     後で `400` を返す（A.5.14）
5. **final target selection**
   - backend pool の中から 1 つの target を選ぶ
6. **proxy transport または direct static / php-fpm serving**
   - 選ばれた target に対して proxy するか、static / PHP-FPM へ直接 serving
     する

`proxy_access` と post-selection の transport log は、5 で final target が
確定したあとに `selected_upstream` / `selected_upstream_url` を出します。
**route 段階の log（`proxy_route`）と、target 確定後の log（`proxy_access`）
は意味が違う** という点に注意してください。

### 5.2.1　Upstream failure 時の応答

upstream の failure 時に何を返すかは、proxy 全体の設定である
`error_html_file` と `error_redirect_url` の有無で変わります。route ごとには
指定できません。

- 両方未設定: 既定の `502 Bad Gateway`
- `error_html_file` 設定時: HTML client にはメンテナンスページ、その他は
  plain text の `503`
- `error_redirect_url` 設定時: `GET` / `HEAD` を redirect、その他は、HTML を
  受け付ける client には組み込みの HTML の `503`、それ以外には plain text の
  `503`

`error_html_file` には、名前が `.html` または `.htm` で終わり（大文字小文字は
問いません）、大きさが 1 MiB 以下の通常のファイルを指定します。シンボリック
リンクを指定した場合は、リンク先のファイルも同じ条件を満たす必要があります。
Gateway はファイルを設定の適用時に読み込むため、ファイルを書き換えたら設定を
適用し直してください。この条件に合わない設定は、検証・保存・ロールバック・
起動時の読み込みで拒否されます。保存済みの設定がこの条件に合わない場合は、
ほかの不正なプロキシ設定と同じく、修正するまで Gateway は起動しません。

HTTP/1・HTTP/2・HTTP/3 の client は、HTTP/1 の upstream が body をすべて
読む前にアップロードを拒否した場合も、`413` などの応答を
そのまま受け取れます。

HTTP/1 の client は、Gateway が request の body を読み終えた後なら、
接続を切って upstream への request や接続待ちを取り消せます。body が
なければ、header を読み終えた時点から取り消せます。送信側だけを
閉じた場合も同じです。

`max_response_buffer_bytes` が `0` より大きいと、Gateway は upstream の
response をこの大きさまで buffer してから返します。超える response（`HEAD` を
除く）は upstream の failure として扱い、上のとおりに応答します。seed の既定は `0` で、大きな
response（download など）も通ります。response compression を使うには `0` より
大きい値が必要です。これは proxy 全体の設定です。`0` にすると buffer せずに流し、途中で切れた response は次の段落の
とおりに扱います。

宣言した `Content-Length` より body が短い、または chunked body が終わり
まで届かない upstream の response も、response を buffer する構成
（`max_response_buffer_bytes` が `0` より大きい）では failure として扱い、
上のとおりに返します。buffer しない構成では、client へ status を送った後
なので、response を途中で打ち切ります。HTTP/1 では body の終わりを送らずに
connection を閉じ、HTTP/2 と HTTP/3 では stream を reset します。こうして
打ち切った response と、client が途中で切断した response は、response cache
に保存しません。

## 5.3　Backends 画面 ── runtime での backend 操作

`Backends` 画面は、direct upstream backend object を一覧する画面であると
同時に、**runtime で backend を操作するための盤** でもあります。

操作対象になるのは次の 2 つです。

- `Upstreams` で定義した **static direct upstream**
- DNS discovery で **materialize された target**

可能な runtime 操作は、

- `enabled`
- `draining`
- `disabled`
- 正の整数値での `weight_override`

の 4 種類です。これらの override は、DB `upstream_runtime` ドメイン
（`data/conf/upstream-runtime.json` は seed / export）に保存されます。
override が無い backend は、DB `proxy_rules` の設定どおりに動きます。

ここで重要なのは「**何が `Backends` の操作対象になり、何がならないか**」
を区別することです。

| object | `Backends` で操作 |
|---|---|
| static direct upstream（`Upstreams` 行） | できる |
| DNS discovery で materialize された target | できる |
| Runtime App generated target | **できない**（`Runtime Apps` 側で扱う） |

つまり、Runtime Apps が動的に生成した backend は `Backends` には現れず、
`Runtime Apps` 画面の Process Lifecycle 制御がそれに相当します。

### 5.3.1　drain / disable / unhealthy の扱い

`draining` / `disabled` / `unhealthy` のどれかに該当する backend は、
**新規 target selection から外れます**。すでに張られている inflight な
connection はそのまま流れ、新規だけが他 backend に振り分けられます。
例外は、次に説明する試行の 1 request だけです。

アップストリームから応答の本文が途中までしか届かなかった場合、Gateway は
その失敗をヘッダー受信までの失敗とは別に数えます。
連続して `passive_failure_threshold` 回に達すると、有効な設定に従って
バックエンドを `unhealthy` にするか、サーキットブレーカーを開きます。
本文を最後まで受け取ると連続回数は 0 に戻ります。クライアントの切断、
キャンセル、試行ごとのタイムアウトは本文の失敗に数えません。

passive health（`passive_health_enabled`）が `unhealthy` にした backend は、
次のように戻ります。

- active health check がない（`health_check_path` が未設定の）場合は、
  待ち時間の後に 1 request だけをその backend に送ります。成功すれば
  backend は再び使われ、失敗すれば `unhealthy` のまま次の待ち時間に
  入ります。応答が返るまで、ほかの request は送りません。client が途中で
  cancel した request は成功にも失敗にも数えず、次の request が改めて
  試します。
- 待ち時間は `circuit_breaker_open_sec` です（未設定なら 30 秒、上限は
  3600 秒）。circuit breaker の有効・無効にかかわらず使います。
  `circuit_breaker_half_open_requests` が 2 以上でも、送るのは
  1 request です。
- 試行に使うのは、通常の client request です。backend がまだ停止して
  いると、retry で別の backend に回らない限り、その request はエラーに
  なります。
- `health_check_path` を設定している場合は、active health check が
  backend を戻します。

待ち時間を過ぎると、次の request が試すまでの間、`Backends` ではその
backend が `unhealthy` かつ selectable と表示されます。

`proxy_access` log には、selected backend の runtime state として次の field
が出ます。

- `selected_upstream_admin_state`
- `selected_upstream_health_state`
- `selected_upstream_effective_selectable`
- `selected_upstream_effective_weight`
- `selected_upstream_inflight`

block された request には、これらの selected-backend 系 field は **出さない**
仕様です。

## 5.4　Forwarded ヘッダーと観測用ヘッダー

通常の `http://` / `https://` upstream proxy では、tukuyomi が次の header を
**自動的に付与** します。

- `X-Forwarded-For`
- `X-Forwarded-Host`
- `X-Forwarded-Proto`

さらに、`emit_upstream_name_request_header=true` を有効化すると、次も
追加できます。

- `X-Tukuyomi-Upstream-Name`

これは内部 observability 用の header です。挙動には次の安全側仕様が入って
います。

- proxy は inbound 側の同名 header を **一度除去** してから付け直す
- 最終 target が **`Proxy Rules > Upstreams` の configured named upstream、
  または Sites の `default_upstream` から生成された target（名前は
  `site:<site 名>`）であったとき** だけ付与される
- Runtime App generated target には **付与しない**
- route-level の `request_headers` から **上書きできない**

これらの runtime 管理 header は、route-level `request_headers` で override
不可、というのが基本ルールです。

## 5.5　Dynamic DNS Backend Discovery

container / Kubernetes 環境のように、backend address を **DNS が管理する**
ケースでは、`upstreams[].discovery` を使います。Routes / Backend Pools は
従来どおり canonical な upstream name を参照しますが、その背後の実 target
は DNS の解決結果から materialize されます。

```json
{
  "upstreams": [
    {
      "name": "app",
      "enabled": true,
      "weight": 1,
      "discovery": {
        "type": "dns",
        "hostname": "app.default.svc.cluster.local",
        "scheme": "http",
        "port": 8080,
        "record_types": ["A", "AAAA"],
        "refresh_interval_sec": 10,
        "timeout_ms": 1000,
        "max_targets": 32
      }
    },
    {
      "name": "api-srv",
      "enabled": true,
      "weight": 1,
      "discovery": {
        "type": "dns_srv",
        "service": "http",
        "proto": "tcp",
        "name": "api.default.svc.cluster.local",
        "scheme": "https",
        "refresh_interval_sec": 10,
        "timeout_ms": 1000,
        "max_targets": 32
      }
    }
  ]
}
```

discovery のルールは次のとおりです。

- `type=dns` は A / AAAA record を解決します。`hostname`、`scheme`、`port`
  が必須です。
- `type=dns_srv` は `_service._proto.name` を解決し、SRV の port を使います。
- `scheme` は `http` / `https` のみです。`fcgi` / `static` は discovery 対象
  外です。
- DNS は **request ごとに解決しません**。更新間隔は `refresh_interval_sec`
  で制御します。
- 初回 lookup が失敗し、last-good が無い場合、その upstream は **selectable
  target が 0** になります。
- 後続 lookup が失敗した場合は、**last-good target set を保持** します。
- materialized target と discovery error は、`Backends` と health status から
  確認できます。

## 5.6　Backend Pool Sticky Sessions

`backend_pools[].sticky_session` は、**proxy が署名付きの affinity Cookie を
発行する** 機能です。`hash_policy=cookie` がアプリ側 Cookie を hash 入力に
するだけなのに対し、`sticky_session` は load-balancer Cookie を proxy 自身が
発行・更新します。

```json
{
  "backend_pools": [
    {
      "name": "site-api",
      "strategy": "round_robin",
      "members": ["api-a", "api-b"],
      "sticky_session": {
        "enabled": true,
        "cookie_name": "tky_lb_site_api",
        "ttl_seconds": 86400,
        "path": "/",
        "secure": true,
        "http_only": true,
        "same_site": "lax"
      }
    }
  ]
}
```

挙動の要点は次のとおりです。

- 有効な sticky Cookie は、**round-robin / least-conn / hash selection より
  優先**されます。
- 次のいずれかに該当する sticky target は無視されます: invalid / expired /
  tampered / unknown / disabled / draining / unhealthy。ただし、passive health
  が外した backend は、待ち時間を過ぎると、その sticky Cookie を持つ request
  が、もう一度試す 1 request になることがあります（5.3.1 節）。
- Cookie 値は署名され、selected target identifier と expiry **だけ** を保持
  します。**backend URL は含めません**。
- 署名 key は **process-local** で起動時に生成されます。restart 後の古い
  Cookie は安全に拒否され、次の応答で更新されます。
- `same_site=none` を選ぶ場合は `secure=true` が必須です。

route から sticky pool を使う側の例は、5.1.4 節の最小例どおりに `action.backend_pool`
を pool 名に向けるだけです。

## 5.7　Rewrite と route action の使い分け

route action では、outbound 側を bounded に整形できます。host / path / query
rewrite と header 制御を組み合わせると、たとえば次のような route が書けます。

```json
{
  "routes": [
    {
      "name": "service-a-prefix",
      "enabled": true,
      "priority": 10,
      "match": {
        "hosts": ["api.example.com"],
        "path": { "type": "prefix", "value": "/servicea/" }
      },
      "action": {
        "upstream": "service-a",
        "host_rewrite": "service-a.internal",
        "path_rewrite": { "prefix": "/service-a/" }
      }
    }
  ]
}
```

この route は、`api.example.com/servicea/...` への request を、host を
`service-a.internal` に書き換え、path prefix を `/servicea/` から
`/service-a/` に rewrite して、direct upstream `service-a` に流します。

## 5.8　dry-run で route を検証する

proxy rule に手を入れる前後で、**特定の host / path がどの route に
classify されるか** を試すには、`/tukuyomi-api/proxy-rules/dry-run` を使います。

管理 UI の `User` 画面で personal access token を作り、環境変数
`WAF_ADMIN_TOKEN` に入れておきます。権限は既定の `Read only` で足ります。保存する
前の設定を `raw` に入れて試すときは、`Read and write` の token を使います。次の例は、
既定の `:9090` で待ち受けている Gateway に送ります。

```bash
curl -sS \
  -H "Authorization: Bearer ${WAF_ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -X POST \
  --data '{"host":"api.example.com","path":"/servicea/users"}' \
  http://127.0.0.1:9090/tukuyomi-api/proxy-rules/dry-run
```

`dry-run` は実際には request を流さず、どの route に当たるか、rewrite 後の
host / path / query、選ばれる upstream、最終的な URL を返します。本番
traffic を流す前に、新しい route や rewrite が意図どおりに当たるかを確認する
のに有効です。

`dry-run` に関連して、route 周りの主な log field は次のとおりです。

- `proxy_route`
- `original_host` / `original_path` / `original_query`
- `rewritten_host` / `rewritten_path` / `rewritten_query`
- `selected_route`

`proxy_route` は route classification 後・final target selection 前に
出るため、selected upstream 系の field は持たない、という点を改めて
意識してください。

## 5.9　次章への橋渡し

ここまでで、tukuyomi の routing がどう構成され、request がどう流れ、runtime
で backend をどう操作するか、までを通り抜けました。

次の第6章では、**選んだ backend に対して tukuyomi が話す upstream HTTP
プロトコル** ── HTTP/1.1、HTTP/2（TLS あり）、h2c upstream、混在 topology
での挙動 ── を扱います。
