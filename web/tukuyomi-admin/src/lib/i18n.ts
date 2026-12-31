import { createContext, useContext } from "react";

export type Locale = "en" | "ja";

type TranslationVars = Record<
  string,
  string | number | boolean | null | undefined
>;

export type I18nContextValue = {
  locale: Locale;
  setLocale: (locale: Locale) => void;
  tx: (key: string, vars?: TranslationVars) => string;
};

const STORAGE_KEY = "tukuyomi_admin_locale";
const DEFAULT_LOCALE: Locale = "en";

const JA_STRINGS: Record<string, string> = {
  "Checking admin session...": "管理セッションを確認しています...",
  Status: "Status",
  Logs: "Logs",
  Rules: "Rules",
  "Bypass Rules": "Bypass Rules",
  "Country Block": "Country Block",
  "Rate Limit": "Rate Limit",
  "Route Access": "Route Access",
  "IP Reputation": "IP Reputation",
  Notifications: "Notifications",
  "Bot Defense": "Bot Defense",
  "Semantic Security": "Semantic Security",
  "FP Tuner": "FP Tuner",
  "FP Tuner Provider": "FP Tuner のプロバイダー",
  "HTTP endpoint (bridge)": "HTTP エンドポイント（Bridge）",
  "FP Tuner API Key": "FP Tuner の API キー",
  "FP Tuner Endpoint": "FP Tuner のエンドポイント",
  "Leave blank for the official API. Set the full URL only for a compatible server.":
    "公式の API を使う場合は空欄にします。互換サーバーを使う場合だけ、URL 全体を入力します。",
  "FP Tuner Model": "FP Tuner のモデル",
  "FP Tuner Effort": "FP Tuner の推論の深さ（effort）",
  "Send WAF blocks to Center": "WAF のブロックの記録を Center に送る",
  "Sends the recent blocks with host, path, method, rule, variable and an example value. Common forms of passwords, tokens, email and IP addresses, card and phone numbers are masked. Operators of Center can then also ask this Gateway for proposals and have it apply an exclusion that they approve. After you turn this off and restart the Gateway, it removes the blocks from Center.": "最近のブロックを、ホスト、パス、メソッド、ルール、変数、値の例とともに送ります。パスワード、トークン、メールアドレス、IP アドレス、カード番号、電話番号の代表的な形式は伏せます。また、Center の運用者が、この Gateway に除外の提案を依頼し、承認した除外を適用できるようになります。オフにして Gateway を再起動すると、Center に残っている記録は消えます。",
  "How much the model reasons, such as low, medium or high. The levels differ by model. Leave blank for the default of the model.":
    "モデルの推論の深さです。low、medium、high などを指定します。使える値はモデルによって異なります。空欄の場合は、モデルの既定値になります。",
  "Cache Rules": "Cache Rules",
  "Proxy Rules": "Proxy Rules",
  Sites: "Sites",
  User: "ユーザー",
  Settings: "Settings",
  Observe: "Observe",
  Security: "Security",
  Proxy: "Proxy",
  "WAF Engine": "WAF Engine",
  "Current WAF Engine": "現在のWAF Engine",
  unavailable: "利用不可",
  Unavailable: "利用不可",
  "Select a registered WAF engine. Unavailable engines are shown for planning but cannot be saved in this build.":
    "登録済みの WAF engine を選択します。利用不可の engine は計画用に表示されますが、この build では保存できません。",
  "CRS, Rollback, and FP Tuner": "CRS、ロールバック、FP Tuner",
  "Request Body Inspection": "リクエストボディの検査",
  "Current Request Body Inspection": "現在のリクエストボディの検査",
  "Inspect and block": "検査して遮断",
  "Detect only": "検知のみ",
  "Do not inspect": "検査しない",
  "Inspects form, multipart, JSON, and XML request bodies. Detect only logs body-based blocks without stopping requests; use it, a bypass entry, or rule exclusions for false positives before turning inspection off.":
    "フォーム、multipart、JSON、XML のリクエストボディを検査します。「検知のみ」はボディが原因の遮断をログに残すだけで、リクエストは止めません。誤検知には、検査をオフにする前に「検知のみ」、bypass の設定、ルールの除外を使ってください。",
  "Request bodies are not inspected. Attacks in forms, JSON, XML, and uploads reach upstreams unchecked.":
    "リクエストボディを検査していません。フォーム、JSON、XML、アップロードに含まれる攻撃は、検査されずに upstream へ届きます。",
  "Body Inspection Limit (bytes)": "ボディ検査の上限（バイト）",
  "Use global setting": "全体の設定に従う",
  "Global limit": "全体の上限",
  "Base rules (WAF stays on)": "基本ルール（WAF は有効のまま）",
  "Oversized Request Bodies": "上限を超えるリクエストボディ",
  "Inspect prefix, then pass": "先頭だけ検査して通す",
  "Reject (413)": "413 で拒否する",
  "Bodies larger than the limit are inspected up to the limit. Rejecting them also stops large uploads.":
    "上限を超えるボディは上限まで検査します。拒否にすると、大きなアップロードも止まります。",
  Operations: "Operations",
  Coraza: "Coraza",
  "Request Controls": "リクエスト制御",
  "runtime health": "稼働状態",
  "events and traces": "イベントとトレース",
  "health, logs, alerts": "状態、ログ、通知",
  "base directives": "基本ディレクティブ",
  "base WAF load order": "base WAF 読み込み順",
  "Coraza and base WAF load order": "Coraza と base WAF 読み込み順",
  "path overrides": "パス例外",
  "country deny list": "国別拒否設定",
  "traffic policies": "トラフィック方針",
  "allow/block feeds and CIDRs": "許可/拒否フィードとCIDR",
  "rules, reputation, anomaly defense": "ルール、レピュテーション、異常防御",
  "state-based alert delivery": "状態連動アラート",
  "ua challenge policy": "UAチャレンジ方針",
  "heuristic anomaly scoring": "ヒューリスティック異常判定",
  "propose and apply exclusions": "除外提案と適用",
  "edge cache behavior": "エッジキャッシュ動作",
  "upstream and transport tuning": "upstream と transport の調整",
  "hostname ownership and tls binding": "ホスト名管理とTLS紐付け",
  "routes, cache, traffic ownership": "ルーティング、キャッシュ、配送管理",
  "startup config, session, verify manifest":
    "startup 設定、session、verify manifest",
  "account, password, tokens": "アカウント、パスワード、トークン",
  "runtime helpers and access": "ランタイム補助とアクセス管理",
  "Control Room": "Control Room",
  "Coraza + CRS Security Gateway": "Coraza + CRS セキュリティゲートウェイ",
  "Fast operator console for routes, policy, and runtime changes.":
    "ルート、ポリシー、ランタイム変更を素早く扱うための運用コンソールです。",
  "Current Group": "Current Group",
  "Current Panel": "現在の画面",
  Dashboard: "ダッシュボード",
  "Auth Disabled": "認証無効",
  Session: "セッション",
  "Expires {time}": "{time} に期限切れ",
  Logout: "ログアウト",
  Language: "言語",
  English: "English",
  Japanese: "日本語",
  "Admin Sign In": "管理ログイン",
  "Username or email": "ユーザー名またはメールアドレス",
  "admin username or email": "管理ユーザー名またはメールアドレス",
  Password: "パスワード",
  "admin password": "管理パスワード",
  "Login failed": "ログインに失敗しました",
  "Signing in...": "ログイン中...",
  "Sign In": "ログイン",
  "Enter the 6-digit code from your authenticator app or a recovery code.":
    "認証アプリの6桁コード、またはリカバリーコードを入力してください。",
  "Authentication code": "認証コード",
  "6-digit code or recovery code": "6桁コードまたはリカバリーコード",
  Verify: "確認",
  "Back to password": "パスワード入力へ戻る",
  Error: "Error",
  "Loading status...": "ステータスを読み込んでいます...",
  Running: "稼働中",
  Degraded: "低下",
  "Not running": "未起動",
  "Security Controls": "セキュリティ制御",
  "Security Control Overview ({hours}h)":
    "セキュリティ制御概要（{hours}時間）",
  "WAF Block Overview ({hours}h)": "WAFブロック概要（{hours}時間）",
  Range: "期間",
  "Scanned {lines} lines · Updated {time}": "{lines} 行を走査 · 更新 {time}",
  "Blocked (Last 1h)": "ブロック数（直近1時間）",
  "Blocked (Last 24h)": "ブロック数（直近24時間）",
  "Blocked (In Scan Window)": "ブロック数（走査期間）",
  "Active Controls (24h)": "有効化された制御（24時間）",
  "Active Controls ({hours}h)": "有効化された制御（{hours}時間）",
  "Scan coverage: {start} - {end}": "走査範囲: {start} - {end}",
  "Top Blocks (24h)": "上位ブロック（24時間）",
  "Top Blocks ({hours}h)": "上位ブロック（{hours}時間）",
  "Top Blocked Paths (24h)": "上位ブロックパス（24時間）",
  "Top Blocked Paths ({hours}h)": "上位ブロックパス（{hours}時間）",
  "Top Blocked Countries (24h)": "上位ブロック国コード（24時間）",
  "Top Blocked Countries ({hours}h)":
    "上位ブロック国コード（{hours}時間）",
  "WAF Rule IDs (24h)": "WAF Rule ID（24時間）",
  "WAF Blocks (24h)": "WAFブロック数（24時間）",
  "WAF Blocks (In Scan Window)": "WAFブロック数（走査期間）",
  "Top Rule IDs (24h)": "上位 Rule ID（24時間）",
  "Top Paths (24h)": "上位パス（24時間）",
  "Top Countries (24h)": "上位国コード（24時間）",
  "Updating security stats...": "セキュリティ統計を更新しています...",
  "Failed to load security stats: {error}":
    "セキュリティ統計の読み込みに失敗しました: {error}",
  "Updating WAF block stats...": "WAFブロック統計を更新しています...",
  "Failed to load WAF block stats: {error}":
    "WAFブロック統計の読み込みに失敗しました: {error}",
  "API Base": "APIベース",
  "Rules File": "ルールファイル",
  "Base Rule Asset": "ベースルールアセット",
  "CRS Enabled": "CRS有効",
  "Rate Limit Enabled": "レート制限有効",
  "Bot Defense Enabled": "Bot防御有効",
  "Semantic Mode": "セマンティックモード",
  "Hot Log Retention Days": "Hotログ保持日数",
  "DB Rows (Total)": "DB行数（全体）",
  "DB Rows (WAF Block)": "DB行数（WAF block）",
  "DB Size": "DBサイズ",
  "DB Last Sync Scan Lines": "DB最終同期走査行数",
  "No data (last 24h)": "データなし（直近24時間）",
  "Blocked Requests by Control": "制御別ブロック数",
  "Blocked Requests by Hour": "時間別ブロック数",
  "No data": "データなし",
  "No blocked requests in selected range": "選択期間にブロックはありません",
  "Rule asset": "ルールアセット",
  "New rule asset": "新規ルールアセット",
  "Base rule": "ベースルール",
  "Bypass rule": "Bypass rule",
  "Enable on save": "保存時に有効化",
  "Base WAF rule set": "ベースWAFルールセット",
  "Base WAF rules": "ベースWAFルール",
  "Coraza CRS rules": "Coraza CRSルール",
  "Coraza CRS setup": "Coraza CRS setup",
  "Coraza CRS rule": "Coraza CRS rule",
  "Bypass rule snippet": "Bypass rule snippet",
  "Bypass snippets": "Bypass snippets",
  Advanced: "Advanced",
  "Runtime WAF rules": "Runtime WAF rules",
  "Enable all CRS": "CRS を全て有効化",
  "Disable all CRS": "CRS を全て無効化",
  "Save CRS": "CRS を保存",
  setup: "setup",
  Loaded: "読み込み済み",
  "CRS setup": "CRS setup",
  "Add base rule asset": "ベースルールアセットを追加",
  "Add bypass snippet": "Bypass snippet を追加",
  "Manage base WAF rule assets in runtime load order.":
    "base WAF rule asset を runtime 読み込み順で管理します。",
  "Manage Coraza CRS and base WAF rule assets in runtime load order.":
    "Coraza CRS と base WAF rule asset を runtime 読み込み順で管理します。",
  Usage: "用途",
  "Referenced by": "参照元",
  "Not referenced": "未参照",
  "{count} refs": "{count} 件参照",
  "Delete failed": "削除に失敗しました",
  "Delete this rule asset?": "このルールアセットを削除しますか？",
  "Move up": "上へ移動",
  "Move down": "下へ移動",
  "Path is empty": "パスが空です",
  "At least one base rule asset is required":
    "最低 1 つの base rule asset が必要です",
  "Full bypass": "完全バイパス",
  Refresh: "更新",
  "Saving...": "保存中...",
  "Save & hot reload": "保存して即時反映",
  Save: "保存",
  "Load failed: {error}": "読み込みに失敗しました: {error}",
  "Loading rules...": "ルールを読み込んでいます...",
  "No rule files configured.": "ルールファイルが設定されていません。",
  "No bypass snippets configured.": "Bypass snippet は設定されていません。",
  Lines: "行数",
  Chars: "文字数",
  Unvalidated: "未検証",
  Valid: "有効",
  Invalid: "無効",
  Unsaved: "未保存",
  "CRS Disabled": "CRS無効",
  Enabled: "有効",
  Disabled: "無効",
  File: "ファイル",
  Path: "パス",
  "No CRS rule files found.": "CRSルールファイルが見つかりません。",
  "Edit the DB-backed base WAF rule assets loaded into the active rule set.":
    "active rule set に読み込まれる DB-backed base WAF rule asset を編集します。",
  Total: "総数",
  "Last saved: {time}": "最終保存: {time}",
  Loading: "Loading",
  Close: "Close",
  "Validate failed": "検証に失敗しました",
  "Validation failed.": "検証に失敗しました。",
  Validate: "チェック",
  "Failed to save": "保存に失敗しました",
  "Save failed": "保存に失敗しました",
  "One line each:": "1行に1件:",
  or: "または",
  "Insert example": "サンプル追加",
  "# One per line": "# 1行に1件",
  "One country code per line:": "1行に1つの国コード:",
  "# one country code per line": "# 1行に1つの国コード",
  "Blocked countries": "ブロック国数",
  "Manage rate-limit settings in JSON. You can edit both `default_policy` and `rules` on this panel.":
    "JSON でレート制限設定を管理します。この画面では `default_policy` と `rules` の両方を編集できます。",
  "Manage static allow/block CIDRs and optional external feed refresh before bot, semantic, and WAF evaluation.":
    "静的な許可/拒否 CIDR と、bot・semantic・WAF 評価の前に適用する外部フィード更新を管理します。",
  "Fail open": "フェイルオープン",
  "Fail closed": "フェイルクローズ",
  Feeds: "フィード数",
  "Block status": "ブロックHTTPステータス",
  "Effective allow": "実効許可",
  "Effective block": "実効拒否",
  "Feed allow": "フィード許可",
  "Feed block": "フィード拒否",
  "Last refresh: {time}": "最終更新: {time}",
  "Configure aggregate notifications for upstream and security state changes. Notifications are off by default.":
    "upstream とセキュリティ状態変化の集約通知を設定します。通知は既定で無効です。",
  "Sending...": "送信中...",
  "Test send": "テスト送信",
  Sinks: "シンク数",
  "Enabled sinks": "有効シンク数",
  "Active alerts": "アクティブアラート数",
  "Active threshold": "active 閾値",
  "Add email": "email sink を追加",
  "Add header": "ヘッダを追加",
  "Add webhook": "webhook sink を追加",
  "Add webhook or email delivery targets. Disabled sinks stay in the file but do not receive notifications.":
    "webhook または email の配送先を追加します。無効な sink はファイルには残りますが通知は受け取りません。",
  "Cooldown seconds": "cooldown 秒数",
  "Enable notification delivery": "通知配送を有効化",
  "Escalated threshold": "escalated 閾値",
  From: "送信元",
  "Host and port for the SMTP server, for example `smtp.example.invalid:587`.":
    "SMTP サーバの host と port です。例: `smtp.example.invalid:587`。",
  "Minimum seconds between repeated notifications for the same alert state.":
    "同じ alert state に対して通知を再送するまでの最小秒数です。",
  "No notification sinks yet.": "通知 sink はまだありません。",
  "No webhook headers configured.": "webhook ヘッダは未設定です。",
  "Notifications require at least one enabled sink before global delivery can be enabled.":
    "全体の通知配送を有効化するには、少なくとも 1 つの有効な sink が必要です。",
  "One email address per line.": "1 行に 1 つの email address を入力します。",
  "One source per line. Empty input falls back to the runtime default source set.":
    "1 行に 1 つの source を入力します。空の場合は runtime の既定 source set に戻ります。",
  Recipients: "宛先",
  "SMTP address": "SMTP アドレス",
  "SMTP password": "SMTP パスワード",
  "SMTP username": "SMTP ユーザー名",
  "Security sources": "セキュリティ source",
  Sink: "sink",
  "Structured edits validate, save, and hot reload through the existing notification backend API.":
    "構造化編集は既存の notification backend API で検証、保存、hot reload されます。",
  "Subject prefix": "件名 prefix",
  "Thresholds are evaluated over each trigger window before notifications transition state.":
    "通知 state が遷移する前に、各 trigger window 内で閾値を評価します。",
  "Timeout seconds": "timeout 秒数",
  Triggers: "trigger 設定",
  Type: "種別",
  "Use http or https. The runtime sends aggregate alert state changes to this endpoint. Stored secrets are shown as [redacted]. Leave the value to keep the secret, or enter a new one.":
    "http または https を使います。runtime は集約された alert state 変更をこの endpoint に送信します。保存済みの秘密の値は [redacted] と表示されます。そのままにすると保存済みの値を残し、変える場合は新しい値を入力します。",
  "Webhook URL": "webhook URL",
  "Test send failed": "テスト送信に失敗しました",
  Mode: "モード",
  Provider: "プロバイダ",
  enabled: "有効",
  off: "オフ",
  "Heuristic semantic anomaly scoring (`off|log_only|challenge|block`) with thresholds, body inspection limit, and optional local provider supplement.":
    "ヒューリスティックなセマンティック異常スコアリング（`off|log_only|challenge|block`）を、閾値・本文検査上限・任意のローカルプロバイダ補助とあわせて設定します。",
  Inspected: "検査済み",
  Scored: "スコア計算済み",
  "Log Only": "ログのみ",
  Challenge: "チャレンジ",
  Block: "ブロック",
  propose: "提案",
  apply: "適用",
  action: "操作",
  proposed: "提案済み",
  simulated: "シミュレーション",
  applied: "適用済み",
  duplicate: "重複",
  denied: "拒否",
  unknown: "不明",
  Time: "時刻",
  Event: "イベント",
  Actor: "操作主体",
  IP: "IP",
  "Target Path": "対象パス",
  Proposal: "提案",
  Source: "ソース",
  Count: "件数",
  Simulate: "シミュレート",
  "Approval Required": "承認必須",
  "Approval Token": "承認トークン",
  "Approval Error": "承認エラー",
  "Hot Reloaded": "ホットリロード済み",
  "country block": "国別ブロック",
  "ip reputation": "IPレピュテーション",
  "bot defense": "Bot防御",
  semantic: "セマンティック",
  "rate limit": "レート制限",
  waf: "WAF",
  "dry-run": "ドライラン",
  info: "情報",
  "Request {reqID} - {count} events: {events}":
    "リクエスト {reqID} - {count} 件のイベント: {events}",
  "Request {reqID}": "リクエスト {reqID}",
  "not enforced": "未強制",
  none: "なし",
  blocked: "ブロック",
  "rate limited": "レート制限",
  challenged: "チャレンジ",
  "allowed with findings": "所見付き許可",
  allowed: "許可",
  "Blocked by security policy": "セキュリティポリシーによりブロック",
  "Rate limited by rate_limit": "rate_limit によりレート制限",
  "Challenge required by security policy":
    "セキュリティポリシーによりチャレンジが必要",
  "Allowed, but security findings were observed":
    "許可されましたがセキュリティ所見が観測されました",
  "Allowed with no security findings": "セキュリティ所見なしで許可",
  "{left} and {right}": "{left} と {right}",
  "not verified": "未検証",
  invalid: "無効",
  "invalid: {error}": "無効: {error}",
  "valid and anchored": "有効かつアンカー済み",
  "valid (retained segment)": "有効（保持セグメント）",
  "rule {ruleID}": "ルール {ruleID}",
  "=> {action}": "=> {action}",
  "step {step}": "step {step}",
  UNKNOWN: "不明",
  missing: "未設定",
  Workflow: "ワークフロー",
  "Validate, save, and rollback stay on the same raw proxy-rules backend API. Structured edits only touch routing and rewrite fields.":
    "検証、保存、ロールバックは同じ proxy-rules API を使います。構造化エディタが触るのはルーティングと書き換え項目だけです。",
  Upstreams: "upstream 一覧",
  Routes: "ルート数",
  "Default route": "デフォルトルート",
  "Response Header Sanitizer": "レスポンスヘッダサニタイザ",
  "Proxy-level response header safety runs after route response_headers. Use this for product-wide removal policy rather than per-route cleanup.":
    "プロキシ全体のレスポンスヘッダ安全化は route の response_headers の後で適用されます。個別 route の調整ではなく、製品全体の削除ポリシーとして使います。",
  "WAF Debug Response Headers": "WAF デバッグレスポンスヘッダ",
  "Keep these off in normal operation. Turn them on only when you need client-visible hit/rule diagnostics.":
    "通常運用では off のままにしてください。client へ hit/rule 情報を見せて調査したい時だけ on にします。",
  "Expose WAF Debug Headers": "WAF デバッグヘッダを公開",
  "Controls whether proxied responses include X-WAF-Hit and X-WAF-RuleIDs.":
    "proxy 応答に X-WAF-Hit と X-WAF-RuleIDs を含めるかどうかを制御します。",
  "These headers are for troubleshooting only. Keep them off for normal client traffic and prefer logs or audit data for routine observability.":
    "これらのヘッダは調査専用です。通常の client traffic では off にし、平常時の観測には log や audit data を優先してください。",
  Name: "名前",
  URL: "URL",
  Weight: "重み",
  "Define direct backend nodes here. PHP-FPM/PSGI apps are defined in Runtime Apps; to publish one, add an upstream with its listen host and port (fcgi:// or psgi://) and select it from a route.":
    "ここでは direct backend node を定義します。PHP-FPM/PSGI app は Runtime Apps で定義します。公開するときは、その待ち受け host と port を指す upstream（fcgi:// または psgi://）を追加し、route で選びます。",
  "No named upstreams configured. Add one for each direct backend, and one for each Runtime App you publish.":
    "名前付き upstream は未設定です。direct backend ごと、公開する Runtime App ごとに upstream を追加してください。",
  "Upstream #{index}": "upstream #{index}",
  "Name is referenced from route action.upstream.":
    "この名前は route の action.upstream から参照されます。",
  "Name is referenced from backend pools or route action.upstream.":
    "この名前は backend pool または route の action.upstream から参照されます。",
  "Explicit routes run first, then Site routes, and default_route. Upstreams are target definitions only and never expose traffic by themselves.":
    "explicit route、Site route、default_route の順で評価されます。upstream は転送先の定義であり、upstream だけではトラフィックを公開しません。",
  "No explicit route rules configured. Only Site routes or default_route can receive unmatched traffic.":
    "explicit route は未設定です。未一致のトラフィックを受けるのは Site route または default_route だけです。",
  "Configure a default route when unmatched traffic should be forwarded.":
    "未一致のトラフィックを受けるルートが必要な場合は default route を設定します。",
  "Dry Run": "Dry Run",
  "Confirm which route would win and which final upstream URL would be used without changing live traffic.":
    "実トラフィックを変えずに、どの route が選ばれ、最終的にどの upstream URL が使われるか確認します。",
  Host: "ホスト",
  "Optional. Leave empty to simulate host-agnostic routing.":
    "任意です。空のままならホスト非依存のルーティングとしてシミュレートします。",
  Route: "ルート",
  Upstream: "upstream",
  "Final URL": "最終URL",
  "Validate Messages": "Validate Messages",
  "Probe Result": "Probe Result",
  "Recent changes": "Recent changes",
  "Successful proxy-rules apply and rollback operations are recorded here.":
    "proxy-rules の適用とロールバック成功履歴をここに記録します。",
  Limit: "Limit",
  "Actor filter": "Actor filter",
  "Action filter": "Action filter",
  all: "すべて",
  rollback: "ロールバック",
  "Upstream Health": "Upstream Health",
  "Priority decides order. The first matching route wins.":
    "priority が評価順を決めます。最初に一致した route が採用されます。",
  Priority: "優先度",
  Hosts: "ホスト一覧",
  "One host per line. Leave empty to match any host.":
    "1 行に 1 ホスト。空なら任意ホストに一致します。",
  "Path match type": "パスマッチ種別",
  "Path match value": "パスマッチ値",
  "Regex runs against request path only.":
    "正規表現は request path のみに対して評価します。",
  "Exact and prefix values should start with /.":
    "exact と prefix の値は / で始めてください。",
  exact: "exact",
  prefix: "prefix",
  regex: "regex",
  "Allow CIDRs": "許可 CIDR",
  "Deny CIDRs": "拒否 CIDR",
  "One IP or CIDR per line. Empty means any source is allowed unless Deny CIDRs match.":
    "1 行に 1 つの IP または CIDR を入力します。空の場合は、拒否 CIDR に一致しない限り任意の送信元を許可します。",
  "One IP or CIDR per line. Deny CIDRs are checked before Allow CIDRs; leave empty when Allow CIDRs should be the only permit list.":
    "1 行に 1 つの IP または CIDR を入力します。拒否 CIDR は許可 CIDR より先に評価されます。許可 CIDR だけで絞る場合は空にします。",
  "Action upstream": "action upstream",
  "Use a direct upstream name from Upstreams. Runtime App targets are not valid route targets here.":
    "`Upstreams` の direct upstream 名を指定します。Runtime App target はここでは route target として使えません。",
  "Host rewrite": "Host 書き換え",
  "Optional outbound Host header override.":
    "任意の送信先 Host ヘッダ上書きです。",
  "Path rewrite prefix": "パス書き換え prefix",
  "Disabled for regex path routes.": "regex パス route では無効です。",
  "Optional. Example: /service-a/": "任意です。例: /service-a/",
  "Query rewrite": "クエリ書き換え",
  "Applied after route matching. Operations run in remove, remove-prefixes, set, then add order. Route matching itself still ignores query strings.":
    "route 一致後に適用されます。操作順は remove、remove-prefixes、set、add です。route の一致判定自体は引き続き query string を見ません。",
  "Canary upstream": "カナリア upstream",
  "Optional secondary upstream name for weighted canary routing.":
    "重み付きカナリアルーティング用の任意の副 upstream 名です。",
  "Canary %": "カナリア %",
  "1-99 when canary is set.": "canary を設定した場合は 1-99 です。",
  "Hash policy": "ハッシュ方針",
  "Optional sticky/hash routing policy for this route.":
    "この route 用の任意の sticky/hash ルーティング方針です。",
  "Optional sticky/hash policy for members inside this pool.":
    "この pool 内の member 用の任意の sticky/hash 方針です。",
  "Hash key": "ハッシュキー",
  "Required only for header/cookie hash.":
    "header/cookie hash の時だけ必要です。",
  "Sticky session": "Sticky session",
  "One direct upstream name per line. Runtime App targets are not valid backend-pool members.":
    "1 行に 1 つの direct upstream 名を指定します。Runtime App target は backend pool member として使えません。",
  "Issue a signed affinity cookie so clients return to the same selectable backend in this pool.":
    "署名付き affinity Cookie を発行し、この pool 内の同じ選択可能 backend へ client を戻します。",
  "Cookie name": "Cookie 名",
  "Secure cookie": "Secure Cookie",
  "HttpOnly cookie": "HttpOnly Cookie",
  "Cookie contract": "Cookie 契約",
  "Signed value stores upstream name and expiry only. Invalid cookies are ignored.":
    "署名値には upstream 名と期限のみを保存します。不正な Cookie は無視されます。",
  "Request header operations": "リクエストヘッダ操作",
  "set/add/remove are applied after proxy forwarding headers are prepared. Restricted hop-by-hop and X-Forwarded-* names are still rejected by validation.":
    "set/add/remove は proxy 転送ヘッダの準備後に適用されます。hop-by-hop と X-Forwarded-* の制限名は引き続き検証で拒否されます。",
  "set/add/remove are applied after proxy forwarding headers are prepared. Restricted hop-by-hop, X-Forwarded-*, and X-Tukuyomi-Upstream-Name are still rejected by validation.":
    "set/add/remove は proxy 転送ヘッダの準備後に適用されます。hop-by-hop、X-Forwarded-*、X-Tukuyomi-Upstream-Name の制限名は引き続き検証で拒否されます。",
  "Named Upstream Observability Header": "Named Upstream Observability Header",
  "Optionally tell backend applications which named upstream handled the request. This is observability-only and applies only to Proxy Rules > Upstreams targets.":
    "必要な場合だけ、どの named upstream が request を処理したかを backend application へ伝えます。用途は observability 専用で、対象は Proxy Rules > Upstreams の named upstream だけです。",
  "Emit X-Tukuyomi-Upstream-Name": "Emit X-Tukuyomi-Upstream-Name",
  "When enabled, route-selected direct upstream requests carry X-Tukuyomi-Upstream-Name to the backend.":
    "有効にすると、route で選択された direct upstream request に X-Tukuyomi-Upstream-Name を付けて backend へ送ります。",
  "This header is internal observability data. It is stripped from inbound requests and re-added only when a named upstream is finally selected after WAF.":
    "この header は内部 observability 用です。inbound request からは一度除去し、WAF 後に named upstream が最終選択された時だけ付け直します。",
  "Inspect direct upstream backends used by routing. Runtime enable/drain/disable and weight overrides apply here; Runtime App targets stay on the Runtime Apps surface.":
    "routing で使われる direct upstream backend を確認します。runtime enable/drain/disable と weight override はここで操作し、Runtime App target は Runtime Apps 側に残します。",
  "No direct upstream backends are configured.":
    "direct upstream backend が未設定です。",
  "Add direct backends in Proxy Rules > Upstreams, then return here for status and runtime operations.":
    "Proxy Rules > Upstreams で direct backend を追加してから、status と runtime 操作のためにここへ戻ってください。",
  "runtime app": "runtime app",
  "Runtime weight overrides are available only for direct named upstreams in this slice.":
    "この slice では runtime weight override は direct named upstream にだけ対応します。",
  "Status only in this slice. Runtime enable/drain/disable stays on direct named upstreams.":
    "この slice では status only です。runtime enable/drain/disable は direct named upstream 側に残ります。",
  "Response header operations": "レスポンスヘッダ操作",
  "set/add/remove are applied on the upstream response before it is returned to the client.":
    "set/add/remove は upstream レスポンスに対して、client へ返す前に適用されます。",
  "auto uses the embedded OWASP list, manual removes only custom_remove, off disables the default list.":
    "auto は組み込み OWASP リストを使い、manual は custom_remove のみを削除し、off は既定リストを無効にします。",
  auto: "auto",
  manual: "manual",
  "Debug log": "デバッグログ",
  "Logs removed header names only.": "削除したヘッダ名だけをログに出します。",
  "Custom remove": "追加削除",
  "Custom keep": "追加保持",
  "One header name per line. Applies in auto, manual, and off.":
    "1 行に 1 ヘッダ名。auto/manual/off すべてで適用されます。",
  "One header name per line. Used only to exempt headers from auto mode's embedded list.":
    "1 行に 1 ヘッダ名。auto モードの組み込みリストから除外する時だけ使います。",
  Set: "設定",
  Add: "追加",
  Remove: "削除",
  "One `key=value` pair per line. Replaces existing values for that key.":
    "1 行に 1 件の `key=value`。同じ key の既存値を置き換えます。",
  "One `key=value` pair per line. Appends another value for that key.":
    "1 行に 1 件の `key=value`。同じ key に値を追加します。",
  "One query key per line.": "1 行に 1 query key。",
  "Remove prefixes": "prefix削除",
  "One query-key prefix per line, for example `utm_`.":
    "1 行に 1 query key prefix。例: `utm_`。",
  "One `Header: value` pair per line.": "1 行に 1 件の `Header: value`。",
  "One header name per line.": "1 行に 1 ヘッダ名。",
  "Recent Bot Decisions": "最近の Bot 判定",
  "Recent challenge/quarantine events and high-risk allowed requests. Use this to understand why bot suspicion increased before tightening rollout.":
    "最近の challenge / quarantine イベントと、高リスクだが許可されたリクエストです。ロールアウトを厳しくする前に、bot suspicion が高まった理由を把握できます。",
  "Refresh Decisions": "判定を再読み込み",
  "No recent bot decisions.": "最近の bot 判定はありません。",
  risk: "リスク",
  GET: "GET",
  OK: "OK",
  "validation error": "検証エラー",
  "validate failed": "検証に失敗しました",
  "save failed": "保存に失敗しました",
  "Cache store settings saved.": "キャッシュストア設定を保存しました。",
  "Cache cleared. entries={entries} bytes={bytes}":
    "キャッシュを削除しました。entries={entries} bytes={bytes}",
  "clear failed": "削除に失敗しました",
  "Saved. Hot reload applied immediately.":
    "保存しました。ホットリロードを即時反映しました。",
  "Raw Mode": "生編集モード",
  "Table Mode": "テーブルモード",
  "Internal Cache Store": "内部キャッシュストア",
  "Disk-backed cache for matched `ALLOW` rules.":
    "一致した `ALLOW` ルール向けのディスクバックキャッシュです。",
  "Store ETag": "ストア ETag",
  "Enable internal cache": "内部キャッシュを有効化",
  "Store Directory": "ストアディレクトリ",
  "Max Bytes": "最大バイト数",
  "Memory Front": "メモリ前段",
  "Enable bounded L1 memory cache": "上限制御付き L1 メモリキャッシュを有効化",
  "Memory Max Bytes": "メモリ最大バイト数",
  "Memory Max Entries": "メモリ最大エントリ数",
  "Current Store": "現在の保存状態",
  "Disk Entries": "ディスクエントリ数",
  "Disk Size": "ディスクサイズ",
  "Runtime Counters": "累積カウンタ",
  "Total Hits": "累積ヒット",
  "Total Misses": "累積ミス",
  "Total Stores": "累積保存数",
  "Total Evictions": "累積追い出し数",
  "Total Clears": "累積削除数",
  Hits: "ヒット",
  Misses: "ミス",
  Stores: "保存数",
  Evictions: "追い出し数",
  "L1 Enabled": "L1 有効",
  "L1 Entries": "L1 エントリ数",
  "L1 Size": "L1 サイズ",
  "L1 Hits": "L1 ヒット",
  "L1 Misses": "L1 ミス",
  "L1 Evictions": "L1 追い出し",
  "Save Store": "ストアを保存",
  "Clearing...": "削除中...",
  "Clear All": "全削除",
  "Add rule": "ルール追加",
  "Validating...": "検証中...",
  Kind: "種別",
  "Match Type": "一致種別",
  Methods: "メソッド",
  "TTL(s)": "TTL(s)",
  Vary: "Vary",
  Action: "アクション",
  "GET,HEAD": "GET,HEAD",
  "Accept-Encoding,Accept-Language": "Accept-Encoding,Accept-Language",
  Delete: "削除",
  "No rules": "ルールなし",
  "Raw lines": "生行数",
  "Failed to load waf logs": "WAF ログの読み込みに失敗しました",
  "Failed to load fp tuner audit": "FP Tuner 監査履歴の読み込みに失敗しました",
  "Propose failed": "提案に失敗しました",
  source: "ソース",
  contract: "契約",
  "approval required": "承認必須",
  "approval optional": "承認任意",
  "Propose Input": "提案入力",
  "Use latest `waf_block` log event": "最新の `waf_block` ログイベントを使う",
  "Pick From Recent `waf_block` Logs": "最近の `waf_block` ログから選ぶ",
  "Loading...": "読み込み中...",
  "Log error": "ログエラー",
  "No `waf_block` events found in the selected range.":
    "選択範囲に `waf_block` イベントは見つかりませんでした。",
  rule_id: "rule_id",
  matched_variable: "一致変数",
  matched_value: "一致値",
  "Populate event input from this log line":
    "このログ行からイベント入力を埋める",
  Use: "使用",
  "Proposing...": "提案中...",
  Propose: "提案",
  Apply: "適用",
  "Simulate only": "シミュレートのみ",
  "auto-filled from propose response": "提案レスポンスから自動入力",
  "Applying...": "適用中...",
  "No proposal yet.": "提案はまだありません。",
  "Check on the current rules": "現在のルールでの確認結果",
  "With this exclusion, the observed value passes.": "この除外を適用すると、観測された値は通ります。",
  "With this exclusion, rule {rule} still blocks the observed value. After you apply it, propose again from the new event.":
    "この除外を適用しても、ルール {rule} が観測された値をブロックします。適用した後、新しいイベントからもう一度提案を作成してください。",
  "The observed value alone was not blocked, so the effect of the exclusion is unknown. The log may hold a shortened or hidden value.":
    "観測された値だけではブロックを再現できなかったため、除外の効果は分かりません。ログの値が短縮されているか、伏せられている可能性があります。",
  "The effect of the exclusion could not be checked for this event.": "このイベントでは、除外の効果を確認できませんでした。",
  "Excluded rules": "除外するルール",
  "No expiry": "期限なし",
  "Until a date": "日付で指定",
  "{days} days": "{days} 日間",
  "Expiry": "期限",
  "Expiry date": "期限の日付",
  "Scope: only {path} on {host}": "適用範囲: {host} の {path} だけ",
  "Scope: {path} on {host} and every path below it": "適用範囲: {host} の {path} と、その配下のすべてのパス",
  "Path scope": "パスの範囲",
  "This path only": "このパスだけ",
  "This path and below": "このパスとその配下",
  "Every path that begins with it": "このパスで始まるすべてのパス",
  "Applied exclusions": "適用した除外",
  "Filter exclusions": "除外を絞り込む",
  "No exclusion is applied.": "適用した除外はありません。",
  "No exclusion matches the filter.": "条件に合う除外はありません。",
  "{count} exclusions of an earlier version are in a rule file. An import of the rules moves them to this list, with the scope that they have.": "以前のバージョンで適用した除外が、ルールファイルに {count} 件あります。ルールをインポートすると、適用範囲を変えずにこの一覧へ移ります。",
  "These exclusions in a rule file cannot be moved to this list. An import of the rules removes them.": "ルールファイルにある次の除外は、この一覧へ移せません。ルールをインポートすると消えます。",
  "Moved from a rule file: it has no effect on rules of the request header phase (phase:1). To exclude one, propose again from its block.": "ルールファイルから移した除外です。リクエストヘッダーのフェーズ（phase:1）のルールには効きません。除外するには、ブロックの記録から提案を作成し直してください。",
  "Move to this list": "この一覧へ移す",
  "managed by Center": "Center が管理",
  "Change or remove it in Center.": "変更と削除は Center で行ってください。",
  "Applied": "適用",
  "Rule text": "ルールの本文",
  "Set expiry": "期限を設定",
  "Narrow the scope": "範囲を狭める",
  "Remove this exclusion? The rules inspect the variable again.": "この除外を削除しますか？ ルールが再びこの変数を検査します。",
  "Choose today or a later date.": "今日以降の日付を選んでください。",
  "The list was changed in the meantime and has been loaded again. Check it and try once more.": "ほかの操作で一覧が変わったため、読み込み直しました。内容を確認して、もう一度操作してください。",
  "Failed to change the exclusion": "除外の変更に失敗しました",
  "Failed to load the exclusions": "除外の読み込みに失敗しました",
  "change an exclusion": "除外の変更",
  "remove an exclusion": "除外の削除",
  "move exclusions from rule files": "ルールファイルの除外の移行",
  "exclusions of Center": "Center からの除外",
  "changed": "変更済み",
  "removed": "削除済み",
  "moved": "移行済み",
  "Exclusion ID": "除外の ID",
  "Decision": "判断",
  "Model": "モデル",
  "Reason": "理由",
  "in effect": "有効",
  "expired": "期限切れ",
  "Change": "変更",
  "{count} exclusions of FP Tuner are loaded with these rules.": "FP Tuner の除外 {count} 件が、これらのルールと一緒に読み込まれています。",
  "Scope: every path of {host}": "適用範囲: {host} のすべてのパス",
  "Scope: every path of {host} that begins with {path}": "適用範囲: {host} の {path} で始まるすべてのパス",
  "No sample attacks were tried, because this variable holds the whole path or query.":
    "この変数はパスまたはクエリ全体を表すため、攻撃の例は試していません。",
  "The rule was edited after the check, so its effect is unknown.": "確認の後にルールが編集されたため、除外の効果は分かりません。",
  "These sample attacks are blocked now and would pass in this variable: {attacks}":
    "次の攻撃の例は、現在はブロックされますが、この変数では通るようになります: {attacks}",
  "SQL injection: always true": "SQL インジェクション（常に真の条件）",
  "SQL injection: UNION SELECT": "SQL インジェクション（UNION SELECT）",
  "XSS: script element": "XSS（script 要素）",
  "XSS: event handler": "XSS（イベントハンドラー）",
  "path traversal": "パストラバーサル",
  "shell command": "シェルコマンドの実行",
  "PHP code": "PHP コードの実行",
  "Java JNDI lookup": "Java の JNDI 参照",
  "SSRF: cloud metadata": "SSRF（クラウドのメタデータ）",
  "Last Propose Response": "Last Propose Response",
  "Recent actions": "Recent actions",
  "No FP Tuner audit entries yet.": "FP Tuner 監査履歴はまだありません。",
  "FP Tuner audit detail": "FP Tuner 監査詳細",
  "waf-events": "WAFイベント",
  Search: "検索",
  "Search logs": "ログを検索",
  "Clear search": "検索をクリア",
  "Clear filters": "条件をクリア",
  "search active": "search active",
  "filter active": "検索条件",
  "Start time": "開始日時",
  "End time": "終了日時",
  "path, rule_id, host, message": "path, rule_id, host, message",
  req_id: "req_id",
  "req-...": "req-...",
  "Clear req_id": "req_id をクリア",
  "Download failed. Check the browser console.":
    "ダウンロードに失敗しました。ブラウザコンソールを確認してください。",
  "Download all log files": "Download all log files",
  Download: "ダウンロード",
  "Reload from latest": "Reload from latest",
  "Reload latest": "更新",
  "Previous page": "Previous page",
  "◀ prev": "◀ 前へ",
  "Next page": "Next page",
  "next ▶": "次へ ▶",
  "loading…": "読み込み中…",
  "request filter active": "request filter active",
  method: "method",
  raw: "raw",
  "Copy req_id": "req_id をコピー",
  copy: "copy",
  "Close request detail": "Close request detail",
  "Request Detail": "Request Detail",
  "Final status": "Final status",
  "No events found for": "イベントが見つかりません",
  "Final decision": "Final decision",
  "Primary reason": "Primary reason",
  "HTTP status": "HTTP status",
  "Contributing policies": "Contributing policies",
  "Dry-run findings": "Dry-run findings",
  Rationale: "根拠",
  integrity: "整合性",
  seq: "連番",
  "Terminal policy": "最終ポリシー",
  "Terminal event": "最終イベント",
  "Entry hash": "エントリハッシュ",
  "Previous hash": "前ハッシュ",
  "Encrypted evidence": "暗号化証跡",
  "Capture ID": "Capture ID",
  Cipher: "Cipher",
  Headers: "ヘッダ",
  captured: "取得済み",
  "not captured": "未取得",
  Body: "本文",
  "captured (truncated)": "取得済み（省略あり）",
  redacted: "マスク済み",
  "Decision chain": "Decision chain",
  phase: "フェーズ",
  matched: "一致",
  score: "スコア",
  delta: "増分",
  "No extra fields.": "追加フィールドはありません。",
  "failed to load recent changes": "最近の変更の読み込みに失敗しました",
  "probe ok: {address} latency={latency}ms timeout={timeout}ms":
    "疎通成功: {address} latency={latency}ms timeout={timeout}ms",
  "probe ok": "疎通成功",
  "probe failed: {message}": "疎通失敗: {message}",
  "probe ok for {upstream}: {address} latency={latency}ms timeout={timeout}ms":
    "疎通成功: {upstream} -> {address} latency={latency}ms timeout={timeout}ms",
  "probe ok for {upstream}": "疎通成功: {upstream}",
  "probe failed for {upstream}: {message}": "疎通失敗: {upstream}: {message}",
  "upstream name is required for probe": "疎通確認には upstream 名が必要です",
  "Review changes before apply": "Review changes before apply",
  "Compare the current saved proxy rules with the configuration that will be applied.":
    "現在保存済みの proxy rules と、これから適用する設定を比較します。",
  "Review rollback target": "Review rollback target",
  "Compare the current saved proxy rules with the snapshot that will be restored.":
    "現在保存済みの proxy rules と、これから復元する snapshot を比較します。",
  "Unsaved editor changes are not part of rollback. Rollback restores the latest saved runtime snapshot.":
    "未保存のエディタ変更はロールバック対象に含まれません。ロールバックは直近の保存済み runtime snapshot を復元します。",
  "Apply rollback": "ロールバックを適用",
  "rollback preview failed": "ロールバック preview に失敗しました",
  "Exported {count} audit entries.": "{count} 件の監査履歴を出力しました。",
  Export: "エクスポート",
  "Copied selected audit summary.": "選択した監査サマリをコピーしました。",
  "failed to copy audit summary": "監査サマリのコピーに失敗しました",
  "dry-run failed": "ドライランに失敗しました",
  "Edit route-aware direct upstream selection, path/query rewrites, header operations, and transport knobs with structured controls.":
    "route を意識した direct upstream 選択、path/query 書き換え、header 操作、transport 設定を構造化コントロールで編集します。",
  "Structured editor synced": "構造化エディタ同期済み",
  ETag: "ETag",
  "Structured editor warning": "構造化エディタ警告",
  "Invalid proxy rules": "proxy rules が無効です",
  "Saved proxy rules could not be represented by the structured editor. The editor is showing the last valid routing snapshot; any structured edit will generate a replacement from that snapshot.":
    "保存済み proxy rules を構造化エディタで表現できません。エディタには直近で有効だった routing snapshot を表示しており、構造化編集を行うとその snapshot から置換設定を生成します。",
  "No upstream health data loaded.":
    "upstream health data はまだ読み込まれていません。",
  Probe: "疎通確認",
  "Preparing...": "Preparing...",
  Rollback: "ロールバック",
  "No visible diff.": "表示できる差分はありません。",
  "Copy summary": "Copy summary",
  Cancel: "キャンセル",
  "Verified. Current admin session is valid.":
    "確認できました。現在の admin session は有効です。",
  "Verification failed: {message}": "確認に失敗しました: {message}",
  "Verify manifest downloaded.": "verify manifest をダウンロードしました。",
  "Verify manifest download failed: {message}":
    "verify manifest のダウンロードに失敗しました: {message}",
  "Validation failed: {message}": "検証に失敗しました: {message}",
  "Save failed: {message}": "保存に失敗しました: {message}",
  Load: "ロード",
  "Verification Manifest": "Verification Manifest",
  "Export the current verify manifest scaffold for external WAF test runners before running browser and attack scenarios.":
    "browser シナリオや attack シナリオを実行する前に、外部 WAF テストランナー向けの verify manifest scaffold を出力します。",
  "Downloading...": "ダウンロード中...",
  "Download Verify Manifest": "Verify Manifest をダウンロード",
  "Browser access now uses a signed admin session cookie. Sign in once on the login page, then use this panel to verify the current session. Audit records carry the name of the signed-in user.":
    "ブラウザアクセスは signed admin session cookie を使います。ログイン画面で一度サインインした後、この画面で現在の session を確認できます。監査記録には、サインインしたユーザーの名前が残ります。",
  "Verifying...": "確認中...",
  "Verify Session": "セッション確認",
  "Loading user...": "ユーザー情報を読み込んでいます...",
  "Password change required": "パスワード変更が必要",
  "Change the initial password before continuing.":
    "続行する前に初期パスワードを変更してください。",
  "Signed in as {username}.": "{username} としてログインしています。",
  "This account is still using its initial or reset password. Choose a new password to open the rest of the console.":
    "このアカウントは、初期パスワードまたはリセットされたパスワードのままです。新しいパスワードを設定すると、コンソールのほかの画面を利用できるようになります。",
  "After the change, you will be signed out and your API tokens are revoked. Sign in again with the new password.":
    "変更後はいったんログアウトされ、API トークンはすべて失効します。新しいパスワードで再度ログインしてください。",
  user: "user",
  role: "role",
  Account: "アカウント",
  "Login Identity": "ログイン ID",
  Username: "ユーザー名",
  "Username is required.": "ユーザー名を入力してください。",
  Email: "メールアドレス",
  "Current password": "現在のパスワード",
  "Confirm password to save account changes":
    "アカウント変更を保存するため現在のパスワードを入力",
  "Required to save account changes.":
    "アカウント変更の保存に必要です。",
  "Enter your current password to save account changes.":
    "アカウント変更を保存するには現在のパスワードを入力してください。",
  "Saving account changes...": "アカウント変更を保存しています...",
  "Save Account": "アカウントを保存",
  "Account saved.": "アカウントを保存しました。",
  "Admin login identity updated.": "admin ログイン ID を更新しました。",
  "New password": "新しいパスワード",
  "New password (12+ characters)": "新しいパスワード（12文字以上）",
  "12 characters minimum.": "12文字以上で入力してください。",
  "Enter your current password to change password.":
    "パスワードを変更するには現在のパスワードを入力してください。",
  "New password must be at least 12 characters.":
    "新しいパスワードは12文字以上にしてください。",
  "Changing password...": "パスワードを変更しています...",
  "Change Password": "パスワードを変更",
  "Password changed. Sign in again.":
    "パスワードを変更しました。再度ログインしてください。",
  "Admin password changed. Sign in again.":
    "admin パスワードを変更しました。再度サインインしてください。",
  "Two-step verification": "2段階認証",
  "Recovery codes": "リカバリーコード",
  "Enabled at": "有効化日時",
  "Required to start two-step verification setup.":
    "2段階認証の設定開始に必要です。",
  "Enter your current password to enable two-step verification.":
    "2段階認証を有効化するには現在のパスワードを入力してください。",
  "Preparing two-step verification setup...": "2段階認証の設定を準備しています...",
  "Scan the QR code, then enter the authentication code.":
    "QRコードを読み取り、認証コードを入力してください。",
  "Start two-step verification setup first.":
    "先に2段階認証の設定を開始してください。",
  "Enter the authentication code.": "認証コードを入力してください。",
  "Enabling two-step verification...": "2段階認証を有効化しています...",
  "Two-step verification enabled. Save these recovery codes now.":
    "2段階認証を有効化しました。リカバリーコードを今すぐ保存してください。",
  "Enter your current password and authentication code.":
    "現在のパスワードと認証コードを入力してください。",
  "Regenerating recovery codes...": "リカバリーコードを再生成しています...",
  "Recovery codes regenerated. Save these recovery codes now.":
    "リカバリーコードを再生成しました。今すぐ保存してください。",
  "Disable two-step verification?": "2段階認証を無効化しますか？",
  "Disabling two-step verification...": "2段階認証を無効化しています...",
  "Two-step verification disabled.": "2段階認証を無効化しました。",
  "Authenticator QR code": "認証アプリ用QRコード",
  "QR code unavailable": "QRコードを表示できません",
  "Setup key": "セットアップキー",
  "Scan the QR code with an authenticator app. If scanning fails, enter this setup key manually.":
    "認証アプリでQRコードを読み取ってください。読み取れない場合は、このセットアップキーを手入力します。",
  "Enter the 6-digit code from the authenticator app.":
    "認証アプリに表示された6桁コードを入力してください。",
  "Enable two-step verification": "2段階認証を有効化",
  "Start setup": "設定を開始",
  "Authentication code or recovery code": "認証コードまたはリカバリーコード",
  "Regenerate recovery codes": "リカバリーコードを再生成",
  "Disable two-step verification": "2段階認証を無効化",
  "Save these recovery codes now. They are shown only once.":
    "リカバリーコードを今すぐ保存してください。表示されるのはこの一度だけです。",
  "Personal Access Tokens": "Personal Access Token",
  Label: "ラベル",
  "Token label is required.": "トークンのラベルを入力してください。",
  Scope: "スコープ",
  "Scope status": "スコープ状態",
  "Read only": "読み取り専用",
  "Read and write": "読み書き",
  "Expires at": "有効期限",
  "Token expiration is invalid.": "トークンの有効期限が不正です。",
  "Confirm password to create token":
    "トークン作成のため現在のパスワードを入力",
  "Required to create a token.": "トークン作成に必要です。",
  "Enter your current password to create a token.":
    "トークンを作成するには現在のパスワードを入力してください。",
  "Creating...": "作成中...",
  "Creating token...": "トークンを作成しています...",
  "Create Token": "トークンを作成",
  "Personal access token created.": "Personal Access Token を作成しました。",
  "Revoking token...": "トークンを revoke しています...",
  "Personal access token revoked.": "Personal Access Token を revoke しました。",
  "Personal access token copied.": "Personal Access Token をコピーしました。",
  "New Personal Access Token": "新しい Personal Access Token",
  "Copy Token": "トークンをコピー",
  "Existing Personal Access Tokens": "既存 Personal Access Token",
  "No personal access tokens.": "Personal Access Token はありません。",
  Prefix: "prefix",
  Created: "作成日時",
  "Last used": "最終使用",
  Expires: "有効期限",
  active: "active",
  inactive: "inactive",
  Revoke: "revoke",
  "Effective upstream": "実効 upstream",
  "not resolved": "未解決",
  "Route model": "ルートモデル",
  "Backend Name": "backend 名",
  "app-main": "app-main",
  "Health Path": "ヘルスパス",
  "Binary Path": "バイナリパス",
  "Config File": "設定ファイル",
  "Bootstrap Config": "bootstrap 設定",
  "Saved to DB app_config. Restart tukuyomi to apply global config changes from this panel.":
    "DB app_config に保存しました。この画面の global 設定変更を反映するには tukuyomi を再起動してください。",
  "Edit listener, runtime, storage policy, and observability settings stored in DB app_config. DB connection fields still come from the bootstrap config file.":
    "DB app_config に保存される listener、runtime、storage policy、observability 設定を編集します。DB 接続項目は引き続き bootstrap 設定ファイルから読みます。",
  "Listener, runtime, storage policy, and observability settings here are restart-required startup config. Saving updates DB app_config; db_driver, db_path, and db_dsn stay bootstrap-only in config.json.":
    "ここにある listener、runtime、storage policy、observability は再起動が必要な startup 設定です。保存先は DB app_config です。db_driver、db_path、db_dsn は config.json の bootstrap 専用項目です。",
  "IoT / Edge Mode": "IoT / Edge Mode",
  "Enable this only for IoT deployments that need edge-only request controls such as device authentication. Web/VPS deployments should leave it off.":
    "device authentication など edge 専用の request control が必要な IoT deployment でのみ有効化してください。Web/VPS deployment では OFF のままにします。",
  "Enable IoT / Edge mode": "IoT / Edge mode を有効化",
  "Center status poll interval seconds": "Center 状態 polling 間隔秒数",
  "0 disables automatic Center status polling.": "0 にすると Center 状態の自動 polling を無効化します。",
  "Enable device authentication when IoT mode is on":
    "IoT mode が ON のとき device authentication を有効化",
  "The left menu shows IoT ON only after the running process has loaded edge.enabled=true. Save and restart to apply this startup setting.":
    "左メニューの IoT ON は、実行中 process が edge.enabled=true を読み込んだ後に表示されます。この startup 設定を反映するには保存後に再起動してください。",
  "IoT ON": "IoT ON",
  "IoT OFF": "IoT OFF",
  "Remote SSH Gateway": "Remote SSH Gateway",
  "Allow this Gateway to attach short-lived embedded SSH sessions requested from Center. This is startup config and requires restart.":
    "Center から要求された短時間の embedded SSH session に、この Gateway が接続できるようにします。startup 設定のため再起動が必要です。",
  "Remote SSH runtime ON": "Remote SSH runtime ON",
  "Remote SSH runtime OFF": "Remote SSH runtime OFF",
  Configured: "設定値",
  "Running process": "実行中 process",
  "Enable Remote SSH on this Gateway": "この Gateway で Remote SSH を有効化",
  "Advanced Remote SSH Gateway trust and shell": "Remote SSH Gateway の詳細 trust / shell 設定",
  "Center signing public key": "Center signing public key",
  "auto fetched from enrolled Center on save": "保存時に enrolled Center から自動取得",
  "Gateway auto-fetches and pins this Center key when Remote SSH is enabled and the field is empty.":
    "Remote SSH 有効化時にこの欄が空なら、Gateway が Center key を自動取得して pin します。",
  "Refresh key from approved Center": "承認済み Center から key を更新",
  "Refreshing...": "更新中...",
  "Center signing public key refreshed from approved Center.": "Center signing public key を承認済み Center から更新しました。",
  "Center CA bundle file": "Center CA bundle file",
  "Optional when Center uses a public CA certificate.":
    "Center が public CA 証明書を使う場合は省略できます。",
  "Center TLS server name": "Center TLS server name",
  "Use this when Gateway reaches Center by IP but the certificate uses a DNS name.":
    "Gateway が Center に IP で到達し、証明書が DNS 名で発行されている場合に使います。",
  Shell: "shell",
  "Working directory": "作業ディレクトリ",
  "Run as user": "実行ユーザー",
  "Required when the tukuyomi process runs as root.":
    "tukuyomi process が root で動く場合は必須です。",
  "Use Center device Remote SSH ON and this Gateway ON. Center service must be enabled in Center Settings. Restart tukuyomi after saving Gateway config.":
    "Center の device Remote SSH とこの Gateway を ON にします。Center service は Center Settings で有効化してください。Gateway 設定を保存した後は tukuyomi を再起動してください。",
  "Save Remote SSH": "Remote SSH を保存",
  "Remote SSH Gateway settings saved. Restart tukuyomi to apply them.":
    "Remote SSH Gateway 設定を保存しました。反映するには tukuyomi を再起動してください。",
  "Enable IoT / Edge mode first, save, and restart before enabling Remote SSH.":
    "Remote SSH を有効化する前に IoT / Edge mode を有効化して保存し、再起動してください。",
  "Shell path must be an absolute executable path such as /bin/sh.":
    "shell path は /bin/sh のような絶対実行パスにしてください。",
  "Working directory must be an absolute path.":
    "working directory は絶対パスにしてください。",
  "Database storage policy and bootstrap connection status. Driver, path, and DSN are read from the bootstrap config file before DB is opened.":
    "DB storage policy と bootstrap 接続状態です。driver、path、DSN は DB を開く前に bootstrap 設定ファイルから読みます。",
  "DB connection is bootstrap-only. Current DSN status: {state}. Change db_driver, db_path, or db_dsn in the bootstrap config file, run migrations/import as needed, then restart.":
    "DB 接続は bootstrap 専用です。現在の DSN 状態: {state}。db_driver、db_path、db_dsn は bootstrap 設定ファイルで変更し、必要に応じて migration/import を実行してから再起動してください。",
  "Advanced paths and global support files affect the whole product. Runtime-owned JSON paths are seed/import/export locations after DB bootstrap. Validate before save and restart after changes.":
    "advanced path と global support file はプロダクト全体に影響します。runtime 管理の JSON path は DB bootstrap 後は seed/import/export 用です。保存前に検証し、変更後に再起動してください。",
  "Advanced paths are grouped by runtime behavior. DB-backed runtime treats most JSON paths as seed/import inputs, not live file storage. Validate before save and restart after changes.":
    "advanced path は runtime behavior ごとに分類しています。DB-backed runtime では多くの JSON path は live file storage ではなく seed/import input です。保存前に検証し、変更後に再起動してください。",
  "Persistent File Storage": "永続ファイルストレージ",
  "Durable runtime files such as ACME account keys and certificates. Provider credentials are read from environment or platform identity, not saved here.":
    "ACME account key や証明書などの永続 runtime file です。provider 認証情報は environment または platform identity から読み、ここには保存しません。",
  Backend: "backend",
  Local: "ローカル",
  S3: "S3",
  "Azure Blob Storage": "Azure Blob Storage",
  "Google Cloud Storage": "Google Cloud Storage",
  "Local Base Directory": "local base directory",
  "Persistent Storage Backend": "永続 storage backend",
  "Persistent Storage Local Base Directory":
    "永続 storage local base directory",
  "Persistent Storage S3 Bucket": "永続 storage S3 bucket",
  "Persistent Storage S3 Region": "永続 storage S3 region",
  "Persistent Storage S3 Endpoint": "永続 storage S3 endpoint",
  "Persistent Storage S3 Prefix": "永続 storage S3 prefix",
  "Persistent Storage S3 Path Style": "永続 storage S3 path-style",
  "S3 Bucket": "S3 bucket",
  "S3 Region": "S3 region",
  "S3 Endpoint": "S3 endpoint",
  "S3 Prefix": "S3 prefix",
  "Azure Account Name": "Azure account name",
  "Azure Container": "Azure container",
  "Azure Endpoint": "Azure endpoint",
  "Azure Prefix": "Azure prefix",
  "GCS Bucket": "GCS bucket",
  "GCS Prefix": "GCS prefix",
  "Use S3 path-style addressing": "S3 path-style addressing を使う",
  "Runtime File Outputs": "ランタイムファイル出力",
  "These paths still receive runtime file output after startup.":
    "これらの path は起動後も runtime file output の出力先です。",
  "DB Seed / Import Paths": "DB seed / import path",
  "Used when bootstrap or import needs a filesystem seed. DB remains the live source after initialization.":
    "bootstrap または import が filesystem seed を必要とする場合に使います。初期化後の live source は DB です。",
  "WAF Asset References": "WAF asset 参照",
  "Logical references resolved against DB-backed WAF rule assets.":
    "DB-backed WAF rule asset に対して解決される論理参照です。",
  "Extra rule references are unavailable because the active WAF engine is not Coraza. Full bypass entries still apply.":
    "現在の WAF engine が Coraza ではないため、追加ルール参照は利用できません。Full bypass entry は引き続き適用されます。",
  "Proxy Seed File": "Proxy 初期投入ファイル",
  "PHP Runtime Inventory Seed File": "PHP runtime inventory 初期投入ファイル",
  "Runtime Apps Seed File": "Runtime Apps 初期投入ファイル",
  "Cache Rules Seed File": "Cache Rules 初期投入ファイル",
  "Cache Store Seed File": "Cache Store 初期投入ファイル",
  "Bypass Seed File": "Bypass 初期投入ファイル",
  "Country Block Seed File": "Country Block 初期投入ファイル",
  "Rate Limit Seed File": "Rate Limit 初期投入ファイル",
  "Bot Defense Seed File": "Bot Defense 初期投入ファイル",
  "Semantic Seed File": "Semantic 初期投入ファイル",
  "Notification Seed File": "Notification 初期投入ファイル",
  "IP Reputation Seed File": "IP Reputation 初期投入ファイル",
  "CRS Disabled Seed File": "CRS disabled 初期投入ファイル",
  "Bypass Extra Rule Reference Prefix": "Bypass extra rule 参照 prefix",
  "CRS Setup Asset": "CRS setup asset",
  "CRS Rules Asset Prefix": "CRS rules asset prefix",
  "Choose whether request country comes from a trusted frontend header or from the installed local country database artifact. This updates DB app_config and takes effect after restart.":
    "request country を trusted frontend header から取るか、導入済み local country database artifact から取るかを選択します。DB app_config を更新し、再起動後に反映されます。",
  "Saving updates DB app_config. Restart the process after switching modes.":
    "保存先は DB app_config です。mode 切替後は process を再起動してください。",
  "Config Storage": "設定保存先",
  "Seed File": "初期投入ファイル",
  "Runtime Storage": "ランタイム保存先",
  "Site Config Storage": "Site 設定保存先",
  "Scheduled Task Config Storage": "Scheduled Task 設定保存先",
  "Upstream Runtime Storage": "Upstream Runtime 保存先",
  "Site Seed File": "Site 初期投入ファイル",
  "TLS Binding Seed File": "TLS binding 初期投入ファイル",
  "Scheduled Task Seed File": "Scheduled Task 初期投入ファイル",
  "Upstream Runtime Seed File": "Upstream Runtime 初期投入ファイル",
  "Working Directory": "作業ディレクトリ",
  "Document Root": "ドキュメントルート",
  "Listen Address": "待受アドレス",
  "External Upstream": "外部 upstream",
  "Use an absolute": "絶対",
  Reset: "リセット",
  "Validation passed.": "検証に成功しました。",
  "Saved. Site config applied.": "保存しました。site 設定を適用しました。",
  "Saved. TLS config applied.": "保存しました。TLS 設定を適用しました。",
  "Rollback applied.": "ロールバックを適用しました。",
  "Loading sites...": "site を読み込んでいます...",
  "Loading TLS bindings...": "TLS binding を読み込んでいます...",
  "Manage hostname ownership and fallback upstream routing.":
    "ホスト名の所有とフォールバックルートを管理します。",
  "Manage TLS bindings, ACME certificates, and SNI hostnames.":
    "TLS binding、ACME 証明書、SNI ホスト名を管理します。",
  "Rollback depth": "ロールバック世代",
  "Working...": "処理中...",
  "Add Site": "サイト追加",
  "Add TLS Binding": "TLS binding 追加",
  "No sites configured. Existing proxy routing keeps working unchanged until you add a site.":
    "site は未設定です。site を追加するまでは既存の proxy routing がそのまま動きます。",
  "No TLS bindings configured. Add a binding before enabling per-host certificates.":
    "TLS binding は未設定です。ホスト単位の証明書を有効にする前に binding を追加してください。",
  "Generated route": "生成ルート",
  "Site name": "site 名",
  "Default upstream": "default upstream",
  "TLS mode": "TLS モード",
  "ACME environment": "ACME environment",
  "ACME account email": "ACME account email",
  "ACME here supports DNS hostnames only. IP address certificates are not managed by Sites.":
    "ここでの ACME は DNS ホスト名のみ対応します。IP アドレス証明書は Sites では管理しません。",
  "ACME here supports DNS hostnames only. IP address certificates are not managed by TLS bindings.":
    "ここでの ACME は DNS ホスト名のみ対応します。IP アドレス証明書は TLS binding では管理しません。",
  "Let's Encrypt HTTP-01 validation uses the public DNS hostname on port 80. Keep an enabled plain HTTP listener on :80 while ACME is in use.":
    "Let's Encrypt の HTTP-01 検証は、公開 DNS 名の 80 番ポートに届く HTTP リクエストで行われます。ACME を使う間は、`:80` の平文 HTTP リスナーを有効にしておいてください。",
  "Required. Sites create generated host fallback routes. Use TLS for certificate-only hostname coverage.":
    "必須です。Sites はホスト単位のフォールバックルートを生成します。証明書だけを紐づける場合は TLS を使用してください。",
  "SNI hostnames and certificate mode": "SNI ホスト名と証明書モード",
  "TLS bindings are selected by Host/SNI and do not require a Site record.":
    "TLS binding は Host/SNI 名で選択されます。Site レコードは不要です。",
  "TLS Status": "TLS ステータス",
  "No TLS status yet. Use Validate or Load.": "TLS ステータスはまだありません。Validate または Load を実行してください。",
  "Define runtime-backed application listeners here. Publish traffic only through explicit Proxy Rules upstreams and routes.":
    "runtime backed application listener をここで定義します。公開 traffic は Proxy Rules の明示的な upstream と route からだけ流します。",
  "Runtime Apps": "Runtime Apps",
  "Loading Runtime Apps...": "Runtime Apps を読み込んでいます...",
  "Saved. Runtime Apps config applied.": "保存しました。Runtime Apps 設定を適用しました。",
  "Daemon log": "daemon ログ",
  "View log": "ログ表示",
  "No daemon log output.": "daemon ログ出力はありません。",
  "Showing the latest bounded log output.": "上限内の最新ログ出力を表示しています。",
  "Add app": "app 追加",
  "No runtime-backed apps configured. Add one to publish a managed application listener.":
    "runtime backed app は未設定です。managed application listener を公開するには追加してください。",
  "Legacy static runtime apps are still present in local config. Static mode is no longer supported here; remove those entries before applying changes.":
    "legacy static runtime app が local config に残っています。Static mode はこの画面ではサポートしていないため、適用前に削除してください。",
  "Legacy static runtime app": "legacy static runtime app",
  "Static mode is no longer supported from this page. Remove this entry, or replace it with a PHP-FPM runtime app that has an explicit runtime binding.":
    "Static mode はこの画面ではサポートしていません。この entry を削除するか、明示的な runtime binding を持つ PHP-FPM runtime app に置き換えてください。",
  "Listen Host": "待ち受け Host",
  "Listen Port": "待ち受け Port",
  "Max request body bytes": "最大リクエストボディサイズ (bytes)",
  "0 uses the 64 MiB default. Maximum: 2 GiB.":
    "0 の場合はデフォルトの 64 MiB を使います。最大: 2 GiB。",
  "PHP-FPM pool settings": "PHP-FPM pool settings",
  "Show blocked PHP-FPM pool settings":
    "変更できない PHP-FPM pool settings を表示",
  "Not configurable here": "ここでは変更できない設定",
  "Slow logs": "slowlog path",
  "Runtime App Basic Auth Realm": "Runtime App Basic Auth Realm",
  "Server-side Runtime Apps revision was refreshed; the editor values were kept. Review the error and apply again.":
    "サーバ側の Runtime Apps revision を更新しました。編集中の値は保持しています。エラー内容を確認してから再度適用してください。",
  "Server-side Runtime Apps config changed; load before applying to avoid overwriting another change.":
    "サーバ側の Runtime Apps 設定が変更されています。別の変更を上書きしないよう、適用前に読み込み直してください。",
  cert_file: "cert_file",
  key_file: "key_file",
  "Validation Summary": "Validation Summary",
  "No site status yet. Use Validate or Load.":
    "site status はまだありません。Validate または Load を使ってください。",
  disabled: "無効",
  route: "route",
  "cert not after": "証明書有効期限",
  "Config bundle": "Config bundle",
  "Download a redacted single-file config seed from the current DB-backed runtime config.":
    "現在の DB-backed runtime config から、redacted single-file config seed をダウンロードします。",
  "Download config": "設定をダウンロード",
  "Config download failed: {message}": "設定のダウンロードに失敗しました: {message}",
  "{label} (dry-run, non-enforcing)": "{label}（ドライラン・非強制）",
  "{label} (observed only)": "{label}（観測のみ）",
  "Blocked by waf_block (rule {ruleID})":
    "waf_block によりブロック（rule {ruleID}）",
  "Blocked by {event}": "{event} によりブロック",
  "Rate limited after {labels} findings": "{labels} の所見によりレート制限",
  "Challenged by {event}": "{event} によりチャレンジ",
  "Allowed, but {labels} dry-run findings fired":
    "許可されましたが {labels} のドライラン所見が発火しました",
  "Allowed, but {labels} signals fired":
    "許可されましたが {labels} のシグナルが発火しました",
  "{items}, and {last}": "{items}、{last}",
  "Manage suspicious-UA, behavioral scoring, browser telemetry, invisible device-check injection, device telemetry heuristics, first-request header fingerprint, TLS fingerprint heuristics, dry-run rollout settings, and optional repeated-strike quarantine settings in JSON (`dry_run`, `mode`, `path_prefixes`, `path_policies`, `exempt_cidrs`, `behavioral_detection`, `browser_signals`, `device_signals`, `header_signals`, `tls_signals`, `quarantine`, cookie/TTL/status).":
    "suspicious UA、behavioral scoring、browser telemetry、invisible device-check injection、device telemetry heuristics、初回リクエストの header fingerprint、TLS fingerprint heuristics、dry-run rollout 設定、任意の repeated-strike quarantine 設定を JSON で管理します（`dry_run`、`mode`、`path_prefixes`、`path_policies`、`exempt_cidrs`、`behavioral_detection`、`browser_signals`、`device_signals`、`header_signals`、`tls_signals`、`quarantine`、cookie/TTL/status）。",
  "Path policies": "パスポリシー",
  "Policy dry-run": "ポリシードライラン",
  Behavioral: "行動分析",
  "Browser signals": "ブラウザシグナル",
  "Device signals": "デバイスシグナル",
  "Invisible device check": "不可視デバイスチェック",
  "Header signals": "ヘッダシグナル",
  "TLS signals": "TLS シグナル",
  Quarantine: "隔離",
  "Quarantine status": "隔離状態",
  "rollback failed": "ロールバックに失敗しました",
  "Add upstream": "upstream を追加",
  "Add route": "route を追加",
  "Route #{index}": "route #{index}",
  "Remove default route": "デフォルトルートを削除",
  "Add default route": "デフォルトルートを追加",
  "Running...": "実行中...",
  "Run dry-run": "ドライラン実行",
  "Loading recent changes...": "最近の変更を読み込み中...",
  "No config changes recorded yet.": "設定変更はまだ記録されていません。",
  "No changes match the current filters.":
    "現在のフィルタに一致する変更はありません。",
  "restored at": "復元時刻",
  "Not used for default route": "デフォルトルートでは使いません",
  "any path": "任意パス",
  "Default backend": "デフォルト backend",
  "/up": "/up",
  "Action status": "応答ステータス",
  "Adaptive burst factor %": "adaptive burst 係数 %",
  "Adaptive limit factor %": "adaptive limit 係数 %",
  "Adaptive only": "adaptive 時のみ",
  "Adaptive shrinking": "adaptive 縮小",
  "Adaptive score threshold": "adaptive スコア閾値",
  "Add entry": "エントリを追加",
  "Add host scope": "ホストスコープを追加",
  "Add path policy": "パス別ポリシーを追加",
  Allowlist: "許可リスト",
  "Allowlist IPs": "許可IP一覧",
  "Allowlist countries": "許可国コード一覧",
  "Authorization-style headers searched for bearer tokens when `key_by` uses `jwt_sub`.":
    "`key_by` に `jwt_sub` を使うときは、Bearer token を Authorization 系ヘッダから順に探します。",
  "Backend currently accepts values between 1 and 250 ms.":
    "backend は現在 1〜250 ms の値を受け付けます。",
  "Behavioral Detection": "挙動検知",
  "Block status code": "ブロック時ステータスコード",
  "Block threshold": "ブロック閾値",
  Blocklist: "拒否リスト",
  Blocks: "ブロック数",
  "Browser Signals": "ブラウザシグナル",
  Burst: "バースト",
  "Burst threshold": "バースト閾値",
  "Challenge Settings": "チャレンジ設定",
  "Challenge TTL seconds": "チャレンジTTL秒数",
  "Challenge cookie name": "チャレンジCookie名",
  "Challenge cookie name and browser telemetry cookie name must differ when browser or device signals are enabled.":
    "browser signals または device signals を有効にする場合、チャレンジCookie名とブラウザ telemetry Cookie名は別にする必要があります。",
  "Challenge secret": "チャレンジシークレット",
  "Stored secrets are shown as [redacted]. Leave the value to keep the secret, or enter a new one.":
    "保存済みの秘密の値は [redacted] と表示されます。そのままにすると保存済みの値を残し、変える場合は新しい値を入力します。",
  "Challenge secret is empty. Runtime will generate an ephemeral secret for this scope, so active challenge cookies will rotate on restart.":
    "チャレンジシークレットが空です。この scope では runtime が一時シークレットを生成するため、再起動すると有効な challenge cookie が切り替わります。",
  "Challenge status code": "チャレンジ時ステータスコード",
  "Challenge threshold": "チャレンジ閾値",
  Challenges: "チャレンジ数",
  "Check mobile touch": "モバイルのタッチ操作を確認",
  "Cookies searched for JWTs when `key_by` uses `jwt_sub`.":
    "`key_by` に `jwt_sub` を使うときは、JWT をこれらの Cookie から順に探します。",
  "Core Policy": "基本ポリシー",
  "Default Policy": "デフォルトポリシー",
  "Default Scope": "デフォルトスコープ",
  "Default block status": "デフォルトのブロックステータス",
  "Default entries": "デフォルトエントリ数",
  "Default fail closed": "デフォルトはフェイルクローズ",
  "Default fail open": "デフォルトはフェイルオープン",
  "Default key": "デフォルトキー",
  "Default mode": "デフォルトモード",
  "Default path scopes": "デフォルトの対象パス数",
  "Device Signals": "デバイスシグナル",
  "Disable quarantine escalation": "隔離への昇格を無効化",
  "Dry run": "ドライラン",
  "Dry run all actions in this scope":
    "この scope では全アクションをドライランにする",
  "Dry run in some scope": "一部の scope がドライラン",
  "Dry-run override": "ドライラン上書き",
  "Enforcement mode": "強制モード",
  "Dynamic penalties": "動的ペナルティ数",
  "Enable IP reputation for this scope": "この scope で IP reputation を有効化",
  "Enable adaptive shrinking": "adaptive 縮小を有効化",
  "Enable bot defense for this scope": "この scope で bot defense を有効化",
  "Enable feedback": "feedback を有効化",
  "Enable provider": "プロバイダを有効化",
  "Enable quarantine": "隔離を有効化",
  "Enable rate limiting for this scope": "この scope でレート制限を有効化",
  "Enable semantic scoring": "セマンティックスコアリングを有効化",
  "Provider status": "プロバイダ状態",
  "Semantic scoring": "セマンティックスコアリング",
  Entries: "エントリ数",
  Entry: "エントリ",
  "Examples: `example.com`, `admin.example.com`, `example.com:8443`.":
    "例: `example.com`, `admin.example.com`, `example.com:8443`.",
  "Exempt CIDRs": "除外CIDR",
  "Exempt path prefixes": "除外パスprefix",
  "Exempt paths": "除外パス",
  "Extra rule file": "追加ルールファイル",
  "Extra rule reference": "追加ルール参照",
  "Optional Coraza-backed DB-managed `.conf` override applied instead of a full bypass when you need a narrow override.":
    "限定的な override が必要な場合に、full bypass の代わりに適用する Coraza-backed DB 管理の `.conf` 参照です。",
  "Optional DB-managed `.conf` override applied instead of a full bypass when you need a narrow override.":
    "限定的な override が必要な場合に、full bypass の代わりに適用する DB 管理の `.conf` 参照です。",
  "Fail open on feed errors": "フィード取得エラー時はフェイルオープン",
  "Failed to load": "読み込みに失敗しました",
  "Failed to load recent decisions": "最近の decision の読み込みに失敗しました",
  "Feed URLs": "フィードURL一覧",
  "Legacy WAF Log Import File": "旧WAFログ取り込みファイル",
  "Managed rule": "管理ルール",
  "Override Rule Reference Prefix": "Override rule 参照 prefix",
  "Enter the full command line you would normally put into cron. Stdout and stderr are captured to the task log automatically. Example: date":
    "cron に書くコマンドラインを入力します。stdout / stderr は task log に自動保存されます。例: date",
  "Feedback Promotion": "feedback 昇格",
  "Feedback status": "feedback 状態",
  "Global Settings": "全体設定",
  "Header Signals": "ヘッダシグナル",
  "Host Scopes": "ホストスコープ",
  "Host pattern": "ホストパターン",
  "Host scope precedence stays host:port, then host, then default. Save still uses the existing IP reputation validate and hot-reload API.":
    "host scope の優先順位は `host:port`、`host`、`default` の順です。保存は引き続き既存の IP reputation validate / hot-reload API を使います。",
  "Host scope precedence stays host:port, then host, then default. Save still uses the existing bot-defense validate and hot-reload API.":
    "host scope の優先順位は `host:port`、`host`、`default` の順です。保存は引き続き既存の bot-defense validate / hot-reload API を使います。",
  "Host scope precedence stays host:port, then host, then default. Save still uses the existing bypass validate and hot-reload API.":
    "host scope の優先順位は `host:port`、`host`、`default` の順です。保存は引き続き既存の bypass validate / hot-reload API を使います。",
  "Host scope precedence stays host:port, then host, then default. Save still uses the existing country-block validate and hot-reload API.":
    "host scope の優先順位は `host:port`、`host`、`default` の順です。保存は引き続き既存の country-block validate / hot-reload API を使います。",
  "Host scope precedence stays host:port, then host, then default. Save still uses the existing semantic validate and hot-reload API.":
    "host scope の優先順位は `host:port`、`host`、`default` の順です。保存は引き続き既存の semantic validate / hot-reload API を使います。",
  "Host scopes": "ホストスコープ",
  "IP reputation feedback seconds": "IP reputation feedback 秒数",
  "Identity & Adaptive": "識別と adaptive",
  "Inject invisible HTML telemetry": "不可視HTML telemetry を埋め込む",
  "Invisible max body bytes": "不可視埋め込みの最大 body bytes",
  "JWT cookie names": "JWT Cookie名",
  "JWT header names": "JWT ヘッダ名",
  "Key by": "キーの単位",
  "Last refresh": "最終更新",
  "Last saved": "最終保存",
  "Leave blank only if you intentionally want an ephemeral in-memory secret. Stored secrets are shown as [redacted]. Leave the value to keep the secret, or enter a new one.":
    "意図的に一時的な in-memory secret を使いたい場合だけ空欄にしてください。保存済みの秘密の値は [redacted] と表示されます。そのままにすると保存済みの値を残し、変える場合は新しい値を入力します。",
  Lists: "一覧設定",
  "Log only": "ログのみ",
  "Log threshold": "ログ閾値",
  "Lowercase fragments matched against the request user-agent. One value per line.":
    "request の user-agent に対して小文字化して照合する断片文字列です。1 行に 1 件ずつ入力します。",
  "Manage default and per-host IP reputation scopes with structured controls.":
    "default と host ごとの IP reputation scope を構造化コントロールで編集します。",
  "Manage default and per-host blocked country lists with structured controls.":
    "default と host ごとの blocked country list を構造化コントロールで編集します。",
  "Manage default and per-host bot-defense scopes with structured controls and recent decision history.":
    "default と host ごとの bot-defense scope と recent decision 履歴を構造化コントロールで管理します。",
  "Manage default and per-host semantic anomaly scopes with structured controls.":
    "default と host ごとの semantic anomaly scope を構造化コントロールで編集します。",
  "Manage default and per-host cache policy rules with structured controls.":
    "default と host ごとの cache policy rule を構造化コントロールで編集します。",
  "Match type": "マッチ種別",
  "Match value": "マッチ値",
  "Max inspect body bytes": "本文検査の最大 bytes",
  "Missing-cookie threshold": "Cookie 欠落閾値",
  "Mode override": "モード上書き",
  "New host scope": "新しいホストスコープ",
  "No default bypass entries yet.":
    "デフォルトの bypass entry はまだありません。",
  "No host-specific IP reputation overrides yet.":
    "host 固有の IP reputation override はまだありません。",
  "No host-specific bot-defense overrides yet.":
    "host 固有の bot-defense override はまだありません。",
  "No host-specific bypass overrides yet.":
    "host 固有の bypass override はまだありません。",
  "No host-specific overrides yet.": "host 固有の override はまだありません。",
  "No host-specific rate-limit overrides yet.":
    "host 固有の rate-limit override はまだありません。",
  "No host-specific semantic overrides yet.":
    "host 固有の semantic override はまだありません。",
  "No path-policy overrides yet.": "パス別ポリシー override はまだありません。",
  "No path-specific rules yet.": "パス別ルールはまだありません。",
  "One CIDR or IP per line. These clients bypass rate limiting before policy matching.":
    "1 行に 1 つの CIDR または IP を入力します。ここに一致した client は policy 判定前にレート制限を回避します。",
  "One HTTP method per line or separated by commas. Leave empty to match any method.":
    "HTTP method は 1 行ずつ、またはカンマ区切りで入力します。空欄なら任意の method に一致します。",
  "One IP or CIDR per line. Matching clients skip bot defense before path or signal evaluation.":
    "1 行に 1 つの IP または CIDR を入力します。ここに一致した client は path や signal 評価の前に bot defense を回避します。",
  "One IP or CIDR per line. These entries apply before feed results are merged.":
    "1 行に 1 つの IP または CIDR を入力します。これらの entry は feed 結果を取り込む前に適用されます。",
  "One IP or CIDR per line. These entries bypass static, feed, and dynamic block decisions.":
    "1 行に 1 つの IP または CIDR を入力します。これらの entry は static、feed、dynamic の block 判定をすべて回避します。",
  "One ISO-3166 alpha-2 code per line. These countries bypass rate limiting when country metadata is available.":
    "1 行に 1 つの ISO-3166 alpha-2 コードを入力します。country metadata が取れる場合、これらの国コードはレート制限を回避します。",
  "One code per line. You can paste multiple lines directly from a spreadsheet or notes.":
    "1 行に 1 つのコードを入力します。スプレッドシートやメモから複数行をそのまま貼り付けできます。",
  "One country code per line. `UNKNOWN` is allowed for unresolved lookups.":
    "1 行に 1 つの国コードを入力します。解決できない lookup 用に `UNKNOWN` も使えます。",
  "One path prefix per line. Matching paths skip semantic scoring entirely.":
    "1 行に 1 つの path prefix を入力します。ここに一致した path は semantic scoring を完全に回避します。",
  "One path prefix per line. Policies without prefixes are invalid.":
    "1 行に 1 つの path prefix を入力します。prefix のない policy は無効です。",
  "One prefix per line. Requests outside these prefixes bypass bot defense entirely.":
    "1 行に 1 つの prefix を入力します。これらの prefix の外にある request は bot defense を完全に回避します。",
  "Optional `.conf` file applied instead of a full bypass when you need a narrow override.":
    "狭い範囲だけ override したいときに、完全な bypass の代わりに適用する任意の `.conf` ファイルです。",
  "Path Policies": "パス別ポリシー",
  "Path fanout threshold": "パス分散閾値",
  "Path prefixes": "対象パスprefix",
  "Plain text feeds are fetched in order. Leave empty if you only use static CIDRs.":
    "プレーンテキストの feed は上から順に取得します。static CIDR だけを使うなら空欄のままで構いません。",
  Policies: "ポリシー数",
  Policy: "ポリシー",
  "Policy enabled": "ポリシーを有効化",
  "Policy status": "ポリシー状態",
  "Promotion mode": "昇格モード",
  "Provider name": "プロバイダ名",
  "Provider timeout": "プロバイダタイムアウト",
  "Provider timeout ms": "プロバイダタイムアウト ms",
  "Quarantine status code": "隔離時ステータスコード",
  "Recent decisions": "最近の decision",
  "Refresh interval seconds": "更新間隔秒数",
  "Remove host": "ホストスコープを削除",
  "Request timeout seconds": "リクエストタイムアウト秒数",
  "Requests use `host:port`, then bare `host`, then the default scope. Add host overrides only where they differ from the default scope.":
    "request は `host:port`、素の `host`、`default` の順で scope を選びます。host override は default と差分があるところだけ追加してください。",
  "Require ALPN": "ALPN を必須にする",
  "Require Accept-Language": "Accept-Language を必須にする",
  "Require Fetch Metadata": "Fetch Metadata を必須にする",
  "Require SNI": "SNI を必須にする",
  "Require Upgrade-Insecure-Requests": "Upgrade-Insecure-Requests を必須にする",
  "Require client hints": "client hints を必須にする",
  "Require hardware concurrency": "hardware concurrency を必須にする",
  "Require modern TLS": "modern TLS を必須にする",
  "Require platform": "platform を必須にする",
  "Require telemetry cookie": "telemetry Cookie を必須にする",
  "Require time zone": "time zone を必須にする",
  "Retry after seconds": "Retry-After 秒数",
  "Risk multiplier %": "リスク倍率 %",
  "Risk offset": "リスク加算値",
  "Risk per signal": "シグナルごとのリスク加点",
  Rule: "ルール",
  "Runtime Stats": "実行時統計",
  "Runtime Status": "実行時ステータス",
  "Score threshold": "スコア閾値",
  "Session cookie names": "Session Cookie名",
  "Strike window seconds": "strike 集計ウィンドウ秒数",
  "Strikes required": "必要な strike 数",
  "Structured editor conflict": "構造化エディタの競合",
  "Structured editor has conflicting host scopes.":
    "構造化エディタに競合する host scope があります。",
  "Edit default and host-scoped bypass entries with structured controls.":
    "default と host scope の bypass entry を構造化コントロールで編集します。",
  "Edit default and per-host rate-limit policy scopes with structured controls.":
    "default と host ごとの rate-limit policy scope を構造化コントロールで編集します。",
  "Structured edits validate, save, and hot reload through the existing rate-limit backend API.":
    "構造化編集は既存の rate-limit backend API で検証、保存、hot reload されます。",
  "Suspicious user-agent fragments": "疑わしい user-agent 断片",
  "TLS Signals": "TLS シグナル",
  "TTL seconds": "TTL秒数",
  "Telemetry cookie name": "telemetry Cookie名",
  "These IP reputation settings apply when no more specific host scope matches the request host.":
    "より具体的な host scope が request host に一致しない場合、これらの IP reputation 設定が適用されます。",
  "These bot-defense settings apply when no more specific host scope matches the request host.":
    "より具体的な host scope が request host に一致しない場合、これらの bot-defense 設定が適用されます。",
  "These counters aggregate the live semantic runtime after reload across all configured scopes.":
    "これらのカウンタは、reload 後に全 configured scope をまたいで live semantic runtime を集計した値です。",
  "These counters currently reflect the live default-scope runtime snapshot after reload. Use them to confirm feed refresh and dynamic penalties are working as expected.":
    "これらのカウンタは現在、reload 後の live default-scope runtime snapshot を反映しています。feed refresh や dynamic penalty が想定どおり動いているかの確認に使ってください。",
  "These country codes apply when no more specific host scope matches.":
    "より具体的な host scope が一致しない場合、これらの国コードが適用されます。",
  "These entries apply when no more specific host scope matches the request host.":
    "より具体的な host scope が request host に一致しない場合、これらの entry が適用されます。",
  "These rate-limit settings apply when no more specific host scope matches the request host.":
    "より具体的な host scope が request host に一致しない場合、これらの rate-limit 設定が適用されます。",
  "These semantic anomaly settings apply when no more specific host scope matches the request host.":
    "より具体的な host scope が request host に一致しない場合、これらの semantic anomaly 設定が適用されます。",
  "This host scope has no entries yet.":
    "この host scope にはまだ entry がありません。",
  Threshold: "閾値",
  Thresholds: "閾値設定",
  "Total path policies": "パス別ポリシー数",
  "UA churn threshold": "UA 変化閾値",
  "Use `0` to disable temporary IP reputation penalties when quarantine triggers.":
    "隔離発動時の一時的な IP reputation penalty を無効化したい場合は `0` を指定します。",
  "Use `0` to let runtime derive the next window automatically.":
    "`0` にすると、次の window は runtime が自動計算します。",
  "Use exact host or `host:port` patterns for overrides. Empty host cards are ignored until you fill the host field.":
    "override には正確な host または `host:port` を使います。host フィールドを埋めるまで、空の host card は無視されます。",
  "Use exact host or `host:port`. Wildcards are not supported for request-security host scopes.":
    "正確な host または `host:port` を使います。request-security の host scope では wildcard は使えません。",
  "Use host or host:port patterns for overrides. Empty host cards are ignored until you fill the host field.":
    "override には host または host:port を使います。host フィールドを埋めるまで、空の host card は無視されます。",
  "Use host or host:port patterns for overrides. Empty host cards are ignored until you fill in the host field.":
    "override には host または host:port を使います。host フィールドを埋めるまで、空の host card は無視されます。",
  "Use path prefixes like `/assets/` or exact paths like `/login`.":
    "`/assets/` のような path prefix、または `/login` のような exact path を使います。",
  "When `key_by` uses `session`, these cookie names are checked in order.":
    "`key_by` に `session` を使う場合、これらの Cookie 名を上から順に確認します。",
  "Window seconds": "ウィンドウ秒数",
  "`suspicious` challenges only suspicious or scored requests. `always` challenges all GET requests under the selected prefixes.":
    "`suspicious` は suspicious または score 付きの request だけを challenge します。`always` は選択した prefix 配下のすべての GET request を challenge します。",
  "Built runtimes are available. Manage PHP-FPM host, port, and docroot bindings from Runtime Apps.":
    "build 済み runtime があります。PHP-FPM の host、port、docroot binding は Runtime Apps から管理します。",
  "Open Runtime Apps": "Runtime Apps を開く",
  "Bind this runtime from Runtime Apps before process controls become available.":
    "process 操作を使うには、先に Runtime Apps からこの runtime を紐付けてください。",
  "Perl/Starman runtime entries are managed here for PSGI Runtime Apps and per-app process controls.":
    "PSGI Runtime Apps と app 単位の process 操作用に Perl/Starman runtime entry をここで管理します。",
  "No built PSGI runtimes are available yet. Build a PSGI runtime bundle first, then bind it from Runtime Apps.":
    "build 済み PSGI runtime はまだありません。先に PSGI runtime bundle を build し、Runtime Apps から紐付けてください。",
  "Built PSGI runtimes are available. Bind each PSGI app from Runtime Apps.":
    "build 済み PSGI runtime があります。各 PSGI app は Runtime Apps から紐付けます。",
  "Use this parent switch only for IoT deployments. Web/VPS deployments should leave edge mode off.":
    "この親スイッチは IoT deployment 専用です。Web/VPS deployment では edge mode を OFF にしてください。",
  "IoT / Edge mode saved. Restart the process to apply the new mode and polling interval.":
    "IoT / Edge mode を保存しました。新しい mode と polling 間隔を反映するには process を再起動してください。",
  "Saving updates DB app_config. Restart tukuyomi before relying on the menu IoT state or request-path edge controls.":
    "保存先は DB app_config です。メニューの IoT 状態や request-path edge control に依存する前に tukuyomi を再起動してください。",
  "Center Enrollment": "Center 登録申請",
  "Request Center approval for this Gateway. The enrollment token is sent once and is not stored locally.":
    "この Gateway の Center 承認を申請します。登録トークンは一度だけ送信され、ローカルには保存されません。",
  "This Gateway is no longer approved. Enter a new enrollment token to request re-approval with the same device identity.":
    "この Gateway は現在承認されていません。同じ device identity のまま再承認を申請するには、新しい登録トークンを入力してください。",
  "This Gateway is approved. New enrollment requests are disabled until Center removes approval.":
    "この Gateway は承認済みです。Center 側で承認解除されるまで新しい登録申請は無効です。",
  "The saved Center URL uses http, so this Gateway does not connect to Center. Enter the https URL with the same host name. The approval stays, and no enrollment token is needed.":
    "保存されている Center URL が http のため、この Gateway は Center に接続しません。ホスト名を変えずに、https の URL を入力してください。承認はそのまま残り、登録トークンは不要です。",
  "Change Center URL": "Center URL を変更",
  "Center URL changed.": "Center URL を変更しました。",
  "Center URL change failed.": "Center URL の変更に失敗しました。",
  "Approval is pending in Center. Use Check Center status after approving it.":
    "Center 側で承認待ちです。承認後に Center 状態を確認してください。",
  "Identity ready": "Identity ready",
  "No identity": "Identity なし",
  "Proxy locked": "Proxy locked",
  locked: "locked",
  "Enrollment status": "登録状態",
  "Last request": "最終申請",
  "Last Center check": "最終 Center 確認",
  "Product ID": "Product ID",
  "DB store": "DB store",
  available: "利用可能",
  "Center URL": "Center URL",
  "Center URL is required.": "Center URL は必須です。",
  "Enrollment token": "登録トークン",
  "Enrollment token is required.": "登録トークンは必須です。",
  "one-time token": "一回限りのトークン",
  "Device ID": "Device ID",
  "Key ID": "Key ID",
  "auto generated": "自動生成",
  "Public key fingerprint": "公開鍵 fingerprint",
  "Request Center approval": "Center 承認を申請",
  "Request re-approval": "再承認を申請",
  "Check Center status": "Center 状態を確認",
  "Enable IoT / Edge mode and restart before requesting Center approval.":
    "Center 承認申請の前に IoT / Edge mode を有効化して再起動してください。",
  "Center enrollment request sent. Approve the pending device in Center.":
    "Center 登録申請を送信しました。Center 側で pending device を承認してください。",
  "Center enrollment request failed.": "Center 登録申請に失敗しました。",
  "Center device status refreshed.": "Center device status を更新しました。",
  "Center device status refresh failed.": "Center device status の更新に失敗しました。",
  "No PSGI Runtime Apps are materialized.":
    "materialize 済み PSGI Runtime Apps はありません。",
  "app(s)": "app",
  "Effective User": "実行ユーザー",
  "Generated Targets": "生成ターゲット",
  Modules: "モジュール",
  "{count} default off": "{count} 件 default off",
  "{count} installed": "{count} 件インストール済み",
  "default off": "default off",
  "No built modules detected.": "build 済み module は検出されていません。",
  "Open Runtime": "Runtime を開く",
  PID: "PID",
  "PHP runtime action failed.": "PHP runtime 操作に失敗しました。",
  "PHP runtime {runtime} reloaded.": "PHP runtime {runtime} を reload しました。",
  "PHP runtime {runtime} started.": "PHP runtime {runtime} を起動しました。",
  "PHP runtime {runtime} stopped.": "PHP runtime {runtime} を停止しました。",
  Reload: "再読み込み",
  "Runtime State": "Runtime 状態",
  "Runtime entries are managed here for visibility, readiness, and PHP-FPM process controls.":
    "ここでは runtime の可視化、readiness、PHP-FPM process 操作を扱います。",
  Start: "起動",
  "Started At": "起動時刻",
  Stop: "停止",
  "Stopped At": "停止時刻",
  allow: "許可",
  host: "host",
  inherit: "継承",
  exited: "異常終了",
  identity_error: "identity エラー",
  manual_stopped: "手動停止",
  not_materialized: "未生成",
  preflight_failed: "事前検証失敗",
  reconcile_error: "reconcile エラー",
  restart_failed: "再起動失敗",
  running: "稼働中",
  start_failed: "起動失敗",
  started: "起動済み",
  stopped: "停止済み",
  stopping: "停止中",
  policy: "ポリシー",
  "set a stable secret": "固定シークレットを設定",
};

export const I18nContext = createContext<I18nContextValue | null>(null);

let activeLocale: Locale = DEFAULT_LOCALE;

function normalizeLocale(value: string | null | undefined): Locale {
  return value === "ja" ? "ja" : DEFAULT_LOCALE;
}

export function detectInitialLocale(): Locale {
  if (typeof globalThis.localStorage !== "undefined") {
    const stored = globalThis.localStorage.getItem(STORAGE_KEY);
    if (stored) {
      return normalizeLocale(stored);
    }
  }
  if (
    typeof globalThis.navigator !== "undefined" &&
    globalThis.navigator.language.toLowerCase().startsWith("ja")
  ) {
    return "ja";
  }
  return DEFAULT_LOCALE;
}

function interpolate(template: string, vars?: TranslationVars) {
  if (!vars) {
    return template;
  }
  return template.replace(/\{([^}]+)\}/g, (_, key: string) => {
    const value = vars[key];
    return value == null ? "" : String(value);
  });
}

export function translate(
  locale: Locale,
  key: string,
  vars?: TranslationVars,
): string {
  const template = locale === "ja" ? (JA_STRINGS[key] ?? key) : key;
  return interpolate(template, vars);
}

export function translateCurrent(key: string, vars?: TranslationVars): string {
  return translate(activeLocale, key, vars);
}

export function getCurrentLocale(): Locale {
  return activeLocale;
}

export function setCurrentLocale(locale: Locale) {
  activeLocale = locale;
}

export function useI18n() {
  const value = useContext(I18nContext);
  if (!value) {
    throw new Error("useI18n must be used within I18nProvider");
  }
  return value;
}
