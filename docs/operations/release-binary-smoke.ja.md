# tukuyomi 公開バイナリのスモークテスト

この文書では、公開用のリリース tarball を対象にしたスモークテストを説明します。
配布物そのものを展開し、同梱された確認環境で起動できるかを確認するための手順です。

## コマンド

```bash
make release-binary-smoke
```

必要に応じて指定する変数:

- `VERSION=vX.Y.Z`: Git から推定したリリースバージョンを上書きする
- `RELEASE_BINARY_SMOKE_ARCH=amd64|arm64`
- `RELEASE_BINARY_SMOKE_SKIP_BUILD=1`
- `RELEASE_BINARY_SMOKE_KEEP_EXTRACTED=1`
- `RELEASE_BINARY_SMOKE_ALLOW_CROSS_ARCH=1`

## 実行内容

`make release-binary-smoke` は、`make deployment-smoke` とは確認する対象が異なります。

- `deployment-smoke`
  - `docs/build/` 配下の運用手順を検証する
  - リポジトリ内で一時配置したランタイムやサンプルコンテナを使う
- `release-binary-smoke`
  - 公開用 tarball を作成する
  - 作成した tarball を展開する
  - 展開した配布物内の `testenv/release-binary/setup.sh` を実行する
  - 展開した配布物に含まれる Docker smoke 環境を起動する
  - 展開した配布物内の `./smoke.sh` を実行する

つまり、利用者が公開配布物を入手した時に、その配布物だけで起動確認できるかを見るためのコマンドです。

## 確認内容

展開した公開配布物から次を確認します。

- リリース tarball に必要なランタイムファイルが含まれている
- 同梱のセットアップスクリプトが、書き込み可能な実行時ディレクトリを用意できる
- 同梱の Docker smoke 環境を build / 起動できる
- 展開した配布物から、管理ログイン、セッション状態確認、ログアウトによるセッション無効化が通る
- protected-host を経由する routed proxy の通信が通る
- 公開成果物で、レスポンス圧縮を有効にするとクライアント向け gzip 圧縮が動く
- 公開成果物から、固定 fixture に対する WAF block が再現する

## 推奨の使い方

リリース前確認では、次の順に実行することを推奨します。

```bash
make ci-local-extended
make gotestwaf
make release-binary-smoke
```

GitHub Release tag に添付する成果物をまとめて用意する場合は、次を実行します。

```bash
make release-assets
```

Linux 向けリリース tarball と、`docs/dist/` 配下の運用ガイドの PDF 2 ファイル・EPUB 2 ファイルを作成します。
リリースディレクトリには、追跡用のバージョン付き tarball と、GitHub Release tag
に添付しやすい `tukuyomi-linux-amd64.tar.gz` 形式のファイル名も出力されます。

添付する前に成果物を確かめるには、次を実行します。

```bash
make release-assets-check
```

次のどれかに当たると失敗します。

- 7 つの成果物のどれかが無いか、空である
- チェックサムが合わない
- tarball に、バンドルのディレクトリーの外のエントリーか、`.env` や `*.key` のような秘密らしいファイルが入っている
- バイナリーが、`server/go.mod` の Go のバージョン、`CGO_ENABLED=0`、そのアーキテクチャーでビルドされていない
- 実行ホストと同じアーキテクチャーのバイナリーの `release-metadata` が、`VERSION` を返さない
- 運用ガイドの PDF が 100 ページに満たないか、Noto Sans CJK JP と IPAexGothic のフォントを埋め込んでいない
- EPUB が、EPUB のコンテナーとして正しくない

`RELEASE_ASSETS_PREVIOUS_TAG=vX.Y.Z` を指定すると、そのリリースから変わった同梱ファイルと Go のモジュールの依存も表示します。差はリリースノートを書くためのもので、確認の失敗にはなりません。

## リリースのワークフロー

`.github/workflows/release.yml` は、同じ手順を GitHub Actions で実行します。

- 注釈付きの `vX.Y.Z` タグを push すると始まります。タグのコミットは `main` にあり、そのコミットで main の CI が通っている必要があります。
- `make release-assets` で成果物を作り、`make release-assets-check` と EPUBCheck で確かめます。amd64 の tarball で `release-binary-smoke` を実行し、arm64 のランナーで arm64 の tarball でも実行します。`http3-public-entry-smoke` と `deployment-smoke` も実行します。
- すべて通ると、7 つの成果物を付けた GitHub Release の下書き（draft）を作ります。リリースの公開、Latest の指定、リリースノートの作成は行いません。下書きを確かめ、リリースノートを書いてから、自分で公開してください。
- このワークフローか `scripts/check_release_assets.sh` を変える pull request と、Actions の画面からの手動の実行では、同じ手順を実行しますが、下書きは作りません。
- そのタグのリリースか下書きがすでにあると、ワークフローは止まります。残った下書きは、消してから実行し直してください。

## マルチアーキテクチャ方針

ローカルの release-binary smoke の既定の対象は `amd64` の成果物です。実行ホストの CPU に合わせて選ぶことはせず、ホストと合わない成果物を指定すると、実行の前にエラーで止まります。

- `amd64` host では、そのまま実行する
- `arm64` host では `RELEASE_BINARY_SMOKE_ARCH=arm64` を付ける
- 非 native 成果物の検証は、対応 hardware、release host、またはその arch を担当する専用 CI で行う前提です。リリースのワークフローは、arm64 のランナーで arm64 の smoke を実行します

ローカルで別アーキテクチャの成果物をあえて試す場合だけ、次を指定してください。

```bash
RELEASE_BINARY_SMOKE_ALLOW_CROSS_ARCH=1
```

この指定は best-effort です。Docker、展開した binary、ローカル host が、追加の emulation 設定なしでその成果物を扱えることまでは保証しません。

## 関連ドキュメント

- 回帰テストマトリクス: [regression-matrix.ja.md](regression-matrix.ja.md)
- binary/systemd deployment: [binary-deployment.ja.md](../build/binary-deployment.ja.md)
