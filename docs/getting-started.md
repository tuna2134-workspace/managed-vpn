# はじめに（セットアップとクライアント登録）

このドキュメントでは、Managed Mesh VPN のビルドからサーバー起動、初期 System Admin の作成、事前認証キーの発行、Linux クライアントの登録までを順に説明します。

## 1. 前提条件

### サーバービルド・実行環境

- Linux（サーバー自体は Go の HTTP サーバーとして動作します）
- Go（リポジトリの `go.mod` に記載されたバージョン以上）
- Node.js と `pnpm`（Web UI のビルド用）
- サーバー用に書き込み可能な SQLite ファイルの置き場所（既定: カレントディレクトリの `managed-vpn.db`）

### VPN クライアント実行環境（Linux）

- Linux カーネルと WireGuard カーネルモジュール（`wireguard`）
  - 例: `sudo modprobe wireguard`
  - ディストリビューションによっては `wireguard-tools` などのパッケージが必要です。
- root 権限、または `CAP_NET_ADMIN`（および `/proc/sys/net/ipv4/ip_forward` を書き込む Hub では該当ファイルへの書き込み権限）
  - `vpnclient` は `netlink` で `wg0` などのインターフェース作成、アドレス・MTU・ルート設定を行い、`wgctrl` でピアを設定します。
- サーバーの `BASE_URL` に到達できるネットワーク経路。サーバー側の HTTPS 終端（リバースプロキシなど）を利用する場合は、ブラウザから見える URL を `BASE_URL` に設定してください。

## 2. ビルド

リポジトリルートで以下を実行します。

```bash
# Web UI（TypeScript チェック + Vite ビルド）
pnpm --dir web install
pnpm --dir web run build

# サーバーとクライアント
go build -o bin/managed-vpn-server ./cmd/server
go build -o bin/vpnclient ./cmd/vpnclient
```

Web UI のビルド成果物は `web/dist` に出力され、サーバーは既定で `STATIC_DIR=web/dist` を配信します。サーバーを別ディレクトリから起動する場合は `STATIC_DIR` を絶対パスまたは正しい相対パスに設定してください。

## 3. サーバーの起動

最小構成では、リポジトリルートで次を実行します。

```bash
./bin/managed-vpn-server
```

既定では `:8080` で待ち受け、`managed-vpn.db` を作成してマイグレーションを実行します。代表的な設定例:

```bash
# 本番想定: HTTPS 終端の背後で __Host-sid クッキーを有効化
BASE_URL=https://vpn.example.com \
SECURE_COOKIES=true \
LISTEN_ADDR=:8080 \
DB_PATH=/var/lib/managed-vpn/managed-vpn.db \
STATIC_DIR=/opt/managed-vpn/web/dist \
AUDIT_SALT=<固定のランダム文字列> \
./bin/managed-vpn-server
```

環境変数は `MANAGED_VPN_` 接頭辞付き（例: `MANAGED_VPN_LISTEN_ADDR`）でも指定でき、接頭辞付きが優先されます。全変数と既定値は [operations-and-api.md](operations-and-api.md) を参照してください。

> **注意:** `SECURE_COOKIES=true` は HTTPS 環境でのみ使用してください。HTTP のローカル開発では `false`（既定）のままにすると、セッションクッキー名は `sid`、OIDC フロー用クッキー名は `oidc` になります。`true` の場合はそれぞれ `__Host-sid`、`__Host-oidc` になります。

サーバーは `SIGINT` / `SIGTERM` でグレースフルシャットダウンします。

## 4. 初期セットアップ（`/setup`）

初回起動時はユーザーが 0 人であり、ブラウザで `http://localhost:8080/` にアクセスすると `/setup` にリダイレクトされます。

**Initial setup** 画面（または `POST /api/v1/setup/init`）で以下を入力します。

| 項目 | 説明 |
| --- | --- |
| Username | 最初の System Admin のユーザー名 |
| Email | 最初の System Admin のメールアドレス |
| Password | 15〜128 文字。Unicode・空白を含む任意の文字を使用可能 |
| Organization name | 最初の組織名 |

初期化が成功すると、次が作成されます。

- System Admin 権限を持つユーザー
- 初期組織（CIDR 未指定時は `100.64.0.0/10` から未使用の `/24` を自動割当、DNS ドメインは `<slug>.mesh`）
- 上記ユーザーを `owner` として初期組織に登録
- ログイン済みのセッション（セッションクッキーが設定されます）

セットアップは 1 回のみ有効です。初期化済みの環境で再度 `POST /api/v1/setup/init` を呼ぶと `409 already initialized` になります。

## 5. 組織とメンバーの準備

初期化後は System Admin としてログイン済みです。

- 追加の組織を作成するには、左サイドバーの **System Admin → Organizations** から **Create Organization** を実行します（`POST /api/v1/orgs`、System Admin のみ）。CIDR を空欄にすると次の空き `/24` が自動割当されます。
- 組織にユーザーを追加するには **Members** 画面から行います（`owner` / `admin` はメンバー追加可能。`owner` の付与は `owner` または System Admin のみ）。
- クライアント登録前に、組織の認可（`authorized`）されたノード構成を理解しておいてください。既定では登録直後のノードは `authorized=true` で作成されます。

## 6. 事前認証キー（Pre-Auth Key）の発行

VPN クライアントの登録には事前認証キーが必要です。UI の **Pre-Auth Keys**（または **VPN Clients → Add Machine** の **Generate key**）から作成できます。API では `POST /api/v1/orgs/{orgId}/keys` です。

作成時のパラメーター:

| パラメーター | 既定値 | 説明 |
| --- | --- | --- |
| `reusable` | `false` | `false` は 1 回限り。`true` なら複数ノードで再利用可能 |
| `ephemeral` | `false` | ノードに `ephemeral` フラグを付与（キーのタグと合わせて保存） |
| `expires_in_hours` | `24`（`0` 指定時） | 有効期限（時間）。負の値は 400 エラー |
| `tags` | `[]` | 登録ノードに付与されるタグの配列 |

レスポンスの `raw_key`（`vpk_` で始まる文字列）は**作成時に一度だけ**表示されます。サーバーには SHA-256 ハッシュのみ保存され、UI の一覧には先頭 12 文字（`key_prefix`）だけが表示されます。紛失した場合は新しいキーを発行してください（既存キーは `DELETE /api/v1/orgs/{orgId}/keys/{keyId}` で失効できます）。

キー作成・一覧・失効には組織の `admin` / `owner` または System Admin 権限が必要です。

## 7. Linux VPN クライアントの登録と起動

対象マシンにビルド済みの `./bin/vpnclient` を配置し、root 権限（または `sudo`）で実行します。

```bash
sudo ./bin/vpnclient up \
  --server http://<server-host>:8080 \
  --auth-key vpk_xxxxxxxxxxxxxxxxxxxxxxxx \
  --hostname my-laptop \
  --endpoint <public-ip-or-host>:51820
```

`up` は以下を実行します。

1. 状態ディレクトリ（既定: `/var/lib/managed-vpn`）に WireGuard 秘密鍵を生成・保存（権限 `0600`）
2. `POST /api/v1/vpn/register` でノードを登録し、ノードトークン・メッシュ IP・組織 CIDR・ピア一覧を取得
3. WireGuard リンク（既定: `wg0`、MTU `1420`）を作成し、アドレス・ルート・ピアを設定
4. `--sync-interval`（既定: `5s`）ごとに `POST /api/v1/vpn/sync` でエンドポイント・統計・最新ピアを同期
5. `SIGINT` / `SIGTERM` を受けるとリンクを削除して終了

主なフラグ:

```text
vpnclient up --server <url> --auth-key <key> [--hostname <name>] [--iface wg0] \
  [--port 51820] [--endpoint host:port] [--state-dir /var/lib/managed-vpn] \
  [--sync-interval 5s]
```

- `--server` と `--auth-key` は必須です。
- `--endpoint` を省略すると、サーバー側で同期リクエストの送信元 IP と `--port` からエンドポイントが補完されます。NAT 越しの場合は到達可能なホスト名/IP を明示するか、ポートフォワーディングを設定してください。
- 状態ファイルは `--state-dir` 配下に保存されます。同じ状態ディレクトリを使う限り、再起動時は既存のノードトークンと秘密鍵を再利用し、`--auth-key` は初回登録にのみ使われます。

停止・状態確認:

```bash
sudo ./bin/vpnclient down --iface wg0
./bin/vpnclient status --iface wg0 --state-dir /var/lib/managed-vpn
```

`status` は JSON で `interface`、保存済み `state`、`rx_bytes` / `tx_bytes`（取得できない場合は `error`）を出力します。

## 8. 動作確認のチェックリスト

- [ ] サーバーが `http://<host>:8080` で起動し、`/setup` または `/login` が表示される
- [ ] System Admin でログインでき、組織とメンバーが表示される
- [ ] **VPN Clients** に登録したノードが表示され、`Online` になる
- [ ] ノードの `mesh_ip`（例: `100.64.1.x`）へ別ノードから疎通できる（`ping` など）
- [ ] 組織を `hub-spoke` に切り替える場合は [hub-spoke.md](hub-spoke.md) の Hub 設定と転送設定を実施する

問題がある場合は `vpnclient status`、サーバーログ、ファイアウォール（WireGuard の UDP リッスンポート、既定 `51820`）を確認してください。
