# Managed Mesh VPN

Managed Mesh VPN は、WireGuard をベースにしたセルフホスト型のメッシュ VPN 管理プレーンとクライアントデーモンのセットです。中央のコントロールプレーン（Go + SQLite）が組織・メンバー・事前認証キー・ノード間ピア設定を管理し、各ノード上の `vpnclient` が Linux カーネルの WireGuard インターフェースを自動で維持します。Web UI は React + Vite + Chakra UI で提供されます。

## 主な機能

- **Full Mesh / Hub-Spoke トポロジー**
  - 既定の `mesh` モードでは、組織内の承認済みノード同士が完全メッシュ（Full Mesh）を形成します。
  - `hub-spoke` モードでは、任意のノードを **Hub** に昇格させることで、Spoke 同士の直接ピアをなくし、ピアセッションの増加を抑えられます。Spoke を特定の Hub に固定したり、複数 Hub のバックボーンを利用したりできます。詳細は [docs/hub-spoke.md](docs/hub-spoke.md) を参照してください。
- **NAT トラバーサルとレイテンシ基準の Hub リレー**
  - STUN/Probe による反射エンドポイント検出、LAN ローカルエンドポイント、UDP ホールパンチングで直接接続を確立します。直接接続できない場合は、計測した RTT が最小の Hub のリレーサーバーを自動選択してフォールバックし、WireGuard のエンドツーエンド暗号化を維持したまま通信を継続します。`hub-spoke` モードの未固定 Spoke も最寄りの Hub を自動選択します。詳細は [docs/nat-and-relay.md](docs/nat-and-relay.md) を参照してください。
- **オプトイン方式のクライアント DNS リゾルバーとインターフェース別正引き**
  - クライアントごとに明示的に有効化（UI/API の `dns_enabled: true` または `vpnclient up --dns`）した場合のみローカル DNS リゾルバーを起動します。`/etc/resolv.conf` や `systemd-resolved` は自動変更しません。`<node>.<dns_domain>` と `<ifname>.<node>.<dns_domain>` の正引き、クライアントごとの上流 DNS リゾルバー設定に対応します。詳細は [docs/dns.md](docs/dns.md) を参照してください。
- **Exit Node（出口ノード）サポート**
  - 組織内の任意の承認済みノードを **Exit Node** に指定でき、同じ組織の他のノードのインターネット向け通信（`0.0.0.0/0`）を Exit Node 経由にルーティングできます。Exit Node は専用の nftables テーブル `inet managed_vpn_exit` で MASQUERADE とステートフルな転送ルールを管理し、ホストの他のファイアウォール設定を変更しません。クライアント側は `0.0.0.0/1` + `128.0.0.0/1` の分割デフォルトルートを使って既存のデフォルトゲートウェイを保持します。詳細は [docs/exit-node.md](docs/exit-node.md) を参照してください。
- **OIDC シングルサインオン**
  - 外部の OpenID Connect プロバイダーを System Admin が登録でき、ログインとアカウント連携（リンク）に対応します。PKCE S256、state、nonce、ID Token 検証を実装し、`(issuer, subject)` のみでユーザーを識別します。
- **OWASP 準拠の認証・セッション管理**
  - Argon2id によるパスワードハッシュ、15〜128 文字のパスワードポリシー、失敗ログインの指数バックオフによるアカウントロック、分割トークン方式のサーバーサイドセッション、`__Host-` クッキー、CSRF 保護、ログアウト時の `Clear-Site-Data` などを備えます。詳細は [docs/authentication-and-oidc.md](docs/authentication-and-oidc.md) を参照してください。
- **組織によるマルチテナンシー**
  - 1 つのコントロールプレーンで複数組織をホストできます。各組織には独立したメッシュ用 CIDR（例: `100.64.1.0/24`）と DNS ドメインが割り当てられ、組織ごとのロール（`owner` / `admin` / `member`）でアクセスを制御します。
- **wgctrl-go + netlink による Linux ネイティブ実装**
  - クライアントは `wgctrl-go` で WireGuard デバイスとピアを設定し、`vishvananda/netlink` でリンク・アドレス・MTU・ルートを管理します。WireGuard カーネルモジュールと `CAP_NET_ADMIN` 権限が必要です。
- **コントロールプレーンと Web UI**
  - サーバーは Go 標準の `net/http` ServeMux による HTTP API と、ビルド済み SPA（`web/dist`）の配信を担当します。UI はログイン、マシン管理、事前認証キー、メンバー、セキュリティ設定、OIDC プロバイダー管理、組織管理を提供します。

## クイックスタート

前提: Linux、Go（`go.mod` のバージョンに従う）、Node.js、pnpm、WireGuard カーネルモジュール、クライアント実行時の root または `CAP_NET_ADMIN`。

```bash
# 1. Web UI をビルド（web/dist に出力）
pnpm --dir web install
pnpm --dir web run build

# 2. サーバーとクライアントをビルド
go build -o bin/managed-vpn-server ./cmd/server
go build -o bin/vpnclient ./cmd/vpnclient

# 3. サーバーを起動（既定で :8080、DB は managed-vpn.db）
./bin/managed-vpn-server

# 4. ブラウザで http://localhost:8080/setup を開き、初期 System Admin と組織を作成
```

初期設定後、UI の **VPN Clients** または **Pre-Auth Keys** から事前認証キーを発行し、対象の Linux マシンで次を実行します。

```bash
sudo ./vpnclient up --server http://<server-host>:8080 --auth-key <vpk_...>
```

詳細な手順は [docs/getting-started.md](docs/getting-started.md) を参照してください。

## ドキュメント

- [docs/getting-started.md](docs/getting-started.md) — 前提環境、ビルド、サーバー起動、初期セットアップ、事前認証キー発行、Linux クライアント登録
- [docs/hub-spoke.md](docs/hub-spoke.md) — Full Mesh の O(N²) 問題、Hub-Spoke への切り替え、Hub 昇格、Spoke の固定、IP フォワーディングとファイアウォール
- [docs/nat-and-relay.md](docs/nat-and-relay.md) — STUN/Probe による NAT トラバーサル、UDP ホールパンチング、Hub のレイテンシ計測と自動選択、Hub リレーへのフォールバック、必要な UDP ポート
- [docs/dns.md](docs/dns.md) — オプトイン方式のクライアント DNS リゾルバー、`/etc/resolv.conf` を自動変更しないポリシー、`<ifname>.<node>.<dns_domain>` 正引き、クライアントごとの上流リゾルバー設定、利用例
- [docs/exit-node.md](docs/exit-node.md) — Exit Node の概要、制御プレーンのルール、`inet managed_vpn_exit` による nftables NAT/転送、分割デフォルトルート、Web UI / REST API / CLI での設定手順、動作確認
- [docs/authentication-and-oidc.md](docs/authentication-and-oidc.md) — OWASP に基づく認証・セッション設計、OIDC プロバイダー設定、PKCE/nonce、`(iss, sub)` 連携と JIT プロビジョニング
- [docs/operations-and-api.md](docs/operations-and-api.md) — サーバー環境変数、`vpnclient` CLI、組織ロール、REST API リファレンス

## ディレクトリ構成（抜粋）

```text
cmd/
  server/main.go          # コントロールプレーン HTTP サーバー（STUN/Probe レスポンダーを含む）
  vpnclient/main.go       # VPN クライアント CLI（up / down / status）
internal/
  config/                 # 環境変数ベースのサーバー設定
  store/                  # SQLite（WAL / FK）とドメインモデル・クエリ
  auth/                   # パスワード、セッション、ロックアウト、OIDC、CSRF
  api/                    # REST API、セキュリティヘッダー、SPA 配信
  vpn/                    # wgctrl-go / netlink によるクライアントデーモン、NAT トラバーサル、Hub リレー、オプトイン DNS リゾルバー、Exit Node（nftables）
web/                      # React + Vite + TanStack Router + Chakra UI v3
```
