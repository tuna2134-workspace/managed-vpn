# 運用・CLI・REST API リファレンス

このドキュメントでは、サーバーの環境変数、`vpnclient` CLI、組織ロール、REST API エンドポイントをまとめます。

## 1. サーバー環境変数

設定は `internal/config/config.go` で読み込まれます。各変数は `MANAGED_VPN_` 接頭辞付き（例: `MANAGED_VPN_LISTEN_ADDR`）と接頭辞なし（例: `LISTEN_ADDR`）の両方を受け付け、**接頭辞付きが優先**されます。値は前後の空白がトリムされ、空文字は未設定として扱われます。

| 変数名（接頭辞なし / `MANAGED_VPN_` 付き） | 既定値 | 説明 |
| --- | --- | --- |
| `LISTEN_ADDR` | `:8080` | HTTP サーバーのリッスンアドレス |
| `DB_PATH` | `managed-vpn.db` | SQLite データベースファイルのパス。WAL モード・外部キー制約・busy timeout 5000ms で開く |
| `BASE_URL` | `http://localhost:8080` | 外部から見えるベース URL。末尾の `/` は除去して保持。OIDC Redirect URL、CSRF の Origin 検証に使用 |
| `SECURE_COOKIES` | `false` | `true` でセッションクッキーを `__Host-sid`、OIDC フロークッキーを `__Host-oidc` にし、`Secure` 属性を付与。`strconv.ParseBool` で解釈（`true`/`false`/`1`/`0` など） |
| `SESSION_IDLE_TIMEOUT` | `30m` | セッションのアイドルタイムアウト（Go duration 形式）。正の値のみ |
| `SESSION_ABSOLUTE_TIMEOUT` | `8h` | セッションの絶対タイムアウト（Go duration 形式）。正の値のみ。`SESSION_IDLE_TIMEOUT` 以上である必要あり |
| `AUDIT_SALT` | 未設定時は起動時にランダム生成 | 監査ログのセッション相関ハッシュ用ソルト。未設定だと六角文字列 64 文字（32 バイト）を生成。再起動をまたいで監査相関を維持したい場合は固定値を設定 |
| `STATIC_DIR` | `web/dist` | ビルド済み Web UI（SPA）を配信するディレクトリ。空にすると SPA 配信なし |
| `STUN_ADDR` | 空 | UDP `MVPN` Probe レスポンダーのリッスンアドレス（例: `:3478`）。空の場合はレスポンダーを起動しない |
| `PUBLIC_STUN_ENDPOINT` | 空 | クライアントへ広告する STUN/Probe エンドポイント（例: `vpn.example.com:3478`）。設定時は VPN API レスポンスの `stun_servers` に含まれる。未設定時は `STUN_ADDR` が広告される |

バリデーション:

- `SECURE_COOKIES` が不正な bool 文字列 → 起動エラー
- `SESSION_IDLE_TIMEOUT` / `SESSION_ABSOLUTE_TIMEOUT` が Go duration として不正、または `<= 0` → 起動エラー
- `SESSION_IDLE_TIMEOUT > SESSION_ABSOLUTE_TIMEOUT` → 起動エラー（例: `SESSION_IDLE_TIMEOUT (30m0s) must not exceed SESSION_ABSOLUTE_TIMEOUT (8h0m0s)`）
- `BASE_URL` が空になった場合は既定値 `http://localhost:8080` にフォールバック

起動例:

```bash
MANAGED_VPN_LISTEN_ADDR=:8080 \
MANAGED_VPN_DB_PATH=/var/lib/managed-vpn/managed-vpn.db \
MANAGED_VPN_BASE_URL=https://vpn.example.com \
MANAGED_VPN_SECURE_COOKIES=true \
MANAGED_VPN_AUDIT_SALT='replace-with-fixed-random-secret' \
MANAGED_VPN_STATIC_DIR=/opt/managed-vpn/web/dist \
MANAGED_VPN_STUN_ADDR=:3478 \
MANAGED_VPN_PUBLIC_STUN_ENDPOINT=vpn.example.com:3478 \
./bin/managed-vpn-server
```

`STUN_ADDR` を設定すると、サーバーは UDP で `MVPN` Probe レスポンダーを起動します。`PUBLIC_STUN_ENDPOINT` はクライアントが到達するための広告アドレスです。NAT トラバーサルと Hub リレーの詳細、必要なファイアウォールポートは [nat-and-relay.md](nat-and-relay.md) を参照してください。

サーバーは `SIGINT` / `SIGTERM` で最大 10 秒のグレースフルシャットダウンを行います。HTTP サーバーのタイムアウトは ReadHeader 10s、Read 30s、Write 30s、Idle 120s です。

## 2. `vpnclient` CLI

`cmd/vpnclient/main.go` は `up` / `down` / `status` の 3 サブコマンドを提供します。Linux 上で root または `CAP_NET_ADMIN` 権限で実行してください。

### `vpnclient up`

ノードを登録（初回）または既存状態を読み込み、WireGuard インターフェースを起動してコントロールプレーンと同期し続けます。`SIGINT` / `SIGTERM` 受信時にリンクを削除して終了します。

| フラグ | 既定値 | 必須 | 説明 |
| --- | --- | --- | --- |
| `--server` | なし | はい | コントロールプレーンのベース URL（例: `https://vpn.example.com`） |
| `--auth-key` | なし | はい | ノード登録用の事前認証キー（`vpk_...`）。既存状態がある場合は初回登録にのみ使用 |
| `--hostname` | システムのホスト名 | いいえ | ノードのホスト名。省略時は OS のホスト名を使用 |
| `--iface` | `wg0` | いいえ | WireGuard インターフェース名 |
| `--port` | `51820` | いいえ | WireGuard のリッスンポート（UDP） |
| `--endpoint` | 空 | いいえ | 対向ノードに広告する `host:port`。空の場合、STUN/Probe で検出した NAT 外側の反射エンドポイントを使用 |
| `--relay-port` | `--port` + 1（既定 `51821`） | いいえ | Hub として UDP Probe + Hub Relay サーバーを提供するポート（UDP） |
| `--stun` | 空 | いいえ | STUN/Probe サーバーを明示的に指定（例: `vpn.example.com:3478`）。未指定時はコントロールプレーンから配布される `stun_servers` を使用 |
| `--direct-timeout` | `15s` | いいえ | 直接の WireGuard ハンドシェイクを待つ時間（Go duration）。超過すると最も近い Hub のリレーへフォールバック |
| `--dns` | `false` | いいえ | このクライアントのローカル DNS リゾルバーを明示的に有効化（オプトイン） |
| `--dns-addr` | 空 | いいえ | DNS リゾルバーのリッスンアドレス。空かつ DNS 有効時は `net.JoinHostPort(meshIP, "53")` |
| `--dns-upstream` | 空 | いいえ | カンマ区切りの上流 DNS リゾルバー。指定時はコントロールプレーンの `dns_resolvers` を上書き |
| `--exit-egress-iface` | 空 | いいえ | Exit Node が NAT/転送に使用する上位（WAN）インターフェース名。空の場合は IPv4 デフォルトルートから `wgIface` を除いて自動検出 |
| `--state-dir` | `/var/lib/managed-vpn` | いいえ | 秘密鍵・ノードトークン・状態を保存するディレクトリ（鍵ファイルは `0600`） |
| `--sync-interval` | `5s` | いいえ | コントロールプレーンへの同期間隔（Go duration） |

内部的に MTU は `1420`（`DefaultMTU`）を使用します。NAT トラバーサル、Hub のレイテンシ計測、リレー動作の詳細は [nat-and-relay.md](nat-and-relay.md) を参照してください。オプトイン方式の DNS リゾルバー（`/etc/resolv.conf` を自動変更しないポリシー、正引き命名規則、上流リゾルバー設定）は [dns.md](dns.md) を参照してください。Exit Node の仕組み（nftables の `inet managed_vpn_exit` テーブル、分割デフォルトルート、`--exit-egress-iface` を含む設定手順）は [exit-node.md](exit-node.md) を参照してください。

### `vpnclient down`

指定した WireGuard リンクを削除します。

| フラグ | 既定値 | 説明 |
| --- | --- | --- |
| `--iface` | `wg0` | 削除する WireGuard インターフェース名 |

（状態ディレクトリのファイルは残るため、次回 `up` 時に同じノード ID・鍵を再利用できます。）

### `vpnclient status`

保存済み状態と WireGuard デバイスの統計を JSON で標準出力に表示します。

| フラグ | 既定値 | 説明 |
| --- | --- | --- |
| `--iface` | `wg0` | 統計を取得するインターフェース名 |
| `--state-dir` | `/var/lib/managed-vpn` | 状態ファイルを読み込むディレクトリ |

出力例:

```json
{
  "interface": "wg0",
  "state": {
    "node_id": "...",
    "mesh_ip": "100.64.1.2",
    "org_cidr": "100.64.1.0/24",
    "dns_domain": "default.mesh",
    "topology_mode": "hub-spoke",
    "is_hub": false,
    "is_exit_node": false
  },
  "topology_mode": "hub-spoke",
  "is_hub": false,
  "is_exit_node": false,
  "exit_node_id": "",
  "role": "spoke",
  "rx_bytes": 12345,
  "tx_bytes": 67890
}
```

（秘密情報である `node_token` は `vpnclient status` の出力からは除外されます。）

`topology_mode` と `is_hub` は保存済み状態から引き継がれ、`hub-spoke` モードでは `role` が `hub` または `spoke` になります。`is_exit_node` と `exit_node_id` も保存済み状態から引き継がれ、そのノードが Exit Node かどうか、および利用中の Exit Node のノード ID を示します。統計取得に失敗した場合は `error` フィールドにエラー文字列が入ります。

## 3. ロールと権限

### 組織ロール（`org_members.role`）

| ロール | 説明・主な権限 |
| --- | --- |
| `owner` | 組織の最上位ロール。メンバーのロール変更、`owner` の追加・削除、`admin` ができる操作すべてを実行可能 |
| `admin` | 組織管理者。事前認証キーの一覧・作成・失効、ノードの一覧・更新（認可・タグ・AllowedIPs・トポロジー関連設定・DNS・Exit Node 設定）・削除、メンバー追加、`owner` 以外のメンバー削除、組織設定の変更（トポロジーモード等）が可能 |
| `member` | 一般メンバー。所属組織の一覧、メンバー一覧、ノード一覧などの参照のみ可能。キー管理やノード変更は不可 |

実装上、`owner` の追加・`owner` のロール変更・`owner` の削除には `owner` 権限（または System Admin）が必要です。メンバー追加（`POST /members`）は `admin` 以上、ロール変更（`PATCH /members/{userId}`）は `owner` のみ、メンバー削除（`DELETE /members/{userId}`）は `admin` 以上（対象が `owner` の場合は `owner` が必要）です。

### System Admin（`users.is_system_admin`）

- すべての組織へのアクセス権（組織ロールのチェックをバイパス）
- 組織の作成（`POST /api/v1/orgs`）と全組織の一覧取得
- OIDC プロバイダーの管理（`/api/v1/admin/oidc/providers`）
- 全組織の監査ログ参照（`GET /api/v1/admin/audit-logs`）

初期セットアップ（`POST /api/v1/setup/init`）で作成される最初のユーザーは System Admin かつ初期組織の `owner` になります。

## 4. REST API リファレンス

すべての API レスポンスは JSON（`Content-Type: application/json`）で、`/api/` 配下は `Cache-Control: no-store` です。エラーは `{"error":"..."}` 形式です。

ブラウザセッションで認証するエンドポイントはセッションクッキー（`__Host-sid` または `sid`）を使います。状態変更（`POST` / `PUT` / `PATCH` / `DELETE`）には `X-Requested-With: managed-vpn` が必須で、`Origin` が送られる場合は `BASE_URL` またはリクエスト `Host` と一致する必要があります。`/api/v1/vpn/*` はノードの Bearer トークンで認証し、CSRF チェック対象外です。

### セットアップ

| メソッド | パス | 認証 | 説明 |
| --- | --- | --- | --- |
| `GET` | `/api/v1/setup/status` | 不要 | `{ "initialized": bool }`。ユーザーが 1 人以上いれば `true` |
| `POST` | `/api/v1/setup/init` | 不要（未初期化時のみ） | 本体 `{ "username", "email", "password", "org_name" }`。System Admin と初期組織を作成しセッションを開始。`201 { "user", "organization" }`。初期化済みなら `409` |

### 認証・セッション

| メソッド | パス | 認証 | 説明 |
| --- | --- | --- | --- |
| `POST` | `/api/v1/auth/login` | 不要 | 本体 `{ "identifier", "password" }`（ユーザー名またはメール）。成功でセッションクッキー設定、`200 { "user" }`。失敗は一律 `401 invalid credentials` |
| `POST` | `/api/v1/auth/logout` | 任意 | セッション失効、クッキー削除、`Clear-Site-Data` 付与。`204` |
| `GET` | `/api/v1/auth/me` | セッション | `{ "user", "organizations": [...], "federated_identities": [...] }` |
| `POST` | `/api/v1/auth/change-password` | セッション | 本体 `{ "current_password", "new_password" }`。現在のパスワード確認、更新、セッションローテーション、他セッション失効。`200 { "ok": true }` |
| `GET` | `/api/v1/auth/sessions` | セッション | 自分の有効セッション一覧。`current: true` で現在のセッションを表示 |
| `DELETE` | `/api/v1/auth/sessions/{sessionId}` | セッション | 自分の指定セッションを失効。`204`（現在のセッションならクッキー削除） |
| `GET` | `/api/v1/auth/oidc/providers` | 不要 | 有効な OIDC プロバイダーの公開一覧（`id`, `name`） |
| `GET` | `/api/v1/auth/oidc/{providerId}/login` | 不要 | OIDC ログインフローを開始し IdP の認可 URL へリダイレクト |
| `GET` | `/api/v1/auth/oidc/{providerId}/link` | セッション | 認証済みユーザーに OIDC ID をリンクするフローを開始 |
| `GET` | `/api/v1/auth/oidc/{providerId}/callback` | フロークッキー | ログイン / リンクのコールバック。成功時 `/` または `/settings/security` へリダイレクト |
| `DELETE` | `/api/v1/auth/oidc/identities/{identityId}` | セッション | リンク済み OIDC ID を解除（パスワードまたは他の ID が必要） |

### 組織・メンバー

| メソッド | パス | 必要権限 | 説明 |
| --- | --- | --- | --- |
| `GET` | `/api/v1/orgs` | セッション | 所属組織の一覧（System Admin は全組織）。`{ "organizations": [...] }` |
| `POST` | `/api/v1/orgs` | System Admin | 本体 `{ "name", "slug", "cidr"?, "dns_domain"? }`。`201` で作成組織。CIDR 未指定時は `100.64.0.0/10` から空き `/24` を自動割当 |
| `PATCH` | `/api/v1/orgs/{orgId}` | 組織 `admin`/`owner` または System Admin | Hub-Spoke 拡張（SPEC Section 6）。本体 `{ "name"?, "topology_mode"? }`。`topology_mode` は `"mesh"` または `"hub-spoke"` |
| `GET` | `/api/v1/orgs/{orgId}/members` | 組織 `member` 以上 | メンバー一覧 `{ "members": [...] }` |
| `POST` | `/api/v1/orgs/{orgId}/members` | 組織 `admin` 以上（`owner` 付与は `owner`） | 本体 `{ "identifier", "role" }`。ユーザー名またはメールで追加。`201` |
| `PATCH` | `/api/v1/orgs/{orgId}/members/{userId}` | 組織 `owner` または System Admin | 本体 `{ "role" }`（`owner`/`admin`/`member`） |
| `DELETE` | `/api/v1/orgs/{orgId}/members/{userId}` | 組織 `admin` 以上（対象 `owner` は `owner`） | メンバー削除。`204` |

### 事前認証キー

| メソッド | パス | 必要権限 | 説明 |
| --- | --- | --- | --- |
| `GET` | `/api/v1/orgs/{orgId}/keys` | 組織 `admin` 以上 | キー一覧 `{ "keys": [...] }`（ハッシュや生キーは含まれない） |
| `POST` | `/api/v1/orgs/{orgId}/keys` | 組織 `admin` 以上 | 本体 `{ "reusable", "ephemeral", "expires_in_hours", "tags" }`。`201 { "key", "raw_key" }`（`raw_key` は一度だけ返る） |
| `DELETE` | `/api/v1/orgs/{orgId}/keys/{keyId}` | 組織 `admin` 以上 | キーを失効。`204` |

### ノード（VPN クライアント）

| メソッド | パス | 必要権限 | 説明 |
| --- | --- | --- | --- |
| `GET` | `/api/v1/orgs/{orgId}/nodes` | 組織 `member` 以上 | ノード一覧 `{ "nodes": [...] }`。各ノードには Schema v3 の `local_endpoints`、`relay_port`、`hub_latencies`、`connection_mode`、`relay_hub_id`、Schema v4 の `dns_enabled`、`dns_resolvers`、`interface_ips`、Schema v5 の `is_exit_node`、`exit_node_id` も含まれる |
| `PATCH` | `/api/v1/orgs/{orgId}/nodes/{nodeId}` | 組織 `admin` 以上 | 本体 `{ "name"?, "authorized"?, "tags"?, "allowed_ips"? }`。Hub-Spoke 拡張で `is_hub`（bool）と `hub_node_id`（文字列、`""` で固定解除）、DNS 拡張で `dns_enabled`（bool）と `dns_resolvers`（`[]string`）、Exit Node 拡張で `is_exit_node`（bool）と `exit_node_id`（文字列、`""` で解除）も受け付ける。返却値は更新後のノード |
| `DELETE` | `/api/v1/orgs/{orgId}/nodes/{nodeId}` | 組織 `admin` 以上 | ノード削除。`204` |

DNS 拡張の入力検証（SPEC Section 8）:

- `dns_resolvers` の各エントリは有効な IP アドレスまたは `ip:port` であること。裸の IP は `net.JoinHostPort(ip, "53")` によりポート `53` に正規化される。
- 不正なエントリが含まれる場合は `400 Bad Request` を返す。
- `dns_enabled` と `dns_resolvers` は部分更新可能。DNS リゾルバーのオプトイン設計、正引き命名規則、利用例は [dns.md](dns.md) を参照。

Hub-Spoke 拡張の入力検証（SPEC Section 6）:

- `hub_node_id` に空文字以外を指定する場合、同一組織に存在する承認済みの Hub ノード（`is_hub = true`）であり、自分自身でないこと。
- Hub ノード自身は `hub_node_id` を持てない。
- `is_hub` を `false` に降格すると、組織内でそのノードを参照している `hub_node_id` はクリアされる。
- ノード更新の応答は更新後のノード（`is_hub` / `hub_node_id` を含む）。VPN register/sync の応答には `topology_mode` と `is_hub` が含まれます（下記参照）。

Exit Node 拡張の入力検証と挙動（SPEC Section 9）:

- `is_exit_node: true` を設定すると、そのノード自身の `exit_node_id` はクリアされる（Exit Node 自身は別の Exit Node を指定できない）。
- 非空の `exit_node_id` は、同一組織に存在する承認済み（`authorized = true`）かつ `is_exit_node = true` のノードである必要がある。自分自身のノード ID、別組織・存在しないノード、Exit Node でないノード、未承認ノードを指定すると `400 Bad Request` を返す。
- `exit_node_id: ""` を送ると Exit Node の利用を解除する。
- Exit Node を降格（`is_exit_node: false`）すると、同じ組織内でその Exit Node を参照していた全ノードの `exit_node_id` がアトミックにクリアされる。
- Exit Node を利用するクライアントのピア計算では、対象 Exit Node が `hub-spoke` モードでも必ずピアに含まれ、その `AllowedIPs` に `0.0.0.0/0` が追加される。Exit Node 自身のピア一覧には、その Exit Node を参照している承認済みノードが含まれる。
- 詳細なデータプレーンと設定手順は [exit-node.md](exit-node.md) を参照。

### System Admin

| メソッド | パス | 説明 |
| --- | --- | --- |
| `GET` | `/api/v1/admin/oidc/providers` | 全 OIDC プロバイダー一覧（クライアントシークレットは返さない） |
| `POST` | `/api/v1/admin/oidc/providers` | OIDC プロバイダー作成。本体 `{ "name", "issuer_url", "client_id", "client_secret", "scopes"?, "allow_jit_provisioning"?, "default_org_id"?, "enabled"? }`。`201` |
| `PATCH` | `/api/v1/admin/oidc/providers/{id}` | OIDC プロバイダー更新（部分更新、`client_secret` は空でなければ更新） |
| `DELETE` | `/api/v1/admin/oidc/providers/{id}` | OIDC プロバイダー削除。`204`（リンク済み ID も削除） |
| `GET` | `/api/v1/admin/audit-logs` | 直近の監査ログ。クエリ `?limit=`（既定 100、最大 1000）。`{ "audit_logs": [...], "logs": [...] }` |

### VPN ノード API（Bearer ノードトークン）

ブラウザセッションではなく、登録時に発行されるノードトークンを `Authorization: Bearer <node_token>` ヘッダーで送信します。CSRF ヘッダーは不要です。

| メソッド | パス | 説明 |
| --- | --- | --- |
| `POST` | `/api/v1/vpn/register` | 事前認証キーでノードを登録。リクエストは `auth_key`、`public_key`、`hostname`、`listen_port`、`endpoint` に加え、`local_endpoints`、`relay_port`、`hub_latencies`、`connection_mode`、`relay_hub_id`、`interface_ips` を任意で受け付ける。`201 { "node_id", "node_token", "mesh_ip", "org_cidr", "dns_domain", "dns_enabled", "dns_resolvers", "dns_records", "topology_mode", "is_hub", "is_exit_node", "exit_node_id", "peers": [...], "stun_servers": [...], "hubs": [...] }` |
| `POST` | `/api/v1/vpn/sync` | `Authorization: Bearer <node_token>`。リクエストは `endpoint`、`listen_port`、`rx_bytes`、`tx_bytes` に加え、`local_endpoints`、`relay_port`、`hub_latencies`、`connection_mode`、`relay_hub_id`、`interface_ips` を任意で受け付ける。`200 { "node_id", "mesh_ip", "org_cidr", "authorized", "topology_mode", "is_hub", "is_exit_node", "exit_node_id", "dns_domain", "dns_enabled", "dns_resolvers", "dns_records", "peers": [...], "stun_servers": [...], "hubs": [...] }` |

NAT トラバーサル / リレー関連フィールド:

| フィールド | 方向 | 型 | 説明 |
| --- | --- | --- | --- |
| `local_endpoints` | リクエスト / `PeerConfig` | `[]string` | LAN 内の候補 `ip:port` 一覧 |
| `relay_port` | リクエスト / `PeerConfig` | `int` | Hub として UDP Probe + Relay サーバーを提供するポート（既定は `listen_port + 1`、0 は無効） |
| `hub_latencies` | リクエスト | `map[string]int64` | Hub ノード ID → 計測した中央値 RTT（ミリ秒） |
| `connection_mode` | リクエスト | `string` | `"direct"` / `"relayed"` / `"hub"`。未指定時は `"direct"`、それ以外の値は `400` |
| `relay_hub_id` | リクエスト | `string` | リレーに使用中の Hub ノード ID（未使用時は空文字） |
| `stun_servers` | レスポンス | `[]string` | 設定されている STUN/Probe エンドポイント一覧（`PUBLIC_STUN_ENDPOINT`、未設定時は `STUN_ADDR`） |
| `hubs` | レスポンス | `[]HubInfo` | 同一組織内の承認済み Hub（自身を除く）一覧。`mesh` モードでも返却される。未承認ノードには空配列 |
| `is_hub` | `PeerConfig` | `bool` | ピアが Hub かどうか |
| `local_endpoints` | `PeerConfig` | `[]string` | ピアの LAN 内候補 `ip:port` 一覧 |

DNS 関連フィールド（SPEC Section 8）:

| フィールド | 方向 | 型 | 説明 |
| --- | --- | --- | --- |
| `interface_ips` | リクエスト（register/sync） / ノード一覧 / `DNSNodeRecord` | `map[string][]string` | ノードが収集した非ループバックインターフェース名 → IP アドレス一覧（例: `{"wg0": ["100.64.1.2"], "eth0": ["192.168.1.20"]}`） |
| `dns_domain` | レスポンス | `string` | 組織の DNS ドメイン（例: `"default.mesh"`） |
| `dns_enabled` | ノード更新リクエスト / レスポンス / ノード一覧 | `bool` | このノードの DNS リゾルバーが有効かどうか（既定 `false`） |
| `dns_resolvers` | ノード更新リクエスト / レスポンス / ノード一覧 | `[]string` | このノードの上流 DNS リゾルバー一覧（`ip:port` 形式） |
| `dns_records` | レスポンス | `[]DNSNodeRecord` | 同一組織内の承認済みノード（自分自身を含む）の正引きレコード。未承認ノードには空配列 `[]` |

Exit Node 関連フィールド（SPEC Section 9）:

| フィールド | 方向 | 型 | 説明 |
| --- | --- | --- | --- |
| `is_exit_node` | ノード更新リクエスト / ノード一覧 / VPN API レスポンス / `PeerConfig` | `bool` | このノードが Exit Node かどうか（既定 `false`）。VPN API レスポンスと `PeerConfig` ではピアの Exit Node フラグも示す |
| `exit_node_id` | ノード更新リクエスト / ノード一覧 / VPN API レスポンス | `string` | このノードがインターネット通信をルーティングする Exit Node のノード ID（未使用時は空文字）。Exit Node 自身では空になる |

- ノード更新リクエストでは `is_exit_node`（`*bool`）と `exit_node_id`（`*string`、`""` で解除）を部分更新できる。
- クライアントが `exit_node_id` を設定している場合、対象 Exit Node のピアの `allowed_ips` に `0.0.0.0/0` が含まれる。クライアントはこれを `0.0.0.0/1` と `128.0.0.0/1` の分割デフォルトルートとして適用する。
- データプレーン（`inet managed_vpn_exit` テーブル、`--exit-egress-iface`）と設定手順の詳細は [exit-node.md](exit-node.md) を参照。

`DNSNodeRecord` の形式:

```json
{
  "node_id": "...",
  "name": "node1",
  "mesh_ip": "100.64.1.2",
  "interface_ips": {
    "wg0": ["100.64.1.2"],
    "eth0": ["192.168.1.20"]
  }
}
```

`HubInfo` の形式:

```json
{
  "node_id": "...",
  "name": "hub-tokyo",
  "public_key": "<base64>",
  "endpoint": "203.0.113.10:51820",
  "relay_port": 51821
}
```

ピア要素（`PeerConfig`）の形式:

```json
{
  "node_id": "...",
  "name": "hostname",
  "public_key": "<base64>",
  "mesh_ip": "100.64.1.3",
  "endpoint": "203.0.113.10:51820",
  "allowed_ips": ["100.64.1.0/24"],
  "persistent_keepalive_sec": 25,
  "local_endpoints": ["192.168.1.20:51820"],
  "relay_port": 0,
  "is_hub": false,
  "is_exit_node": false
}
```

`/api/v1/vpn/sync` でノードが未承認（`authorized = false`）の場合、ピア一覧は空配列 `[]` が返ります。`mesh` モードでは承認済みの他ノードがピアになり、`hub-spoke` モードでは [hub-spoke.md](hub-spoke.md) に記載した Hub/Spoke のピア計算ルールに従います。`hub-spoke` モードで未固定 Spoke のプライマリ Hub は、送信された `hub_latencies` を基に最小レイテンシの Hub が自動選択されます。NAT 越えの動作とリレーの詳細は [nat-and-relay.md](nat-and-relay.md) を、DNS リゾルバーと正引きの詳細は [dns.md](dns.md) を、Exit Node のルールとデータプレーンの詳細は [exit-node.md](exit-node.md) を参照してください。

### 監査ログの主なイベント

`audit_logs` には `event_type`、`actor_user_id`、`ip_address`、`detail`、`created_at` などが記録されます。主なイベント例:

- `setup.init`、`login_success`、`login_failure`、`login_locked`、`logout`、`password_changed`
- `session_revoked`、`oidc_identity_linked`、`oidc_user_provisioned`
- `org_created`、`org_member_added`、`org_member_role_updated`、`org_member_removed`
- `preauth_key_created`、`preauth_key_revoked`
- `org_updated`（トポロジーモード変更を含む）
- `vpn_node_registered`、`node_updated`、`node_deleted`
- `oidc_provider_created`、`oidc_provider_updated`、`oidc_provider_deleted`
