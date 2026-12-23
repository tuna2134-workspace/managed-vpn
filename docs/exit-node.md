# Exit Node（出口ノード）サポート

Managed Mesh VPN では、組織内の任意の承認済みノードを **Exit Node** として指定し、同じ組織の他のノード（クライアント）のインターネット向け通信（`0.0.0.0/0`）をその Exit Node 経由でルーティングできます。Exit Node は WireGuard インターフェースから受けたトラフィックを NAT（MASQUERADE）して上位ネットワークへ転送します。

関連ドキュメント:

- [Hub-Spoke トポロジー](hub-spoke.md)
- [NAT トラバーサルとレイテンシ基準の Hub リレー](nat-and-relay.md)
- [運用・CLI・REST API リファレンス](operations-and-api.md)

## 1. 概要と制御プレーンのルール

- 組織内の任意の承認済みノードに `is_exit_node: true` を設定すると、そのノードが **Exit Node** になります。
- 同じ組織内の非 Exit Node は `exit_node_id` に承認済み Exit Node のノード ID を設定することで、自身のインターネット向け通信をその Exit Node 経由にできます。
- `exit_node_id` は組織（テナント）をまたいで参照できません。指定できるのは**同じ組織に存在し、承認済み（`authorized = true`）かつ `is_exit_node = true` のノード**のみです。
- 制約（`PATCH /api/v1/orgs/{orgId}/nodes/{nodeId}` で検証）:
  - `is_exit_node: true` を設定すると、そのノード自身の `exit_node_id` はクリアされます（Exit Node 自身が別の Exit Node を指定することはできません）。
  - 非空の `exit_node_id` は、自分自身のノード ID を指定できません。
  - 対象ノードが存在しない、別組織、Exit Node でない、または未承認の場合、`exit_node_id` の指定は `400 Bad Request` で拒否されます。
  - Exit Node を降格（`is_exit_node: false`）すると、`store.UpdateNode` 内でその Exit Node を参照していた同じ組織内の全ノードの `exit_node_id` がアトミックにクリア（`NULL`）されます。
- ピア計算（`ListActivePeersForNode`）:
  - クライアント（自身 `ExitNodeID != ""` かつ `!IsExitNode`）には、対象 Exit Node `E` が `hub-spoke` モードであっても必ずピア一覧に含まれ、`E` の `AllowedIPs` に `0.0.0.0/0` が追加されます。他のピアに `0.0.0.0/0` が重複して付与されることはありません。
  - Exit Node 自身のピア一覧には、その Exit Node を `exit_node_id` に指定している同じ組織の承認済みノードが必ず含まれます（Exit Node が Hub でない `hub-spoke` 構成でも、従属クライアントとのピアが欠落しないようにするため）。
- `POST /api/v1/vpn/register` および `POST /api/v1/vpn/sync` のレスポンスには `is_exit_node`（bool）と `exit_node_id`（string）が含まれ、`PeerConfig` には `is_exit_node`（bool）が含まれます。

## 2. Linux データプレーン（`nftables`）

Exit Node 上では、`github.com/google/nftables` と `github.com/google/nftables/expr` を使って専用の nftables テーブル `inet managed_vpn_exit` を管理します。ホストの既存ファイアウォールテーブル（`inet filter` など）は変更・追加・削除しません。

### 2.1 作成されるテーブルとルール

`NFTablesExitNodeManager.EnableExitNode(wgIface, egressIface, orgCIDR)` は次の内容をアトミックに作成または置換します。

1. `nat` チェーン `postrouting`（フック `postrouting`、優先度 `srcnat`）
   - `ip saddr <orgCIDR> oifname <egressIface> masquerade`
   - 組織 CIDR からの通信を上位インターフェースのアドレスへ MASQUERADE します。
2. `filter` チェーン `forward`（フック `forward`、優先度 `filter`）
   - `iifname <wgIface> oifname <egressIface> accept`
   - `iifname <egressIface> oifname <wgIface> ct state established,related accept`
   - WireGuard 側から上位インターフェースへの転送と、その戻り通信（確立済み・関連コネクション）のみを許可します。

### 2.2 上位インターフェースの自動検出と上書き

- `egressIface` が空の場合、`netlink` で IPv4 のデフォルトルートを参照し、`wgIface` を除いた上位インターフェースを自動検出します。
- 自動検出が環境に合わない場合（複数のルートやポリシールーティングがある場合など）は、`vpnclient up --exit-egress-iface <ifname>` で明示的に指定できます。

### 2.3 IP フォワーディングと自動有効化

- Exit Node として register / sync レスポンスで `is_exit_node: true` を受け取ったデーモンは、`EnableIPForwarding()` を呼び出して `/proc/sys/net/ipv4/ip_forward` に `1` を書き込みます。
- コンテナや読み取り専用の `/proc/sys` 環境では書き込みに失敗しますが、デーモンは警告ログを出して処理を継続します。その場合はホスト側で明示的に `net.ipv4.ip_forward = 1` を設定してください。
- `EnableExitNode` は冪等であり、`wgIface`・`egressIface`・`orgCIDR` のパラメータが変わった場合にのみ再適用されます。

### 2.4 降格・終了時のクリーンアップ

- Exit Node が降格（`is_exit_node: false`）された場合、またはデーモンの `teardown()`（`SIGINT` / `SIGTERM` による終了やリンク削除）時には `DisableExitNode()` が呼ばれます。
- `DisableExitNode()` は `table inet managed_vpn_exit` を削除します。テーブルが既に存在しない場合の `ENOENT` は無視するため、何度呼び出しても安全です。

## 3. クライアント側の分割デフォルトルート

Exit Node を利用するクライアントには、コントロールプレーンから Exit Node ピアの `AllowedIPs` に `0.0.0.0/0` が渡されます。クライアントの `routesFor` はこれをそのまま `0.0.0.0/0` として追加せず、次の 2 本の分割デフォルトルートに展開します。

- `0.0.0.0/1`
- `128.0.0.0/1`

これにより、ホストの既存デフォルトゲートウェイ（物理 NIC 側の `default via ...`）は上書きされずに残ります。WireGuard インターフェース側の `/1` ルートがインターネット向けのほぼ全アドレスをカバーするため、クライアントのインターネット通信は Exit Node 経由になります。Exit Node の指定を解除すると `/1` ルートが削除され、ホストの既存デフォルトルートがそのまま復元されます。

`internal/vpn/netlink_linux.go` は古いルートの削除時にプレフィックス長 `0` のルートのみをスキップするため、`0.0.0.0/1` と `128.0.0.0/1` はクリーンアップ時に正しく削除されます。

## 4. 使い方

Exit Node の設定・割り当てには組織の `admin` / `owner` または System Admin 権限が必要です。

### 4.1 Web UI から設定

1. 上部バーの組織セレクターで対象組織を選択します。
2. 左メニューの **Machines**（VPN Clients、ルートは `/` または `/machines`）を開きます。
3. **Exit Node にする:** 対象ノードの **Actions** 列にある **Make Exit** ボタンを押します。`PATCH /api/v1/orgs/{orgId}/nodes/{nodeId}` に `{ "is_exit_node": true }` が送信され、ノード一覧が更新されます。Role 列にティール色の **Exit Node** バッジが表示されます。
4. **Exit Node を解除する:** 同じノードの **Remove Exit** ボタンを押します（`{ "is_exit_node": false }`）。このノードを参照していた他ノードの `exit_node_id` もクリアされます。
5. **クライアントを Exit Node 経由にする:** 非 Exit Node の Role 列に表示される **Exit: None** / Exit Node 名のセレクトボックスから、組織内の承認済み Exit Node を選択します。`PATCH /api/v1/orgs/{orgId}/nodes/{nodeId}` に `{ "exit_node_id": "<exit-node-id>" }` が送信されます。**Exit: None** を選ぶと `exit_node_id` が空文字でクリアされます。
   - このセレクトボックスは、組織内に承認済み Exit Node が 1 台以上ある場合、またはそのノードに既に `exit_node_id` が設定されている場合に表示されます。
   - Exit Node 自身には表示されません。

### 4.2 REST API から設定

ブラウザセッションで認証する場合は、`X-Requested-With: managed-vpn` ヘッダー（および必要に応じて `Origin`）とセッションクッキーを送信します。

Exit Node に指定する:

```bash
curl -X PATCH http://localhost:8080/api/v1/orgs/<orgId>/nodes/<nodeId> \
  -H 'Content-Type: application/json' \
  -H 'X-Requested-With: managed-vpn' \
  -H 'Cookie: sid=<session-cookie>' \
  -d '{ "is_exit_node": true }'
```

クライアントを Exit Node 経由にする:

```bash
curl -X PATCH http://localhost:8080/api/v1/orgs/<orgId>/nodes/<nodeId> \
  -H 'Content-Type: application/json' \
  -H 'X-Requested-With: managed-vpn' \
  -H 'Cookie: sid=<session-cookie>' \
  -d '{ "exit_node_id": "<exit-node-id>" }'
```

Exit Node の利用を解除する（`exit_node_id` をクリアする）:

```bash
curl -X PATCH http://localhost:8080/api/v1/orgs/<orgId>/nodes/<nodeId> \
  -H 'Content-Type: application/json' \
  -H 'X-Requested-With: managed-vpn' \
  -H 'Cookie: sid=<session-cookie>' \
  -d '{ "exit_node_id": "" }'
```

Exit Node を降格する:

```bash
curl -X PATCH http://localhost:8080/api/v1/orgs/<orgId>/nodes/<nodeId> \
  -H 'Content-Type: application/json' \
  -H 'X-Requested-With: managed-vpn' \
  -H 'Cookie: sid=<session-cookie>' \
  -d '{ "is_exit_node": false }'
```

設定変更は各ノードの次回の同期（既定 5 秒間隔）で反映されます。

### 4.3 CLI フラグ

Exit Node 側で上位インターフェースを自動検出に任せず明示したい場合は、`vpnclient up` に `--exit-egress-iface` を指定します。

```bash
sudo ./vpnclient up \
  --server http://<server-host>:8080 \
  --auth-key <vpk_...> \
  --exit-egress-iface eth0
```

| フラグ | 既定値 | 説明 |
| --- | --- | --- |
| `--exit-egress-iface` | 空 | Exit Node が NAT/転送に使用する上位（WAN）インターフェース名。空の場合は IPv4 デフォルトルートから `wgIface` を除いて自動検出 |

- Exit Node としての有効化・無効化はコントロールプレーンの `is_exit_node` によって決まります。CLI フラグは上位インターフェースの選択にのみ使用します。
- `vpnclient status` の JSON 出力には `is_exit_node` と `exit_node_id` が表示され、現在の Exit Node ロールと参照先を確認できます。

## 5. 動作確認

### 5.1 Exit Node 上

Exit Node として同期が完了すると、専用の nftables テーブルが作成されます。

```bash
sudo nft list table inet managed_vpn_exit
```

`nat` チェーンの `postrouting` に MASQUERADE、`filter` チェーンの `forward` に WireGuard 側からの転送許可と戻り通信の `ct state established,related accept` が表示されれば正常です。ホストの他のファイアウォールテーブルは変更されていません。

IP フォワーディングが有効になっていることも確認します。

```bash
sysctl net.ipv4.ip_forward
# net.ipv4.ip_forward = 1
```

Exit Node を降格するか `vpnclient` を停止した後は、テーブルが削除されていることを確認できます。

```bash
sudo nft list table inet managed_vpn_exit
# Error: Could not process rule: No such file or directory
```

### 5.2 Exit Node を利用するクライアント上

ルーティングテーブルを確認します。

```bash
ip route
```

WireGuard インターフェース（例: `wg0`）に `0.0.0.0/1` と `128.0.0.0/1` のルートがあり、物理インターフェース側の `default via ...` が残っていることを確認します。Exit Node の指定を解除すると `/1` ルートが消え、元のデフォルトルートに戻ります。

実際のインターネット向け通信が Exit Node の公開 IP を経由していることを確認します。

```bash
curl ifconfig.me
```

Exit Node の公開 IP が返れば、クライアントのインターネット通信が Exit Node を経由しています。
