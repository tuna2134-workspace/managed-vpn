# オプトイン方式のクライアント DNS リゾルバーとインターフェース別正引き

Managed Mesh VPN は、各クライアント上で**明示的に有効化した場合のみ**動作するローカル DNS リゾルバーを備えています。組織内の承認済みノードを `<node>.<dns_domain>` や `<ifname>.<node>.<dns_domain>` の形式で正引き（A / AAAA）でき、管理ゾーン外のクエリはクライアントごとに設定した上流 DNS リゾルバーへ UDP で転送します。

関連ドキュメント:

- [Hub-Spoke トポロジー](hub-spoke.md)
- [NAT トラバーサルとレイテンシ基準の Hub リレー](nat-and-relay.md)
- [運用・CLI・REST API リファレンス](operations-and-api.md)

## 1. オプトイン設計

DNS リゾルバーは既定で無効（`dns_enabled = false`）です。以下のいずれかで明示的に有効化したクライアントでのみ起動します。

- Web UI の **VPN Clients** 画面で対象ノードの **DNS** ボタンを開き、**Enable DNS Resolver** を有効にして保存する
- REST API の `PATCH /api/v1/orgs/{orgId}/nodes/{nodeId}` に `{ "dns_enabled": true }` を送信する
- `vpnclient up` に `--dns` フラグを付けて起動する

コントロールプレーンの `dns_enabled` とクライアントの `--dns` は、どちらかが有効であればそのクライアントのローカル DNS リゾルバーを有効にします。明示的に有効化しない限り、クライアントは DNS リゾルバーを起動せず、待ち受けポートも開きません。

## 2. 明示的なポリシー: `/etc/resolv.conf` は自動変更しない

`vpnclient` は **`/etc/resolv.conf` や `systemd-resolved` の設定を書き換え・置換・変更・削除しません**。DNS リゾルバーを有効にしても、OS やアプリケーションの名前解決設定は一切変更されません。

利用者は次のいずれかの方法で明示的にクエリを送信します。

- リゾルバーのアドレス（既定は `<mesh_ip>:53`）を指定して `dig` / `nslookup` などでクエリする
- 必要であれば、利用者自身の判断で OS のリゾルバー設定（`resolvectl` や `/etc/resolv.conf`）を手動で変更する（後述の任意設定例を参照）

## 3. 正引き（Forward Lookup）の命名規則

### 3.1 収集するインターフェース情報

各クライアントは稼働中の非ループバックネットワークインターフェースとその IP アドレスを収集し、`interface_ips: map[ifname][]ip`（例: `{"wg0": ["100.64.1.2"], "eth0": ["192.168.1.20"]}`）としてコントロールプレーンへ報告します。`wg0` に限らず、物理・仮想 NIC（`eth0`、`enp0s3` など）も含まれます。

### 3.2 解決可能な名前

同一組織内の承認済みノード（自分自身を含む）に対する正引きレコードは、`/api/v1/vpn/register` および `/api/v1/vpn/sync` のレスポンスに含まれる `dns_records`（`{ "node_id", "name", "mesh_ip", "interface_ips" }` の配列）を基に生成されます。未承認ノードには `dns_records` は空配列 `[]` として返ります。

| 種別 | 名前（FQDN 形式） | 短縮名 | 返却値 |
| --- | --- | --- | --- |
| ノードの Mesh IP | `<sanitized-node-name>.<dns_domain>.` | `<sanitized-node-name>.` | `A` / `AAAA` = `mesh_ip` |
| インターフェース IP | `<sanitized-ifname>.<sanitized-node-name>.<dns_domain>.` | `<sanitized-ifname>.<sanitized-node-name>.` | `A` / `AAAA` = そのインターフェースの IP アドレス群 |

- `dns_domain` は組織の DNS ドメインです（例: `default.mesh`）。
- インターフェースに複数の IP アドレスがある場合は、それぞれに対応するレコードが返されます。
- 名前は小文字 ASCII に正規化されます。ラベルのサニタイズ規則は次のとおりです。
  - 小文字化した ASCII の `[a-z0-9-]` 以外の文字（連続する非対象文字を含む）はそれぞれ `-` に置換
  - 先頭・末尾の `-` を除去
  - 最大 63 文字（ラベル長）
- 権限のないノードや未承認ノードの情報は、他ノードの `dns_records` に含まれません。

例: ノード名が `node1`、`dns_domain` が `default.mesh`、`mesh_ip` が `100.64.1.2`、`interface_ips` に `wg0: ["100.64.1.2"]` と `eth0: ["192.168.1.20"]` がある場合:

- `node1.default.mesh` / `node1` → `100.64.1.2`
- `eth0.node1.default.mesh` / `eth0.node1` → `192.168.1.20`
- `wg0.node1.default.mesh` / `wg0.node1` → `100.64.1.2`

## 4. クライアントごとの上流 DNS リゾルバー設定

ノードのレコードとして解決できる名前（FQDN・短縮名）はローカルで応答します。解決できない名前のうち組織の `dns_domain` 配下（`<dns_domain>` 自体または `.<dns_domain>` で終わる名前）には `NXDOMAIN` を返します。それ以外のクエリは、そのクライアントに設定された上流リゾルバーへ UDP で順番に転送されます。先頭のリゾルバーに失敗した場合は次のリゾルバーへフェイルオーバーし、すべて失敗した場合は `SERVFAIL` を返します。上流リゾルバーが 1 つも設定されていない場合、管理ゾーン外のクエリには `REFUSED` を返します。

各クライアント（ノード）は独立した上流リゾルバー設定を持てます。

### 4.1 Web UI から設定

**VPN Clients** 画面の対象ノードの **DNS** ボタンを押し、**DNS Settings — <node.name>** ダイアログを開きます。

- **Enable DNS Resolver**: そのクライアントのローカル DNS リゾルバーを有効化するチェックボックス（既定は無効）
- **Upstream DNS Resolvers**: 1 行に 1 つ、またはカンマ区切りで指定（例: `1.1.1.1:53`、`8.8.8.8:53`）
- ダイアログには、そのノードで正引き可能な名前の一覧（`<name>.<dns_domain> -> <mesh_ip>`、`<ifname>.<name>.<dns_domain> -> <ips>` と短縮名）が読み取り専用で表示されます

**Save** を押すと `PATCH /api/v1/orgs/{orgId}/nodes/{nodeId}` が呼ばれ、`dns_enabled` と `dns_resolvers` が保存されます。

### 4.2 REST API から設定

```bash
curl -X PATCH http://localhost:8080/api/v1/orgs/<orgId>/nodes/<nodeId> \
  -H 'Content-Type: application/json' \
  -H 'X-Requested-With: managed-vpn' \
  -H 'Cookie: sid=<session-cookie>' \
  -d '{
    "dns_enabled": true,
    "dns_resolvers": ["1.1.1.1:53", "8.8.8.8:53"]
  }'
```

- `dns_enabled` は `*bool`、`dns_resolvers` は `*[]string` として部分更新できます。
- 各エントリは有効な IP アドレスまたは `ip:port` である必要があります。ポートを省略した IP は `net.JoinHostPort(ip, "53")` によりポート `53` に正規化されます。
- 不正なエントリが含まれる場合は `400 Bad Request` を返します。
- 組織の `admin` / `owner` または System Admin が必要です。

### 4.3 CLI フラグから設定

`vpnclient up` では次のフラグを使用できます。

| フラグ | 既定値 | 説明 |
| --- | --- | --- |
| `--dns` | `false` | このクライアントのローカル DNS リゾルバーを明示的に有効化する |
| `--dns-addr` | 空 | リゾルバーのリッスンアドレス。空かつ DNS 有効時は `net.JoinHostPort(meshIP, "53")`（例: `100.64.1.2:53`）を使用 |
| `--dns-upstream` | 空 | カンマ区切りの上流 DNS リゾルバー。指定時はコントロールプレーンの `dns_resolvers` を上書きする |

例:

```bash
sudo ./vpnclient up \
  --server http://<server-host>:8080 \
  --auth-key <vpk_...> \
  --dns \
  --dns-upstream 1.1.1.1:53,8.8.8.8:53
```

`--dns-addr 127.0.0.1:5353` のように、Mesh IP 以外のローカルアドレス・任意ポートで待ち受けることもできます。

```bash
sudo ./vpnclient up \
  --server http://<server-host>:8080 \
  --auth-key <vpk_...> \
  --dns \
  --dns-addr 127.0.0.1:5353 \
  --dns-upstream 1.1.1.1:53
```

> リゾルバーは UDP で待ち受けます。Mesh IP 経由で他のノードから利用する場合は、必要なファイアウォールで UDP 53 番（または `--dns-addr` で指定したポート）を許可してください。

## 5. 利用例

### 5.1 管理ゾーンの正引き

ノード `node1`（Mesh IP `100.64.1.2`）で DNS リゾルバーを有効化した場合、別のノードから次のように正引きできます。

```bash
# ノードの Mesh IP
dig @100.64.1.2 node1.default.mesh
dig @100.64.1.2 node1

# インターフェース別 IP
dig @100.64.1.2 eth0.node1.default.mesh
dig @100.64.1.2 enp0s3.node1.default.mesh
dig @100.64.1.2 wg0.node1.default.mesh
```

### 5.2 管理ゾーン外のクエリ（上流リゾルバーへの転送）

`--dns-addr 127.0.0.1:5353` で起動したクライアント上で、上流リゾルバー（例: `1.1.1.1:53`）を設定している場合:

```bash
dig @127.0.0.1 -p 5353 example.com
```

管理ゾーン外のため、クエリは設定済みの上流リゾルバーへ UDP で転送されます。

### 5.3 OS のリゾルバー設定を手動で行う場合（任意）

`vpnclient` は自動では何も変更しません。利用者が明示的に設定したい場合のみ、次のような手順を自身で適用できます。

`systemd-resolved` を使う例:

```bash
# wg0 インターフェースに対してローカル DNS を指定（例: 自ノードの Mesh IP）
sudo resolvectl dns wg0 100.64.1.2
# 必要に応じて検索ドメインを限定
sudo resolvectl domain wg0 '~default.mesh'
```

`/etc/resolv.conf` を直接編集する例:

```text
# 例: ローカル DNS リゾルバーを参照する（利用者が手動で適用する場合のみ）
nameserver 100.64.1.2
search default.mesh
```

いずれの場合も、設定の変更・復元は利用者の責任で行ってください。`vpnclient` やコントロールプレーンがこれらのファイルを変更することはありません。
