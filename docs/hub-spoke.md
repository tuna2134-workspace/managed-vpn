# Hub-Spoke トポロジー

Managed Mesh VPN の組織は `mesh`（Full Mesh）と `hub-spoke` の 2 つのトポロジーモードを持ちます。このドキュメントでは、Full Mesh のスケーリング上の問題、Hub-Spoke への切り替え方法、Hub の昇格と Spoke の固定、必要な Linux ネットワーク設定を説明します。

NAT 越えの直接接続（UDP ホールパンチング）や Hub リレーへのフォールバック、レイテンシ基準の Hub 自動選択の詳細は [nat-and-relay.md](nat-and-relay.md) を参照してください。

## 1. Full Mesh の O(N²) 問題

既定の `mesh` モードでは、組織内の承認済み（`authorized = true`）ノードは互いに直接 WireGuard ピアを張ります。

- ノード数が `N` のとき、各ノードのピア数は `N - 1`、組織全体のピアセッション数は `N × (N - 1)`（無向エッジで `N(N-1)/2`）で増加します。
- すべてのノードが全他ノードの公開鍵・エンドポイント・AllowedIPs を保持し、ピアごとのハンドシェイクとキープアライブ（`persistent_keepalive_sec = 25`）が発生します。
- 大規模な組織では、制御プレーンの同期レスポンス、各ノードの WireGuard 設定、カーネルのピアテーブル、NAT/ファイアウォールの状態が `O(N²)` で膨らみます。

## 2. Hub-Spoke モードの仕組み

組織の `topology_mode` を `hub-spoke` にすると、ノードは **Hub** または **Spoke** として扱われ、ピア計算は次のようになります（承認済みノードのみが参加）。

- **Hub ノード**
  - 組織内の他の承認済み Hub すべてと接続し、Hub 間バックボーンを形成します。
  - 自分に固定された Spoke（`hub_node_id` が自分の ID）と、どの Hub にも固定されていない（`hub_node_id` が空の）承認済み Spoke に接続します。
  - 別の Hub `H` をピアにするとき、`H` 自身の追加 `AllowedIPs` とメッシュ IP（`/32`）に加え、`H` に固定された Spoke の `AllowedIPs` も集約します（重複は除去）。
  - `vpnclient` は Hub 上で UDP Probe + Hub Relay サーバーを `relay_port`（`--relay-port`、既定は `listen_port + 1`）で自動起動し、直接接続できないノードの中継点になります。
- **Spoke ノード**
  - 特定の Hub に固定されている場合（`hub_node_id != ""`）、その Hub が承認済みかつ Hub である場合に限り、その Hub のみと接続します。Hub 側の AllowedIPs には組織 CIDR と組織内の他ノードの追加 `AllowedIPs` が含まれます。
  - 固定されていない場合（`hub_node_id == ""`）、承認済みの全 Hub に接続します（マルチ Hub 構成）。重複する CIDR を 1 つのインターフェース上で複数ピアに割り当てないよう、計測済みレイテンシ（`hub_latencies`）が最小の Hub がプライマリとなり組織 CIDR を担当し、残りの Hub は自身と固定 Spoke の経路を担当します。未計測の Hub は次点として扱われ、計測済み Hub がない場合は `created_at, id` 順の先頭がプライマリになります。詳細は [nat-and-relay.md](nat-and-relay.md) を参照してください。
- **Hub が 0 台の場合**
  - `hub-spoke` モードで承認済み Hub が 1 台も存在しない場合、Spoke に返されるピア一覧は空 `[]` になります。UI の **VPN Clients** 画面にも、承認済み Hub を昇格するよう警告バナーが表示されます。
- **Hub の降格**
  - Hub を降格（`is_hub = false`）すると、その Hub を参照していた組織内の全ノードの `hub_node_id` がクリア（`NULL`）され、Spoke は自動的に「未固定（全 Hub）」扱いになります。

`O(N²)` の削減イメージ:

- 単一 Hub: Hub のピア数はおよそ `N - 1`、各 Spoke のピア数は `1`。全体のピア数は `O(N)`。
- 複数 Hub（`H` 台）: Hub 同士は `H(H-1)/2` のフルメッシュ、Spoke は 1 台または複数の Hub にのみ接続します。Hub を拠点ごとに配置し Spoke を固定すると、拠点間は Hub バックボーン、拠点内は Hub-Spoke という構成になります。

## 3. 組織を `hub-spoke` に切り替える

組織の `admin` / `owner` または System Admin が切り替えられます。

### UI から

1. 上部バーの組織セレクターで対象組織を選択します。
2. 左メニューの **Machines**（ルートは `/` または `/machines`）を開きます。
3. ページ上部の **Topology** ツールバーに現在のモード（`Full Mesh` または `Hub-Spoke`）が表示されます。
4. **Hub-Spoke** ボタンを押すと `PATCH /api/v1/orgs/{orgId}` が `{ "topology_mode": "hub-spoke" }` で呼び出され、認証コンテキストの組織情報とノード一覧が更新されます。
5. 同様に **Full Mesh** を押すと `mesh` に戻ります。

### API から

```http
PATCH /api/v1/orgs/{orgId}
Content-Type: application/json
X-Requested-With: managed-vpn

{ "topology_mode": "hub-spoke" }
```

`topology_mode` は `"mesh"` または `"hub-spoke"` を受け付けます。ブラウザからの状態変更リクエストには `X-Requested-With: managed-vpn` ヘッダー（および `Origin` が送信される場合はその一致）が必要です。

切り替え後、各ノードは次の同期（既定 5 秒間隔）で新しいトポロジーに基づくピア一覧を受け取り、WireGuard 設定が自動的に再構成されます。

## 4. 任意のノードを Hub に昇格する

ノードの種類は組織ごとに設定します。Hub にできるのは組織内の任意の承認済みノードです。

### UI から

**Machines** テーブルの **Role** 列で、各ノードは `Hub` / `Spoke`（`mesh` モードでは `Peer`）として表示されます。**Actions** 列の **Make Hub** を押すと `is_hub: true`、**Demote Hub** を押すと `is_hub: false` が `PATCH /api/v1/orgs/{orgId}/nodes/{nodeId}` に送信されます。

### API から

```http
PATCH /api/v1/orgs/{orgId}/nodes/{nodeId}
Content-Type: application/json
X-Requested-With: managed-vpn

{ "is_hub": true }
```

制約:

- 非 Hub ノードの `hub_node_id` は、同じ組織の承認済み Hub ノードの ID である必要があります。
- 自分自身を `hub_node_id` に指定することはできません。
- Hub ノード自体は `hub_node_id` を持てません（Hub を指定した場合は拒否されるか、Hub 昇格時に意味を持ちません）。
- 存在しないノード、他組織のノード、承認されていないノード、Hub でないノードを `hub_node_id` に指定するとエラーになります。

## 5. Spoke を特定の Hub に固定する / 複数 Hub バックボーン

`hub-spoke` モードの **Role** 列では、非 Hub ノードにコンパクトなセレクトボックスが表示されます。

- **Auto (All Hubs)**（値 `""`、`hub_node_id` を送信）: その Spoke は承認済みの全 Hub に接続します。Hub が 1 台ならその Hub に接続し、複数台なら全 Hub を利用します。プライマリ Hub（組織 CIDR の経路を担当）は、クライアントが計測した `hub_latencies` を基に最も低レイテンシの Hub が自動選択されます。未計測の Hub は計測済み Hub の後ろに回され、同条件では `created_at, id` 順で選ばれます。
- **特定の Hub 名**: その Spoke は指定した Hub のみをピアにします。拠点ごとに Hub を置く場合や、特定の Hub をプライマリにしたい場合に利用します。

API では次のように指定します。

```http
PATCH /api/v1/orgs/{orgId}/nodes/{nodeId}
Content-Type: application/json
X-Requested-With: managed-vpn

{ "hub_node_id": "<hub-node-id>" }
```

固定を解除して自動（全 Hub）に戻すには空文字を送ります。

```json
{ "hub_node_id": "" }
```

複数 Hub を運用する場合の設計指針:

- Hub 間は自動でフルメッシュのバックボーンを形成するため、Hub 同士は相互に到達可能である必要があります。
- Hub を昇格したノードは、Spoke からの接続を受け入れ、Spoke 間のパケットを転送するルーターとして動作します。Hub には安定した IP/ホスト名と十分な帯域・CPU を用意してください。
- 拠点ごとに Hub を配置する場合は、各拠点の Spoke をその拠点の Hub に固定すると、拠点内トラフィックがローカル Hub で完結し、拠点間は Hub バックボーンを通ります。
- Hub を冗長化したい場合は、Spoke を `Auto (All Hubs)` にして複数 Hub に接続するか、固定先を計画的に切り替えてください。固定 Spoke は指定 Hub がダウンするとその Hub 経由の経路が失われます。

## 6. Linux の IP フォワーディングとファイアウォール / NAT

Spoke 同士が Hub を経由して通信するには、Hub がパケットを転送する必要があります。

### IP フォワーディング

- `vpnclient` は、同期レスポンス（または登録レスポンス）で自身が Hub（`is_hub: true`）と通知された場合、Linux 上で `/proc/sys/net/ipv4/ip_forward` に `1` を書き込みます（`LinkManager.EnableIPForwarding()`）。
- コンテナや読み取り専用の `/proc/sys` 環境では書き込みに失敗しますが、デーモンは警告ログを出して継続します。その場合はホスト側で明示的に有効化してください。

```bash
# 一時的に有効化
sudo sysctl -w net.ipv4.ip_forward=1

# 永続化（例: /etc/sysctl.d/99-managed-vpn.conf）
echo 'net.ipv4.ip_forward = 1' | sudo tee /etc/sysctl.d/99-managed-vpn.conf
sudo sysctl --system
```

Hub として動作させるには、この設定を必ず `1` にしてください。設定を忘れると、Hub 自身への通信はできても Spoke 間の転送が失敗します。

### ファイアウォール / NAT

- **Hub 側**
  - WireGuard の UDP リッスンポート（既定 `51820`、`--port`）を外部（Spoke および他 Hub）から許可します。
  - UDP Probe + Hub Relay サーバーのポート（`--relay-port`、既定 `51821` = `listen_port + 1`）を外部（Spoke および他 Hub）から許可します。直接接続できないノードはこのポート経由で Hub にリレーされます。詳細は [nat-and-relay.md](nat-and-relay.md) を参照してください。
  - フォワーディングを許可します（例: `FORWARD` チェーンで `wg0` の出入りを許可、または `ufw route allow in on wg0 out on wg0` など）。
  - 組織 CIDR（例: `100.64.1.0/24`）および追加の `AllowedIPs` のトラフィックを許可します。
  - マスカレード（NAT）は、Spoke から Hub の通常ネットワーク（インターネットや社内 LAN）へ出たい場合にのみ必要です。Spoke 同士をメッシュ IP のまま到達させたいだけなら NAT は不要です。NAT する場合は `AllowedIPs` と戻り経路（SNAT/MASQUERADE の対象インターフェース）に注意してください。たとえば:

    ```bash
    sudo iptables -t nat -A POSTROUTING -s 100.64.1.0/24 -o eth0 -j MASQUERADE
    sudo iptables -A FORWARD -i wg0 -o wg0 -j ACCEPT
    sudo iptables -A FORWARD -i wg0 -o eth0 -j ACCEPT
    sudo iptables -A FORWARD -i eth0 -o wg0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    ```

    （インターフェース名 `wg0` / `eth0` や CIDR は環境に合わせて変更してください。永続化には `iptables-save` や `nftables` 設定を利用してください。）

- **Spoke 側**
  - WireGuard の UDP ポート（既定 `51820`）をピア（Hub や他 Spoke）から許可します。
  - STUN/Probe（UDP `3478`、コントロールプレーンで有効な場合）、ピアの WireGuard（UDP `51820`）、Hub のリレー（UDP `51821`）への外向き UDP を許可します。Hub の NAT/ファイアウォールで `51821` が到達可能であれば、直接ホールパンチングに失敗してもリレー経由で接続できます。
  - `AllowedIPs` に含まれる組織 CIDR / 追加 CIDR へのルーティングは `vpnclient` が netlink で自動設定しますが、ホストの `FORWARD` / `INPUT` ポリシーで `wg0` の通信が拒否されていないか確認してください。

- **コントロールプレーン側（STUN を有効にする場合）**
  - `STUN_ADDR`（例: `:3478`）を設定した場合、UDP `3478` をクライアントおよび Hub から許可します。`PUBLIC_STUN_ENDPOINT`（例: `vpn.example.com:3478`）を外部から到達可能なアドレスに設定すると、クライアントが反射エンドポイントを検出できます。

- **追加ルート（`allowed_ips`）を Hub 経由で広告する場合**
  - ノードの `allowed_ips` に追加 CIDR を設定すると、Hub 側のピア計算でその経路が集約されます。Hub から先のネットワークへの戻り経路（Hub 上で Spoke のメッシュ IP または CIDR 宛てのルート）が必要になることがあります。

## 7. 動作確認

- **VPN Clients** 画面で、`hub-spoke` モード時に `Role` 列が `Hub` / `Spoke` と表示され、承認済み Hub が 1 台以上あること（警告バナーが消えていること）。
- Spoke の Role 列のセレクトが `Auto (All Hubs)` または目的の Hub になっていること。
- Endpoint / Connection 列で各ノードの接続状態（`Direct` / `Relayed` / `Hub Relay`）と最寄り Hub のレイテンシが確認できること。未固定 Spoke では最小レイテンシの Hub がプライマリになっていること。
- Hub 上で `sysctl net.ipv4.ip_forward` が `1` であること。
- Hub 上で `wg show` を実行し、Spoke からのハンドシェイクが確立していること。
- Hub 上で UDP `51821`（`--relay-port`）がリッスンしていること。
- Spoke から別の Spoke のメッシュ IP へ `ping` し、Hub 経由で疎通すること。
- モードを `mesh` に戻すと、全承認済みノードが再び直接ピアになること。
