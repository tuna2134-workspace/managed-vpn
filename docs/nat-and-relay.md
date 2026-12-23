# NAT トラバーサルとレイテンシ基準の Hub リレー

Managed Mesh VPN は、NAT 配下のノード同士でも直接通信できるよう **UDP ホールパンチング** を試み、直接到達できない場合でも **レイテンシが最小の Hub を中継サーバーとして自動選択** するフォールバックを備えています。このドキュメントでは、その仕組み、関連する設定・API フィールド、必要なファイアウォール設定を説明します。

関連ドキュメント:

- [Hub-Spoke トポロジー](hub-spoke.md)
- [運用・CLI・REST API リファレンス](operations-and-api.md)

## 1. 概要

Managed VPN のノードは、組織内の承認済みノードと WireGuard ピアを構成します。実際のピア通信経路は次の順で決定されます。

1. **ローカル/LAN エンドポイントの収集**: ノード自身の非ループバックインターフェースの IP アドレスを候補として収集します。
2. **反射エンドポイントの検出**: STUN/Probe サーバーに問い合わせ、NAT の外側から見える `ip:port` を取得します。
3. **直接接続 (UDP ホールパンチング)**: 候補エンドポイントに対して WireGuard のハンドシェイクを試みます。
4. **Hub リレーへのフォールバック**: 直接ハンドシェイクが `--direct-timeout` 以内に成功しない場合、レイテンシが最小の承認済み Hub を経由した **Relayed モード** に切り替えます。
5. **直接接続への再試行**: 60 秒ごとに直接ホールパンチングを再試行し、成功すれば Direct モードへ昇格します。

Hub を中継に使う場合も、Hub は暗号化済みの WireGuard データグラムをそのまま転送するだけで、**WireGuard のエンドツーエンド暗号化は維持されます**。Hub がペイロードを復号することはありません。

## 2. MVPN UDP プロトコル

STUN/Probe サーバーと Hub リレーサーバーは、すべて同じ UDP 上の `MVPN` プロトコルを使用します。すべてのパケットは 4 バイトの ASCII マジック `MVPN` と 1 バイトのタイプから始まります。

| タイプ | 名前 | フォーマット | 用途 |
| --- | --- | --- | --- |
| `0x01` | Probe Request | `"MVPN" (4B) \| 0x01 (1B) \| nonce (8B)` | クライアントから STUN/Probe サーバーへ送信し、観測された送信元 `ip:port` を問い合わせる |
| `0x02` | Probe Response | `"MVPN" (4B) \| 0x02 (1B) \| nonce (8B) \| addrLen (1B) \| observedUDPAddr (UTF-8)` | サーバーがクライアントの observed UDP アドレス（例: `203.0.113.5:51820`）を返す |
| `0x03` | Relay Register | `"MVPN" (4B) \| 0x03 (1B) \| senderPubKey (32B)` | クライアントが自身の 32 バイト WireGuard 公開鍵を Hub のリレーサーバーに登録する |
| `0x04` | Relay Forward | `"MVPN" (4B) \| 0x04 (1B) \| peerPubKey (32B) \| wireguardPayload (可変)` | クライアントから Hub へは宛先ピアの公開鍵、Hub から宛先へは送信元ピアの公開鍵に書き換えて転送する |

`Probe Response` の `nonce` はリクエストと同じ 8 バイトを返します。`Relay Forward` の `wireguardPayload` は WireGuard の暗号化済みパケットであり、Hub は内容を解釈せずに転送します。

## 3. NAT トラバーサル（クライアント側）

### 3.1 反射エンドポイントの検出（STUN / MVPN Probe）

`vpnclient up` は、WireGuard を `listen_port` にバインドする前に、設定された STUN/Probe サーバーへ `MVPN` Probe Request を送信します。Probe Request は `listen_port` と同じポートから送信されるため、STUN/Probe サーバーが返す `observedUDPAddr` は NAT 装置が割り当てた外側の `ip:port` になります。

- `--endpoint` を手動で指定していない場合、この観測結果を外部エンドポイント（reflexive endpoint）として利用します。Probe 用の UDP ソケットは `listen_port` を一時的にバインドし、既に使用中の場合は `:0` にフォールバックしてから探索します。
- `--endpoint` が指定されている場合は、その値を優先します。
- STUN/Probe サーバーの一覧は、コントロールプレーンの `STUN_ADDR` / `MANAGED_VPN_STUN_ADDR` と `PUBLIC_STUN_ENDPOINT` / `MANAGED_VPN_PUBLIC_STUN_ENDPOINT` で設定され、`/api/v1/vpn/register` および `/api/v1/vpn/sync` レスポンスの `stun_servers` としてクライアントへ配布されます。`PUBLIC_STUN_ENDPOINT` が設定されている場合はその値が、未設定の場合は `STUN_ADDR` が広告されます。クライアント側では `--stun` フラグで明示的に指定することもできます。
- `STUN_ADDR` が設定されている場合、コントロールプレーンプロセスが UDP の `MVPN` Probe レスポンダーをそのアドレスで起動します。`PUBLIC_STUN_ENDPOINT` は、NAT やロードバランサーの外側からクライアントが到達するための広告用エンドポイントです（例: `vpn.example.com:3478`）。

> 注意: ここでいう STUN は RFC 5389 のフル実装ではなく、`MVPN` Probe Request/Response を用いた軽量な反射アドレス検出です。STUN サーバーを無効（未設定）にしても、LAN 内の直接接続や Hub リレーは利用できます。

### 3.2 LAN ローカルエンドポイント候補

クライアントは `CollectLocalEndpoints(listenPort)` により、稼働中（up）でループバック以外のローカルインターフェースの IPv4 アドレスと `listenPort` を組み合わせた `ip:port` 候補を列挙します。この候補一覧は `local_endpoints` としてコントロールプレーンに送信され、ピア設定（`PeerConfig.local_endpoints`）にも含まれるため、同じ LAN や拠点内にいるノード同士は NAT を経由せず直接接続できます。

### 3.3 UDP ホールパンチング

`internal/vpn/punch.go` のホールパンチング処理は次のように動作します。

- `WGManager.PeerHandshakes(iface)`（`wgctrl.Client.Device(iface)` を利用）で、各ピアの直近の WireGuard ハンドシェイク時刻を取得します。
- 新鮮なハンドシェイクがないピアに対して、`local_endpoints` → 反射エンドポイント（`endpoint`）の順で候補を切り替え、WireGuard カーネルのハンドシェイクをトリガーします。送信元は `listen_port` に固定されます。
- ハンドシェイクが成功すると、その候補エンドポイントが直接経路として使用されます。
- ハンドシェイクは `DirectTimeout`（CLI フラグ `--direct-timeout`、既定 15 秒）以内に成功する必要があります。
- リレー経由に切り替わった後も、60 秒ごとに直接ホールパンチングを再試行し、直接到達可能になれば Direct モードへ戻ります。

NAT の種類によっては UDP ホールパンチングが成功しない場合があります（例: 対称 NAT 同士、UDP を制限するファイアウォール、ポートが固定されない NAT）。その場合は次の Hub リレーが使用されます。

## 4. Hub のレイテンシ計測と選択

### 4.1 全 Hub へのレイテンシ計測

`/api/v1/vpn/register` および `/api/v1/vpn/sync` のレスポンスには `hubs` が含まれます。`hubs` は同じ組織内の承認済み Hub（自身を除く）すべてを表し、各要素は次の情報を持ちます。

```json
{
  "node_id": "...",
  "name": "hub-tokyo",
  "public_key": "<base64>",
  "endpoint": "203.0.113.10:51820",
  "relay_port": 51821
}
```

各ノードはこの一覧を使い、各 Hub の `endpoint` のホストと `relay_port` に対して定期的に Probe を送信します。

- 1 つの Hub につき 3 回の Probe を行い、**中央値の RTT（ミリ秒）** を計測します。
- 計測結果は Hub のノード ID をキーとする `map[hubNodeID]int64`（ミリ秒）として `hub_latencies` に保持され、コントロールプレーンへの register/sync リクエストで送信されます。
- クライアントは計測結果をレイテンシの昇順に並べ、最も近い Hub をリレー先として選択します。

`hubs` はトポロジーモードが `mesh` の場合でも返されるため、Full Mesh 構成でも直接通信に失敗した際に最も近い Hub をリレーとして利用できます。

### 4.2 `hub-spoke` モードでのプライマリ Hub 自動選択

`hub-spoke` モードで Spoke が特定の Hub に固定されていない（`hub_node_id` が空の「Auto (All Hubs)」）場合、コントロールプレーン（`internal/store/vpn.go` の `hubSpokeUnpinnedSpokePeers`）は承認済み Hub を次の順でソートします。

1. `self.HubLatencies[hub.ID]` が計測済み（`> 0`）の Hub を先に並べ、レイテンシが小さい順
2. 未計測の Hub は後ろに並べ、`created_at, id` の順でタイブレーク

この並び順の先頭 Hub が、組織 CIDR（`org.CIDR`）を担当する **プライマリ Hub** になります。これにより、固定されていない Spoke は自動的に最も近い（低レイテンシの）Hub をプライマリ経路として使用します。特定の Hub に固定した Spoke（`hub_node_id != ""`）は、この自動選択の対象外で指定された Hub のみを使用します。

## 5. Hub リレーサーバーと Relayed フォールバック

### 5.1 Hub が自動で起動する UDP Probe + Relay サーバー

ノードが Hub（`is_hub = true`）として承認されると、`vpnclient` デーモンは `--relay-port` で指定した UDP ポート（既定は `--port` すなわち `listen_port` + 1。標準構成では `51821`）で **UDP Probe レスポンダーと Hub リレーサーバー** を自動的に起動します。

- Probe レスポンダーは `0x01` Probe Request に `0x02` Probe Response を返し、クライアントが Hub までの RTT を計測できるようにします。
- リレーサーバーは `0x03` Relay Register でクライアントの WireGuard 公開鍵と送信元 UDP アドレスを登録し、`0x04` Relay Forward を宛先ピアの登録アドレスへ転送します。
- Hub が降格（`is_hub = false`）されると、デーモンはリレーサーバー（および Probe レスポンダー）を停止します。
- 複数 Hub がある場合、各 Hub が自身の `relay_port` でリレーサーバーを提供します。

### 5.2 リレー登録と転送の仕組み

Relayed モードのクライアント（`RelayClient`）は、選択した Hub のリレーサーバーへ自身の WireGuard 公開鍵を `Relay Register` で登録します。リレー対象のピアごとに、クライアントはローカルの `127.0.0.1:<proxyPort>` UDP フォワーダーを作成します。

1. WireGuard はリレー対象ピアの `Endpoint` を `127.0.0.1:<proxyPort>` に設定します。
2. ローカルフォワーダーは WireGuard のデータグラムを Hub の `relay_port` へ `Relay Forward`（`peerPubKey` = 宛先ピアの公開鍵）として送信します。
3. Hub は宛先ピアの登録済み UDP アドレスへパケットを転送する際、`peerPubKey` を送信元ピアの公開鍵に書き換えます。
4. 宛先ピアは送信元ピアの公開鍵で WireGuard パケットを検証します。

Hub は暗号化済みの WireGuard ペイロードを中継するだけで、WireGuard の鍵や通信内容にはアクセスできません。したがって、リレー経由でも **エンドツーエンドの WireGuard 暗号化は維持されます**。

### 5.3 `mesh` モードでのフォールバックと再接続

`mesh` モードでは、ノードはまず直接ピア接続を試みます。

- 各ピアについて直接ハンドシェイクが `DirectTimeout`（既定 15 秒）以内に成功しない場合、`relay_port > 0` の承認済み Hub が 1 台以上あれば、`hub_latencies` が最小の Hub を選択して **Relayed モード** にフォールバックします。
- フォールバック時、クライアントは `connection_mode = "relayed"`、`relay_hub_id = <選択した Hub のノード ID>` をコントロールプレーンへ報告します。
- リレー中も 60 秒ごとに直接ホールパンチングを再試行し、直接ハンドシェイクが成功すれば `connection_mode = "direct"` に戻してリレーを解除します。
- Hub 自身の接続状態は `connection_mode = "hub"` として扱われます。

### 5.4 `connection_mode` と UI 表示

ノードの `connection_mode` は次のいずれかです。

| 値 | 意味 | VPN Clients 画面でのバッジ |
| --- | --- | --- |
| `"direct"` | 直接接続（または直接接続を維持） | 緑の `Direct` |
| `"relayed"` | いずれかの Hub のリレー経由 | 紫の `Relayed`（`relay_hub_id` が組織内の Hub と一致する場合は `Relayed via <Hub 名>`） |
| `"hub"` | ノード自身が Hub としてリレー/Probe を提供 | 青の `Hub Relay`（`is_hub = true` かつ `relay_port > 0` の場合） |

VPN Clients テーブルの Endpoint / Connection 列には、`hub_latencies` に計測値がある場合、最小の（最も近い）Hub レイテンシも `12 ms` のようにモノスペースで表示されます。

## 6. ファイアウォールと必要なポート

最低限、次の UDP ポートを許可してください。

| ポート | プロトコル | 用途 | 必要な場所 |
| --- | --- | --- | --- |
| `3478` | UDP | コントロールプレーンの STUN / MVPN Probe レスポンダー（`STUN_ADDR` を設定した場合のみ） | コントロールプレーンサーバー（クライアントおよび Hub から到達可能に） |
| `51820` | UDP | WireGuard（`vpnclient up --port`、既定 `51820`） | すべてのノード（ピアの直接接続・ホールパンチング用） |
| `51821` | UDP | Hub の UDP Probe + Hub リレーサーバー（`vpnclient up --relay-port`、既定 `listen_port + 1`） | Hub ノード（他ノードから到達可能に） |

補足:

- `--port` や `--relay-port` を変更した場合は、上記の `51820` / `51821` もそれぞれ変更後のポートに読み替えてください。
- `STUN_ADDR` / `PUBLIC_STUN_ENDPOINT` を設定しない場合、UDP `3478` は不要です。その場合も LAN 内接続と Hub リレーは利用できます。
- クライアント側は STUN/Probe（UDP `3478`）、ピアの WireGuard（UDP `51820`）、Hub のリレー（UDP `51821`）へ **外向きの UDP** を送信できる必要があります。ステートフルファイアウォールでは、戻りパケットを許可するだけで通常は動作します。
- Hub は Spoke および他の Hub からの UDP `51820` と UDP `51821` の両方を受け付けられる必要があります。`hub-spoke` モードで Spoke 同士が Hub を経由する場合は、Hub の IP フォワーディングと `FORWARD` チェーンの許可も必要です（[hub-spoke.md](hub-spoke.md) を参照）。
- 対称 NAT や UDP を遮断するネットワークでは直接ホールパンチングが失敗しますが、その場合も Hub の UDP `51821` が到達可能であれば Relayed モードで通信できます。

ufw の設定例:

```bash
# コントロールプレーンサーバー（STUN を有効にする場合）
sudo ufw allow 3478/udp

# すべてのノード: WireGuard
sudo ufw allow 51820/udp

# Hub ノード: UDP Probe + Hub Relay
sudo ufw allow 51821/udp
```

## 7. 関連する設定・API フィールド

### サーバー環境変数

| 変数名（接頭辞なし / `MANAGED_VPN_` 付き） | 既定値 | 説明 |
| --- | --- | --- |
| `STUN_ADDR` / `MANAGED_VPN_STUN_ADDR` | 空 | UDP `MVPN` Probe レスポンダーのリッスンアドレス（例: `:3478`）。空ならレスポンダーを起動しない |
| `PUBLIC_STUN_ENDPOINT` / `MANAGED_VPN_PUBLIC_STUN_ENDPOINT` | 空 | クライアントへ広告する STUN/Probe エンドポイント（例: `vpn.example.com:3478`）。設定すると `stun_servers` に含まれる |

### `vpnclient up` フラグ

| フラグ | 既定値 | 説明 |
| --- | --- | --- |
| `--relay-port` | `--port` + 1（既定 `51821`） | Hub として UDP Probe + Relay サーバーを提供するポート（UDP） |
| `--stun` | 空 | STUN/Probe サーバーを明示的に指定（例: `vpn.example.com:3478`）。未指定時はコントロールプレーンから配布される `stun_servers` を使用 |
| `--direct-timeout` | `15s` | 直接の WireGuard ハンドシェイクを待つ時間。超過すると Hub リレーへフォールバック（Go duration 形式） |

### VPN API の追加フィールド

`POST /api/v1/vpn/register` と `POST /api/v1/vpn/sync` のリクエストは、次のフィールドを追加で受け付けます。

| フィールド | 型 | 説明 |
| --- | --- | --- |
| `local_endpoints` | `[]string` | LAN 内の候補 `ip:port` の一覧 |
| `relay_port` | `int` | このノードが Hub として UDP Probe + Relay を提供するポート（0 は無効） |
| `hub_latencies` | `map[string]int64` | Hub ノード ID → 計測した中央値 RTT（ミリ秒） |
| `connection_mode` | `string` | `"direct"` / `"relayed"` / `"hub"` |
| `relay_hub_id` | `string` | リレーに使用中の Hub ノード ID（未使用時は空文字） |

レスポンスには、Hub-Spoke 拡張の `topology_mode` / `is_hub` に加えて次のフィールドが含まれます。

| フィールド | 型 | 説明 |
| --- | --- | --- |
| `stun_servers` | `[]string` | 設定されている STUN/Probe エンドポイントの一覧 |
| `hubs` | `[]HubInfo` | 同一組織内の承認済み Hub（自身を除く）の一覧 |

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

`PeerConfig` には `local_endpoints`、`relay_port`、`is_hub` が追加されます。データベースの `nodes` テーブルには `local_endpoints`、`relay_port`、`hub_latencies`、`connection_mode`、`relay_hub_id` が保存されます。

## 8. 動作確認とトラブルシューティング

- **VPN Clients 画面**: Endpoint / Connection 列で `Direct` / `Relayed` / `Hub Relay` バッジと、最寄り Hub のレイテンシ（例: `12 ms`）を確認します。Relayed の場合は `relay_hub_id` に対応する Hub 名が表示されます。
- **クライアント上**: `wg show <iface>` で各ピアの `latest handshake` と `endpoint` を確認します。Relayed モードのピアは `127.0.0.1:<proxyPort>` を向きます。
- **Hub 上**: `--relay-port`（既定 `51821`）が UDP でリッスンしていること、`sysctl net.ipv4.ip_forward` が `1` であることを確認します。
- **直接接続できない場合**: `STUN_ADDR` / `PUBLIC_STUN_ENDPOINT` が到達可能か、UDP `51820` / `51821` がファイアウォールで許可されているか、Hub が承認済みで `is_hub = true` かつ `relay_port > 0` になっているかを確認します。
- **レイテンシが表示されない場合**: Hub の `endpoint` と `relay_port` にクライアントから到達でき、UDP Probe レスポンダーが動作しているかを確認します。
