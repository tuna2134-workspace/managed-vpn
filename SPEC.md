# Managed Mesh VPN Architecture & Specification

## 1. Module & Directory Layout
Go module: `github.com/tuna2134-workspace/managed-vpn`

```
cmd/
  server/main.go          # Control plane HTTP server + embedded/proxied UI
  vpnclient/main.go       # Mesh VPN client CLI/daemon (up, down, status)
internal/
  config/config.go        # Server configuration from env/flags
  store/
    db.go                 # SQLite connection (modernc.org/sqlite), WAL, FK, migrations
    models.go             # Domain structs (User, Session, OIDCProvider, FederatedIdentity, Organization, OrgMember, PreAuthKey, Node, AuditLog)
    users.go              # User & federated identity queries
    sessions.go           # Session CRUD, verifier hash lookup, revocation
    orgs.go               # Organization, membership, CIDR allocation queries
    vpn.go                # PreAuthKey & Node CRUD, Mesh IP allocation, peer list query
    audit.go              # Security audit log queries
  auth/
    password.go           # Argon2id hashing, OWASP password policy (15..128 chars, all chars allowed), dummy hash timing-safe verify
    session.go            # OWASP split session token (<id>.<verifier>), SHA-256 hash storage, idle+absolute timeout, rotation, __Host-sid/sid cookie
    throttle.go           # Per-account login throttling & exponential lockout
    oidc.go               # OIDC discovery, PKCE S256, state+nonce cookie, ID token validation (iss/aud/exp/nonce), (iss,sub) linking
    csrf.go               # CSRF protection (Origin/Referer check + X-CSRF-Token double-submit or custom header)
  api/
    server.go             # Router (net/http Go 1.22+ ServeMux), security headers (Cache-Control: no-store, nosniff, DENY), middleware
    setup.go              # GET /api/v1/setup/status, POST /api/v1/setup/init
    auth_handlers.go      # Login, Logout (Clear-Site-Data), Me, ChangePassword, Sessions list/revoke, OIDC login/callback/link
    org_handlers.go       # Orgs CRUD, Members CRUD, PreAuthKeys CRUD, Nodes list/update/authorize/delete
    admin_handlers.go     # System Admin: OIDC providers CRUD, all orgs, audit logs
    vpn_handlers.go       # POST /api/v1/vpn/register, POST /api/v1/vpn/sync (Bearer node token)
  vpn/
    types.go              # Control plane sync types, LinkManager & WGClient interfaces
    netlink_linux.go      # Real vishvananda/netlink WireGuard link, addr, MTU, route management
    wireguard.go          # Real wgctrl-go device config, key persistence (0600), peer reconciliation, stats
    client.go             # Control plane HTTP client (register, sync)
    daemon.go             # Reconciliation loop, graceful shutdown (link teardown)
web/                      # React + Vite + TanStack Router + Chakra UI v3 frontend
```

## 2. Database Schema (SQLite)
All primary keys are random UUIDv4 strings (`github.com/google/uuid`) — never sequential integers.
All timestamps are RFC3339 UTC strings or Unix seconds (`INTEGER`). Use `INTEGER` (Unix seconds) consistently for timestamps in SQLite for clean comparisons.

Tables:
1. `users`: `id TEXT PK`, `username TEXT UNIQUE NOT NULL`, `email TEXT UNIQUE NOT NULL`, `password_hash TEXT` (nullable for OIDC-only), `is_system_admin INTEGER NOT NULL DEFAULT 0`, `disabled INTEGER NOT NULL DEFAULT 0`, `failed_login_count INTEGER NOT NULL DEFAULT 0`, `locked_until INTEGER NOT NULL DEFAULT 0`, `created_at INTEGER NOT NULL`, `updated_at INTEGER NOT NULL`
2. `sessions`: `id TEXT PK` (random 128-bit base64url), `user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE`, `verifier_hash TEXT NOT NULL` (hex SHA-256 of 256-bit random verifier), `ip_address TEXT NOT NULL`, `user_agent TEXT NOT NULL`, `created_at INTEGER NOT NULL`, `last_seen_at INTEGER NOT NULL`, `expires_at INTEGER NOT NULL` (absolute timeout), `revoked INTEGER NOT NULL DEFAULT 0`
3. `oidc_providers`: `id TEXT PK`, `name TEXT NOT NULL`, `issuer_url TEXT NOT NULL UNIQUE`, `client_id TEXT NOT NULL`, `client_secret TEXT NOT NULL`, `scopes TEXT NOT NULL DEFAULT 'openid profile email'`, `allow_jit_provisioning INTEGER NOT NULL DEFAULT 0`, `default_org_id TEXT REFERENCES organizations(id) ON DELETE SET NULL`, `enabled INTEGER NOT NULL DEFAULT 1`, `created_at INTEGER NOT NULL`
4. `federated_identities`: `id TEXT PK`, `user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE`, `provider_id TEXT NOT NULL REFERENCES oidc_providers(id) ON DELETE CASCADE`, `issuer TEXT NOT NULL`, `subject TEXT NOT NULL`, `email TEXT NOT NULL DEFAULT ''`, `created_at INTEGER NOT NULL`, `UNIQUE(issuer, subject)`
5. `organizations`: `id TEXT PK`, `name TEXT NOT NULL`, `slug TEXT UNIQUE NOT NULL`, `cidr TEXT NOT NULL UNIQUE` (e.g. `100.64.1.0/24`), `dns_domain TEXT NOT NULL`, `created_at INTEGER NOT NULL`
6. `org_members`: `org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE`, `user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE`, `role TEXT NOT NULL` (`owner`, `admin`, `member`), `created_at INTEGER NOT NULL`, `PRIMARY KEY(org_id, user_id)`
7. `pre_auth_keys`: `id TEXT PK`, `org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE`, `created_by TEXT NOT NULL REFERENCES users(id)`, `key_hash TEXT NOT NULL UNIQUE` (SHA-256 hex), `key_prefix TEXT NOT NULL` (first 12 chars for display), `reusable INTEGER NOT NULL DEFAULT 0`, `ephemeral INTEGER NOT NULL DEFAULT 0`, `used_count INTEGER NOT NULL DEFAULT 0`, `tags TEXT NOT NULL DEFAULT '[]'` (JSON array), `expires_at INTEGER NOT NULL`, `revoked INTEGER NOT NULL DEFAULT 0`, `created_at INTEGER NOT NULL`
8. `nodes`: `id TEXT PK`, `org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE`, `user_id TEXT REFERENCES users(id) ON DELETE SET NULL`, `name TEXT NOT NULL`, `hostname TEXT NOT NULL`, `public_key TEXT NOT NULL UNIQUE`, `token_hash TEXT NOT NULL UNIQUE` (SHA-256 hex of node bearer token), `mesh_ip TEXT NOT NULL`, `endpoint TEXT NOT NULL DEFAULT ''`, `listen_port INTEGER NOT NULL DEFAULT 51820`, `allowed_ips TEXT NOT NULL DEFAULT '[]'` (JSON array of extra advertised CIDRs), `tags TEXT NOT NULL DEFAULT '[]'` (JSON array), `authorized INTEGER NOT NULL DEFAULT 1`, `ephemeral INTEGER NOT NULL DEFAULT 0`, `last_seen_at INTEGER NOT NULL DEFAULT 0`, `rx_bytes INTEGER NOT NULL DEFAULT 0`, `tx_bytes INTEGER NOT NULL DEFAULT 0`, `created_at INTEGER NOT NULL`, `UNIQUE(org_id, mesh_ip)`
9. `audit_logs`: `id TEXT PK`, `actor_user_id TEXT`, `session_hash TEXT`, `event_type TEXT NOT NULL`, `ip_address TEXT NOT NULL`, `detail TEXT NOT NULL DEFAULT ''`, `created_at INTEGER NOT NULL`

## 3. OWASP Security Requirements
- **Password Policy**: Min 15 chars, Max 128 chars, allow all characters (unicode/whitespace), no composition rules, no silent truncation. Argon2id (`time=3, memory=64*1024, threads=2, keyLen=32`) + 16-byte random salt. Constant-time comparison. Dummy hash check when user does not exist to mitigate timing attacks.
- **Generic Auth Errors**: Login returns `401 {"error":"invalid credentials"}` for missing user, wrong password, disabled user, or locked account.
- **Account Lockout**: Per-account tracking (`failed_login_count`, `locked_until`), exponential backoff starting at 5 failures (30s, 60s, 120s, 300s, max 15m). Reset on success.
- **Session Management**:
  - Cookie value: `<session_id>.<secret_verifier>`. Server stores `SHA-256(verifier)` only.
  - Cookie name: `__Host-sid` when `SecureCookies=true`, `sid` when `SecureCookies=false` (local dev HTTP).
  - Flags: `HttpOnly`, `SameSite=Lax`, `Path=/`, no `Domain`, `Secure` when enabled.
  - Server-side Idle timeout (30m) and Absolute timeout (8h).
  - Session ID regeneration on login, setup, and password change.
  - Logout revokes session server-side, clears cookie, sends `Cache-Control: no-store` and `Clear-Site-Data: "cache", "cookies", "storage"`.
  - Never accept session ID in URL query params or Authorization header (cookies only for browser sessions).
  - Never log raw session tokens; log `SHA-256(audit_salt + session_id)[:16]` for correlation.
- **CSRF**: State-changing browser API requests (`POST`, `PUT`, `PATCH`, `DELETE` on `/api/v1/*` except `/api/v1/vpn/*` which uses Bearer node tokens) require `X-Requested-With: managed-vpn` header AND matching `Origin` (if present).
- **OIDC**:
  - PKCE S256 + random `state` + random `nonce` stored in signed/HttpOnly short-lived cookie (10 min).
  - Validate `iss`, `aud`, signature (via `go-oidc` verifier), `exp`, and `nonce`.
  - Match users strictly by `(issuer, subject)`. NEVER auto-link by email.
  - Authenticated users can explicitly link an OIDC identity via `/api/v1/auth/oidc/{providerId}/link` after confirming their session.

## 4. API Endpoints Contract
All JSON responses have `Content-Type: application/json` and `Cache-Control: no-store`.
- `GET /api/v1/setup/status` -> `{ "initialized": bool }`
- `POST /api/v1/setup/init` -> body `{ "username", "email", "password", "org_name" }` -> creates system admin + initial org + starts authenticated session -> `201 { "user", "organization" }`
- `POST /api/v1/auth/login` -> body `{ "identifier", "password" }` (username or email) -> sets session cookie -> `200 { "user" }`
- `POST /api/v1/auth/logout` -> revokes session, clears cookie, `Clear-Site-Data` -> `204`
- `GET /api/v1/auth/me` -> `200 { "user", "organizations": [...], "federated_identities": [...] }`
- `POST /api/v1/auth/change-password` -> body `{ "current_password", "new_password" }` -> verifies current password, rotates session, revokes other sessions -> `200`
- `GET /api/v1/auth/sessions` -> lists active sessions for current user (marking `current: true`)
- `DELETE /api/v1/auth/sessions/{sessionId}` -> revokes a specific session belonging to current user
- `GET /api/v1/auth/oidc/providers` -> public list of enabled OIDC providers (`id`, `name`)
- `GET /api/v1/auth/oidc/{providerId}/login` -> redirects to OIDC provider authorization URL
- `GET /api/v1/auth/oidc/{providerId}/link` -> (authenticated) starts OIDC linking flow
- `GET /api/v1/auth/oidc/{providerId}/callback` -> handles login or linking callback, redirects to `/` or `/settings/security`
- `DELETE /api/v1/auth/oidc/identities/{identityId}` -> unlinks an OIDC identity (requires password or another identity)
- `GET /api/v1/orgs` -> lists orgs the user belongs to (or all orgs if system admin)
- `POST /api/v1/orgs` -> creates org (system admin) `{ "name", "slug", "cidr"? }`
- `GET /api/v1/orgs/{orgId}/members` -> lists org members (org member+)
- `POST /api/v1/orgs/{orgId}/members` -> adds member by email/username + role (org admin/owner or system admin)
- `PATCH /api/v1/orgs/{orgId}/members/{userId}` -> updates member role (org owner or system admin)
- `DELETE /api/v1/orgs/{orgId}/members/{userId}` -> removes member (org admin/owner or system admin)
- `GET /api/v1/orgs/{orgId}/keys` -> lists pre-auth keys (org admin/owner or system admin)
- `POST /api/v1/orgs/{orgId}/keys` -> creates pre-auth key `{ "reusable", "ephemeral", "expires_in_hours", "tags" }` -> returns `{ "key", "raw_key" }` (raw_key shown once)
- `DELETE /api/v1/orgs/{orgId}/keys/{keyId}` -> revokes pre-auth key
- `GET /api/v1/orgs/{orgId}/nodes` -> lists VPN nodes in org (org member+)
- `PATCH /api/v1/orgs/{orgId}/nodes/{nodeId}` -> updates node (`name`, `authorized`, `tags`, `allowed_ips`) (org admin/owner or system admin)
- `DELETE /api/v1/orgs/{orgId}/nodes/{nodeId}` -> removes node from org (org admin/owner or system admin)
- `GET /api/v1/admin/oidc/providers` -> (system admin) list all OIDC providers (without secret)
- `POST /api/v1/admin/oidc/providers` -> (system admin) create OIDC provider
- `PATCH /api/v1/admin/oidc/providers/{id}` -> (system admin) update OIDC provider
- `DELETE /api/v1/admin/oidc/providers/{id}` -> (system admin) delete OIDC provider
- `GET /api/v1/admin/audit-logs` -> (system admin) recent audit logs
- `POST /api/v1/vpn/register` -> body `{ "auth_key", "public_key", "hostname", "listen_port", "endpoint" }` -> `201 { "node_id", "node_token", "mesh_ip", "org_cidr", "dns_domain", "peers": [...] }`
- `POST /api/v1/vpn/sync` -> `Authorization: Bearer <node_token>`, body `{ "endpoint", "listen_port", "rx_bytes", "tx_bytes" }` -> `200 { "node_id", "mesh_ip", "org_cidr", "authorized", "peers": [{ "node_id", "name", "public_key", "mesh_ip", "endpoint", "allowed_ips", "persistent_keepalive_sec" }] }`

## 5. UI Design Requirements (web/)
- React 19 + TypeScript + Vite + `@tanstack/react-router` + `@chakra-ui/react` v3 (`@emotion/react`) + `lucide-react`.
- **Minimal Card Rule**: Do NOT wrap tables, lists, forms, or dashboard sections in `Card`. Use a clean flat layout: left sidebar + top bar + page header + Chakra `Table` / `Box` with subtle borders (`borderColor="border.subtle"`) and generous spacing. Reserve `Card` ONLY if needed for the centered `/login` and `/setup` auth container (at most 1 Card in the entire app).
- Prominent **Logout** button in the top bar / sidebar accessible from every authenticated page.
- Organization switcher in the top bar; switching org updates the active org context across `/machines`, `/keys`, `/members`.
- All API fetches use `credentials: 'include'` and `X-Requested-With: managed-vpn` header; NEVER store tokens in `localStorage` or `sessionStorage`.


## 6. Hub-Spoke Topology Extension (Schema v2)
To avoid O(N^2) WireGuard peer sessions in large organizations, any node can be designated as a **Hub** and an organization can switch between `mesh` and `hub-spoke` topology.

### Database Schema v2 Migration
- `organizations`: add `topology_mode TEXT NOT NULL DEFAULT 'mesh'` (`"mesh"` or `"hub-spoke"`).
- `nodes`: add `is_hub INTEGER NOT NULL DEFAULT 0` and `hub_node_id TEXT REFERENCES nodes(id) ON DELETE SET NULL`.

### Peer Computation Rules (`hub-spoke` mode)
When `org.TopologyMode == "hub-spoke"`:
- Only authorized nodes (`authorized = 1`) in the same org participate.
- **If requesting node `self.IsHub == true` (Hub)**:
  - Connects to all other authorized **Hub** nodes in the org (hub-to-hub backbone), PLUS all authorized **Spoke** nodes in the org whose `hub_node_id` is `""` (unpinned) or equals `self.ID`.
  - For another Hub peer `H`: `peer.AllowedIPs` includes `H.AllowedIPs` + `MeshIP/32` and `AllowedIPs` of spokes pinned to `H` (`spoke.HubNodeID == H.ID`), deduplicated.
  - For a Spoke peer `S`: `peer.AllowedIPs` = `S.AllowedIPs` (its `MeshIP/32` is already added by client).
- **If requesting node `self.IsHub == false` (Spoke)**:
  - If `self.HubNodeID != ""`: connects ONLY to that hub (if authorized, `is_hub = 1`, same org). That hub peer's `AllowedIPs` includes `org.CIDR` + all extra `AllowedIPs` of authorized nodes in the org (excluding `self`).
  - If `self.HubNodeID == ""`: connects to all authorized Hubs in the org.
    - To prevent duplicate overlapping CIDRs across multiple WireGuard peers on the same interface:
      - The primary hub (first hub ordered by `created_at, id`) receives `org.CIDR` plus any extra `AllowedIPs` not already assigned to another hub.
      - Secondary hubs receive their own `H.MeshIP/32`, `H.AllowedIPs`, and the `MeshIP/32` + `AllowedIPs` of spokes pinned to them.
      - No exact CIDR string is ever duplicated across two peers in the same response.
- If `org.TopologyMode == "hub-spoke"` and there are 0 authorized hubs in the org, spokes receive an empty peer list `[]`.
- When a node is demoted (`is_hub` set to `false`), clear `hub_node_id = NULL` on all nodes in that org referencing it.

### API Extensions
- `PATCH /api/v1/orgs/{orgId}` (org admin/owner or system admin): body `{ "name"?, "topology_mode"? }` (`"mesh"` | `"hub-spoke"`).
- `PATCH /api/v1/orgs/{orgId}/nodes/{nodeId}`: additionally accepts `is_hub` (`*bool`) and `hub_node_id` (`*string`, empty string clears pin; non-empty must reference an existing authorized/same-org node with `is_hub == true` and not self; a hub node cannot have a `hub_node_id`).
- `POST /api/v1/vpn/register` & `POST /api/v1/vpn/sync` responses include `"topology_mode": string` and `"is_hub": bool`.

### VPN Client Hub Forwarding
- `LinkManager` adds `EnableIPForwarding() error` (Linux implementation writes `"1"` to `/proc/sys/net/ipv4/ip_forward`).
- When `SyncResponse.IsHub` (or `RegisterResponse.IsHub`) is `true`, `Daemon` calls `EnableIPForwarding()` (logging a warning if non-fatal/read-only `/proc`).


## 7. NAT Traversal (UDP Hole Punching) & Latency-Based Hub Relay (Schema v3)

### Wire Protocol (MVPN UDP Protocol — used by STUN/Probe & Hub Relay)
All control/relay UDP packets start with the 4-byte ASCII magic `"MVPN"` followed by a 1-byte type:
- `0x01` **Probe Request**: `"MVPN" (4B) | 0x01 (1B) | nonce (8B)` (13 bytes total)
- `0x02` **Probe Response**: `"MVPN" (4B) | 0x02 (1B) | nonce (8B) | addrLen (1B) | observedUDPAddr (UTF-8 string, e.g. "203.0.113.5:51820")`
- `0x03` **Relay Register**: `"MVPN" (4B) | 0x03 (1B) | senderPubKey (32B)` (37 bytes total)
- `0x04` **Relay Forward**: `"MVPN" (4B) | 0x04 (1B) | peerPubKey (32B) | wireguardPayload (variable)`
  - Client -> Hub: `peerPubKey` is destination peer's 32-byte WireGuard public key.
  - Hub -> Destination: Hub rewrites `peerPubKey` to sender's 32-byte WireGuard public key and forwards `wireguardPayload` to destination's registered UDP address.
  - End-to-end WireGuard encryption is preserved; the Hub only forwards opaque encrypted WireGuard datagrams.

### Database Schema v3 Migration (`internal/store/db.go`)
Add to `nodes`:
- `local_endpoints TEXT NOT NULL DEFAULT '[]'` (JSON array of LAN `ip:port` strings)
- `relay_port INTEGER NOT NULL DEFAULT 0` (UDP port where this node serves Probe + Relay when `is_hub = 1`)
- `hub_latencies TEXT NOT NULL DEFAULT '{}'` (JSON object `map[hubNodeID]int64` in milliseconds)
- `connection_mode TEXT NOT NULL DEFAULT 'direct'` (`"direct"`, `"relayed"`, or `"hub"`)
- `relay_hub_id TEXT NOT NULL DEFAULT ''` (ID of Hub currently used as relay, if any)

### Control Plane Config & API Extensions
- `internal/config/config.go`:
  - `STUNAddr` (`MANAGED_VPN_STUN_ADDR` / `STUN_ADDR`, default `""`, e.g. `":3478"`).
  - `PublicSTUNEndpoint` (`MANAGED_VPN_PUBLIC_STUN_ENDPOINT` / `PUBLIC_STUN_ENDPOINT`, default `""`, e.g. `"vpn.example.com:3478"` — advertised to clients if set).
- `cmd/server/main.go`: if `cfg.STUNAddr != ""`, starts the UDP `MVPN` Probe responder on `cfg.STUNAddr`.
- `POST /api/v1/vpn/register` & `POST /api/v1/vpn/sync`:
  - Request additionally accepts: `local_endpoints []string`, `relay_port int`, `hub_latencies map[string]int64`, `connection_mode string`, `relay_hub_id string`.
  - `PeerConfig` additionally includes: `local_endpoints []string`, `relay_port int`, `is_hub bool`.
  - Response additionally includes:
    - `stun_servers []string` (configured STUN/probe endpoints)
    - `hubs []HubInfo` (`node_id`, `name`, `public_key`, `endpoint`, `relay_port`) — all authorized Hubs in the same organization (excluding self), so every node can measure RTT latency to Hubs and pick the nearest Hub as a relay fallback even in `mesh` mode!
- **Latency-aware Hub Selection (`internal/store/vpn.go`)**:
  - In `hubSpokeUnpinnedSpokePeers`, sort authorized hubs by `self.HubLatencies[hub.ID]` ascending (hubs with a measured latency `> 0` first, lowest RTT first; unmeasured hubs after, tie-broken by `created_at, id`). Thus the nearest (lowest-latency) Hub automatically becomes the primary hub carrying `org.CIDR`!

### VPN Client NAT Traversal & Relay Fallback (`internal/vpn`)
1. **Reflexive Endpoint Discovery (`internal/vpn/nat.go`)**:
   - Before binding WireGuard on `listen_port`, sends `MVPN` Probe Requests from `:listen_port` to configured STUN/probe servers to discover the NAT-mapped external `ip:port` (if `--endpoint` is not manually set).
   - Enumerates non-loopback local interface IPs (`CollectLocalEndpoints(listenPort)`).
2. **Hub Latency Probing (`internal/vpn/nat.go`)**:
   - Periodically probes all authorized Hubs (`hub.Endpoint` host + `hub.RelayPort`, 3 probes per hub, median RTT in ms) and sorts hubs by ascending latency.
3. **UDP Hole Punching (`internal/vpn/punch.go`)**:
   - Extends `WGManager` with `PeerHandshakes(iface string) (map[string]time.Time, error)` via `wgctrl.Client.Device(iface)`.
   - For each peer without a fresh WireGuard handshake, cycles through candidate endpoints (`local_endpoints`, then reflexive `endpoint`) and triggers WireGuard kernel handshakes from `listen_port` by sending a tiny UDP packet to `peer.MeshIP:51820`.
   - If direct handshake does not succeed within `DirectTimeout` (default 15s) and at least one Hub with `relay_port > 0` is available, automatically falls back to **Relayed mode** via the **lowest-latency Hub**.
   - Periodically (every 60s) retries direct hole punching to upgrade back to direct when possible.
4. **Hub Relay Server & Client (`internal/vpn/relay.go`)**:
   - When `is_hub == true`, `Daemon` automatically starts `RelayServer` on `relay_port` (default `listen_port + 1`). When demoted (`is_hub == false`), stops `RelayServer`.
   - `RelayClient` registers the node's WireGuard public key with the nearest Hub's `RelayServer` and creates a local `127.0.0.1:<proxyPort>` UDP forwarder per relayed peer so `wgctrl` simply sets that peer's `Endpoint` to `127.0.0.1:<proxyPort>`!


## 8. Opt-In Per-Client DNS Resolver & Per-Interface Forward Lookup (Schema v4)

### Design Principles
- **Opt-In Only**: A VPN client runs the local DNS resolver ONLY when DNS is explicitly enabled for that client (via per-node `dns_enabled: true` from the control plane OR `--dns` CLI flag on `vpnclient up`). Default is disabled (`false`).
- **Never Edit `/etc/resolv.conf`**: `vpnclient` MUST NEVER write to, modify, replace, or touch `/etc/resolv.conf` or `systemd-resolved` configuration. Users query the resolver address directly (e.g. `dig @<mesh_ip> eth0.node1.default.mesh`) or configure their own OS/application resolver manually.
- **Per-Interface Forward Lookup (正引き)**:
  - Every node collects its active non-loopback network interfaces and their IPs (`interface_ips: map[ifname][]ip`, including `wg0` and physical/virtual NICs like `eth0`, `enp0s3`, etc.) and reports them to the control plane.
  - Authorized nodes in the same organization can be resolved by:
    - `<sanitized-node-name>.<dns_domain>.` (and short `<sanitized-node-name>.`) -> `A`/`AAAA` for `mesh_ip`
    - `<sanitized-ifname>.<sanitized-node-name>.<dns_domain>.` (and short `<sanitized-ifname>.<sanitized-node-name>.`) -> `A`/`AAAA` for that interface's IP(s)
  - Label sanitization: lowercase ASCII `[a-z0-9-]`, non-matching runes replaced with `-`, trimmed of leading/trailing `-`, max 63 chars.
- **Per-Client Upstream DNS Resolvers**:
  - Each client/node can specify its own upstream DNS resolvers (`dns_resolvers: []string`, e.g. `["1.1.1.1:53", "8.8.8.8:53"]`, bare IPs normalized to port `53`) via Control Plane API/UI or CLI `--dns-upstream`.
  - Queries outside the managed zone are forwarded over UDP to that client's configured upstream resolvers in order (with failover). If no upstream resolvers are configured, return `REFUSED`.

### Database Schema v4 Migration (`internal/store/db.go`)
Add to `nodes`:
- `dns_enabled INTEGER NOT NULL DEFAULT 0`
- `dns_resolvers TEXT NOT NULL DEFAULT '[]'` (JSON array of `ip:port` strings)
- `interface_ips TEXT NOT NULL DEFAULT '{}'` (JSON object `map[string][]string`)

### Control Plane API Extensions
- `PATCH /api/v1/orgs/{orgId}/nodes/{nodeId}`: additionally accepts `dns_enabled *bool` and `dns_resolvers *[]string` (each entry validated as a valid IP or `ip:port`; bare IP normalized to `net.JoinHostPort(ip, "53")`; invalid entries return `400 Bad Request`).
- `POST /api/v1/vpn/register` & `POST /api/v1/vpn/sync`:
  - Request additionally accepts `interface_ips map[string][]string`.
  - Response additionally includes:
    - `dns_domain string` (org's DNS domain, e.g. `"default.mesh"`)
    - `dns_enabled bool` (this node's `dns_enabled`)
    - `dns_resolvers []string` (this node's configured upstream DNS resolvers)
    - `dns_records []DNSNodeRecord` (`{ "node_id", "name", "mesh_ip", "interface_ips" }`) for all authorized nodes in the same organization (including self); empty `[]` if requesting node is unauthorized.

### VPN Client Flags & Runtime (`internal/vpn/dns.go`, `cmd/vpnclient/main.go`)
- `vpnclient up` flags:
  - `--dns` (bool, default `false`): explicitly enable local DNS resolver on this client.
  - `--dns-addr` (string, default `""`): listen address for DNS resolver; when empty and DNS is enabled, defaults to `net.JoinHostPort(meshIP, "53")`.
  - `--dns-upstream` (string, default `""`): comma-separated upstream DNS resolvers overriding control-plane `dns_resolvers` if set.
- Uses `golang.org/x/net/dns/dnsmessage` (already in `go.mod`) — zero new external dependencies.


## 9. Exit Node Support (`github.com/google/nftables`, Schema v5)

### Overview
Any authorized node in an organization can be arbitrarily designated as an **Exit Node** (`is_exit_node: true`), and any other non-exit node in the same organization can select an authorized Exit Node (`exit_node_id`) to route its internet traffic through it.

### Database Schema v5 Migration (`internal/store/db.go`)
Add to `nodes`:
- `is_exit_node INTEGER NOT NULL DEFAULT 0`
- `exit_node_id TEXT REFERENCES nodes(id) ON DELETE SET NULL`

### Control Plane Rules (`internal/store/vpn.go`, `internal/api/`)
- `PATCH /api/v1/orgs/{orgId}/nodes/{nodeId}` accepts `is_exit_node *bool` and `exit_node_id *string`:
  - Setting `is_exit_node: true` clears `node.ExitNodeID = ""`.
  - Non-empty `exit_node_id`: rejected with `400` if `node.IsExitNode == true`, if `exit_node_id == node.ID`, or if target node does not exist in the same org / is not `is_exit_node == true` / is not `authorized == true`.
  - Demoting an Exit Node (`is_exit_node: false`) atomically clears `exit_node_id = NULL` on all nodes in the same org referencing it inside `store.UpdateNode`.
- `ListActivePeersForNode(ctx, nodeID)`:
  - If `self.ExitNodeID != ""` and `!self.IsExitNode`: locate authorized target exit node `E` in the same org (`E.IsExitNode == true`). Ensure `E` is present in the returned peers (even in `hub-spoke` mode) and add `"0.0.0.0/0"` to `E.AllowedIPs` (ensuring no other peer has `"0.0.0.0/0"`).
  - If `self.IsExitNode`: ensure any authorized node `S` in the same org with `S.ExitNodeID == self.ID` is also included in `self`'s returned peers (important in `hub-spoke` mode when an Exit Node is not a Hub).
- `POST /api/v1/vpn/register` & `POST /api/v1/vpn/sync`:
  - Response includes `is_exit_node bool` and `exit_node_id string`.
  - `PeerConfig` includes `is_exit_node bool`.

### Linux Exit Node Data Plane (`github.com/google/nftables`, `internal/vpn/nftables_linux.go`)
- `ExitNodeManager` interface in `internal/vpn/types.go`:
  - `EnableExitNode(wgIface, egressIface, orgCIDR string) error`
  - `DisableExitNode() error`
- `NFTablesExitNodeManager` implements `ExitNodeManager` using `github.com/google/nftables` and `github.com/google/nftables/expr`:
  - Uses a dedicated table `inet managed_vpn_exit` so host firewall rules outside this table are never modified.
  - Auto-detects `egressIface` from the IPv4 default route via `netlink` if `egressIface == ""` (skipping `wgIface`).
  - Atomically creates/replaces:
    1. `nat` chain `postrouting` (hook `postrouting`, priority `srcnat`): `ip saddr <orgCIDR> oifname <egressIface> masquerade`.
    2. `filter` chain `forward` (hook `forward`, priority `filter`):
       - `iifname <wgIface> oifname <egressIface> accept`
       - `iifname <egressIface> oifname <wgIface> ct state established,related accept`
  - `DisableExitNode()` deletes `table inet managed_vpn_exit` (ignoring `ENOENT`).
- `Daemon`:
  - When `resp.IsExitNode == true`: enables IP forwarding (`EnableIPForwarding()`) and calls `ExitNode.EnableExitNode(cfg.Interface, cfg.ExitEgressIface, state.OrgCIDR)` (idempotent; only re-applies if params change).
  - When `resp.IsExitNode == false` or on `teardown()`: calls `ExitNode.DisableExitNode()`.
  - Client using an Exit Node: `routesFor` expands `0.0.0.0/0` into `0.0.0.0/1` and `128.0.0.0/1` so the host's existing default gateway is preserved and cleanly restored when leaving Exit Node mode. (`netlink_linux.go` only skips prefix-length-0 routes on stale deletion so `0.0.0.0/1` is properly removed on cleanup.)
- `cmd/vpnclient/main.go`:
  - `vpnclient up`: adds `--exit-egress-iface` (optional WAN interface override, auto-detected if empty).
  - `vpnclient status`: displays `is_exit_node` and `exit_node_id`.
