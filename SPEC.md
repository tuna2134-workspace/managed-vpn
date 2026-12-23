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
