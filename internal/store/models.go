package store

// User is an account in the control plane.
type User struct {
	ID               string `json:"id"`
	Username         string `json:"username"`
	Email            string `json:"email"`
	PasswordHash     string `json:"-"`
	IsSystemAdmin    bool   `json:"is_system_admin"`
	Disabled         bool   `json:"disabled"`
	FailedLoginCount int    `json:"failed_login_count"`
	LockedUntil      int64  `json:"locked_until"`
	CreatedAt        int64  `json:"created_at"`
	UpdatedAt        int64  `json:"updated_at"`
}

// Session is a server-side browser session. VerifierHash is never exposed.
type Session struct {
	ID           string `json:"id"`
	UserID       string `json:"user_id"`
	VerifierHash string `json:"-"`
	IPAddress    string `json:"ip_address"`
	UserAgent    string `json:"user_agent"`
	CreatedAt    int64  `json:"created_at"`
	LastSeenAt   int64  `json:"last_seen_at"`
	ExpiresAt    int64  `json:"expires_at"`
	Revoked      bool   `json:"revoked"`
}

// OIDCProvider is an external OpenID Connect identity provider.
type OIDCProvider struct {
	ID                   string `json:"id"`
	Name                 string `json:"name"`
	IssuerURL            string `json:"issuer_url"`
	ClientID             string `json:"client_id"`
	ClientSecret         string `json:"-"`
	Scopes               string `json:"scopes"`
	AllowJITProvisioning bool   `json:"allow_jit_provisioning"`
	DefaultOrgID         string `json:"default_org_id,omitempty"`
	Enabled              bool   `json:"enabled"`
	CreatedAt            int64  `json:"created_at"`
}

// FederatedIdentity links a user to an (issuer, subject) pair.
type FederatedIdentity struct {
	ID         string `json:"id"`
	UserID     string `json:"user_id"`
	ProviderID string `json:"provider_id"`
	Issuer     string `json:"issuer"`
	Subject    string `json:"subject"`
	Email      string `json:"email"`
	CreatedAt  int64  `json:"created_at"`
}

// Organization is a tenant with its own mesh CIDR.
type Organization struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Slug         string `json:"slug"`
	CIDR         string `json:"cidr"`
	DNSDomain    string `json:"dns_domain"`
	TopologyMode string `json:"topology_mode"`
	CreatedAt    int64  `json:"created_at"`
}

// OrgMember is a user's membership in an organization.
type OrgMember struct {
	OrgID     string `json:"org_id"`
	UserID    string `json:"user_id"`
	Role      string `json:"role"`
	CreatedAt int64  `json:"created_at"`
	Username  string `json:"username,omitempty"`
	Email     string `json:"email,omitempty"`
}

// PreAuthKey is a one-time or reusable enrollment key for VPN nodes.
type PreAuthKey struct {
	ID        string   `json:"id"`
	OrgID     string   `json:"org_id"`
	CreatedBy string   `json:"created_by"`
	KeyHash   string   `json:"-"`
	KeyPrefix string   `json:"key_prefix"`
	Reusable  bool     `json:"reusable"`
	Ephemeral bool     `json:"ephemeral"`
	UsedCount int      `json:"used_count"`
	Tags      []string `json:"tags"`
	ExpiresAt int64    `json:"expires_at"`
	Revoked   bool     `json:"revoked"`
	CreatedAt int64    `json:"created_at"`
}

// Node is a WireGuard mesh node registered in an organization.
type Node struct {
	ID             string              `json:"id"`
	OrgID          string              `json:"org_id"`
	UserID         string              `json:"user_id,omitempty"`
	Name           string              `json:"name"`
	Hostname       string              `json:"hostname"`
	PublicKey      string              `json:"public_key"`
	TokenHash      string              `json:"-"`
	MeshIP         string              `json:"mesh_ip"`
	Endpoint       string              `json:"endpoint"`
	ListenPort     int                 `json:"listen_port"`
	AllowedIPs     []string            `json:"allowed_ips"`
	Tags           []string            `json:"tags"`
	IsHub          bool                `json:"is_hub"`
	HubNodeID      string              `json:"hub_node_id"`
	LocalEndpoints []string            `json:"local_endpoints"`
	RelayPort      int                 `json:"relay_port"`
	HubLatencies   map[string]int64    `json:"hub_latencies"`
	ConnectionMode string              `json:"connection_mode"`
	RelayHubID     string              `json:"relay_hub_id"`
	DNSEnabled     bool                `json:"dns_enabled"`
	DNSResolvers   []string            `json:"dns_resolvers"`
	InterfaceIPs   map[string][]string `json:"interface_ips"`
	IsExitNode     bool                `json:"is_exit_node"`
	ExitNodeID     string              `json:"exit_node_id"`
	Authorized     bool                `json:"authorized"`
	Ephemeral      bool                `json:"ephemeral"`
	LastSeenAt     int64               `json:"last_seen_at"`
	RxBytes        int64               `json:"rx_bytes"`
	TxBytes        int64               `json:"tx_bytes"`
	CreatedAt      int64               `json:"created_at"`
}

// AuditLog is a security-relevant event.
type AuditLog struct {
	ID          string `json:"id"`
	ActorUserID string `json:"actor_user_id,omitempty"`
	SessionHash string `json:"session_hash,omitempty"`
	EventType   string `json:"event_type"`
	IPAddress   string `json:"ip_address"`
	Detail      string `json:"detail"`
	CreatedAt   int64  `json:"created_at"`
}
