package vpn

import (
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// HubInfo describes an authorized Hub node in the same organization.
type HubInfo struct {
	NodeID    string `json:"node_id"`
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
	Endpoint  string `json:"endpoint"`
	RelayPort int    `json:"relay_port"`
}

// DNSNodeRecord describes a node resolvable by the per-client DNS resolver.
type DNSNodeRecord struct {
	NodeID       string              `json:"node_id"`
	Name         string              `json:"name"`
	MeshIP       string              `json:"mesh_ip"`
	InterfaceIPs map[string][]string `json:"interface_ips"`
}

// RegisterRequest is the request body for POST /api/v1/vpn/register.
type RegisterRequest struct {
	AuthKey        string              `json:"auth_key"`
	PublicKey      string              `json:"public_key"`
	Hostname       string              `json:"hostname"`
	ListenPort     int                 `json:"listen_port"`
	Endpoint       string              `json:"endpoint"`
	LocalEndpoints []string            `json:"local_endpoints"`
	InterfaceIPs   map[string][]string `json:"interface_ips,omitempty"`
	RelayPort      int                 `json:"relay_port"`
	HubLatencies   map[string]int64    `json:"hub_latencies"`
	ConnectionMode string              `json:"connection_mode"`
	RelayHubID     string              `json:"relay_hub_id"`
}

// RegisterResponse is the response body from POST /api/v1/vpn/register.
type RegisterResponse struct {
	NodeID       string          `json:"node_id"`
	NodeToken    string          `json:"node_token"`
	MeshIP       string          `json:"mesh_ip"`
	OrgCIDR      string          `json:"org_cidr"`
	DNSDomain    string          `json:"dns_domain"`
	DNSEnabled   bool            `json:"dns_enabled"`
	DNSResolvers []string        `json:"dns_resolvers"`
	DNSRecords   []DNSNodeRecord `json:"dns_records"`
	TopologyMode string          `json:"topology_mode"`
	IsHub        bool            `json:"is_hub"`
	IsExitNode   bool            `json:"is_exit_node"`
	ExitNodeID   string          `json:"exit_node_id"`
	Peers        []PeerConfig    `json:"peers"`
	STUNServers  []string        `json:"stun_servers"`
	Hubs         []HubInfo       `json:"hubs"`
}

// SyncRequest is the request body for POST /api/v1/vpn/sync.
type SyncRequest struct {
	Endpoint       string              `json:"endpoint"`
	ListenPort     int                 `json:"listen_port"`
	RxBytes        int64               `json:"rx_bytes"`
	TxBytes        int64               `json:"tx_bytes"`
	LocalEndpoints []string            `json:"local_endpoints"`
	InterfaceIPs   map[string][]string `json:"interface_ips,omitempty"`
	RelayPort      int                 `json:"relay_port"`
	HubLatencies   map[string]int64    `json:"hub_latencies"`
	ConnectionMode string              `json:"connection_mode"`
	RelayHubID     string              `json:"relay_hub_id"`
}

// SyncResponse is the response body from POST /api/v1/vpn/sync.
type SyncResponse struct {
	NodeID       string          `json:"node_id"`
	MeshIP       string          `json:"mesh_ip"`
	OrgCIDR      string          `json:"org_cidr"`
	Authorized   bool            `json:"authorized"`
	DNSDomain    string          `json:"dns_domain"`
	DNSEnabled   bool            `json:"dns_enabled"`
	DNSResolvers []string        `json:"dns_resolvers"`
	DNSRecords   []DNSNodeRecord `json:"dns_records"`
	TopologyMode string          `json:"topology_mode"`
	IsHub        bool            `json:"is_hub"`
	IsExitNode   bool            `json:"is_exit_node"`
	ExitNodeID   string          `json:"exit_node_id"`
	Peers        []PeerConfig    `json:"peers"`
	STUNServers  []string        `json:"stun_servers"`
	Hubs         []HubInfo       `json:"hubs"`
}

// PeerConfig describes a single WireGuard peer as returned by the control plane.
type PeerConfig struct {
	NodeID                 string   `json:"node_id"`
	Name                   string   `json:"name"`
	PublicKey              string   `json:"public_key"`
	MeshIP                 string   `json:"mesh_ip"`
	Endpoint               string   `json:"endpoint"`
	AllowedIPs             []string `json:"allowed_ips"`
	PersistentKeepaliveSec int      `json:"persistent_keepalive_sec"`
	LocalEndpoints         []string `json:"local_endpoints"`
	RelayPort              int      `json:"relay_port"`
	IsHub                  bool     `json:"is_hub"`
	IsExitNode             bool     `json:"is_exit_node"`
}

// LinkManager abstracts the kernel network link operations used by the daemon.
// It is an interface so tests can substitute a mock implementation.
type LinkManager interface {
	EnsureWireGuardLink(name string) error
	SetAddress(name string, cidr string) error
	SetMTU(name string, mtu int) error
	SetUp(name string) error
	ReconcileRoutes(name string, cidrs []string) error
	DeleteLink(name string) error
	EnableIPForwarding() error
}

// ExitNodeManager configures the host data plane for Exit Node operation.
type ExitNodeManager interface {
	EnableExitNode(wgIface, egressIface, orgCIDR string) error
	DisableExitNode() error
}

// WGManager abstracts the WireGuard device configuration and statistics calls.
// It is an interface so tests can substitute a mock implementation.
type WGManager interface {
	ConfigureDevice(iface string, privateKey wgtypes.Key, listenPort int, peers []PeerConfig) error
	DeviceStats(iface string) (rxBytes, txBytes int64, err error)
	PeerHandshakes(iface string) (map[string]time.Time, error)
	Close() error
}
