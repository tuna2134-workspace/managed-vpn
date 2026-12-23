package vpn

import (
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// RegisterRequest is the request body for POST /api/v1/vpn/register.
type RegisterRequest struct {
	AuthKey    string `json:"auth_key"`
	PublicKey  string `json:"public_key"`
	Hostname   string `json:"hostname"`
	ListenPort int    `json:"listen_port"`
	Endpoint   string `json:"endpoint"`
}

// RegisterResponse is the response body from POST /api/v1/vpn/register.
type RegisterResponse struct {
	NodeID       string       `json:"node_id"`
	NodeToken    string       `json:"node_token"`
	MeshIP       string       `json:"mesh_ip"`
	OrgCIDR      string       `json:"org_cidr"`
	DNSDomain    string       `json:"dns_domain"`
	TopologyMode string       `json:"topology_mode"`
	IsHub        bool         `json:"is_hub"`
	Peers        []PeerConfig `json:"peers"`
}

// SyncRequest is the request body for POST /api/v1/vpn/sync.
type SyncRequest struct {
	Endpoint   string `json:"endpoint"`
	ListenPort int    `json:"listen_port"`
	RxBytes    int64  `json:"rx_bytes"`
	TxBytes    int64  `json:"tx_bytes"`
}

// SyncResponse is the response body from POST /api/v1/vpn/sync.
type SyncResponse struct {
	NodeID       string       `json:"node_id"`
	MeshIP       string       `json:"mesh_ip"`
	OrgCIDR      string       `json:"org_cidr"`
	Authorized   bool         `json:"authorized"`
	TopologyMode string       `json:"topology_mode"`
	IsHub        bool         `json:"is_hub"`
	Peers        []PeerConfig `json:"peers"`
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

// WGManager abstracts the WireGuard device configuration and statistics calls.
// It is an interface so tests can substitute a mock implementation.
type WGManager interface {
	ConfigureDevice(iface string, privateKey wgtypes.Key, listenPort int, peers []PeerConfig) error
	DeviceStats(iface string) (rxBytes, txBytes int64, err error)
	Close() error
}
