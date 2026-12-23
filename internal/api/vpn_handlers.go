package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/tuna2134-workspace/managed-vpn/internal/auth"
	"github.com/tuna2134-workspace/managed-vpn/internal/store"
)

const persistentKeepaliveSec = 25

// HubInfo describes an authorized hub in an organization for relay/latency
// probing.
type HubInfo struct {
	NodeID    string `json:"node_id"`
	Name      string `json:"name"`
	PublicKey string `json:"public_key"`
	Endpoint  string `json:"endpoint"`
	RelayPort int    `json:"relay_port"`
}

// dnsNodeRecord is an authorized same-org node exposed for forward DNS lookup.
type dnsNodeRecord struct {
	NodeID       string              `json:"node_id"`
	Name         string              `json:"name"`
	MeshIP       string              `json:"mesh_ip"`
	InterfaceIPs map[string][]string `json:"interface_ips"`
}

type peerConfig struct {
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

func buildPeers(nodes []store.Node) []peerConfig {
	peers := make([]peerConfig, 0, len(nodes))
	for _, n := range nodes {
		allowed := n.AllowedIPs
		if allowed == nil {
			allowed = []string{}
		}
		localEndpoints := n.LocalEndpoints
		if localEndpoints == nil {
			localEndpoints = []string{}
		}
		peers = append(peers, peerConfig{
			NodeID:                 n.ID,
			Name:                   n.Name,
			PublicKey:              n.PublicKey,
			MeshIP:                 n.MeshIP,
			Endpoint:               n.Endpoint,
			AllowedIPs:             allowed,
			PersistentKeepaliveSec: persistentKeepaliveSec,
			LocalEndpoints:         localEndpoints,
			RelayPort:              n.RelayPort,
			IsHub:                  n.IsHub,
			IsExitNode:             n.IsExitNode,
		})
	}
	return peers
}

func normalizeConnectionMode(raw string) (string, bool) {
	mode := strings.TrimSpace(raw)
	if mode == "" {
		return "direct", true
	}
	switch mode {
	case "direct", "relayed", "hub":
		return mode, true
	default:
		return "", false
	}
}

func normalizeLocalEndpoints(in []string) []string {
	out := make([]string, 0, len(in))
	for _, ep := range in {
		ep = strings.TrimSpace(ep)
		if ep != "" {
			out = append(out, ep)
		}
	}
	return out
}

func normalizeHubLatencies(in map[string]int64) map[string]int64 {
	out := make(map[string]int64, len(in))
	for id, latency := range in {
		if id != "" {
			out[id] = latency
		}
	}
	return out
}

func validInterfaceName(name string) bool {
	if name == "" || name == "." || name == ".." || len(name) > 15 {
		return false
	}
	for _, r := range name {
		if r <= 0x20 || r == 0x7f || r == '/' || r == '\\' {
			return false
		}
	}
	return true
}

// normalizeInterfaceIPs sanitizes reported interface IPs, keeping only valid
// interface names and valid IP addresses.
func normalizeInterfaceIPs(in map[string][]string) map[string][]string {
	out := make(map[string][]string, len(in))
	for rawName, rawIPs := range in {
		name := strings.TrimSpace(rawName)
		if !validInterfaceName(name) {
			continue
		}
		seen := make(map[string]struct{}, len(rawIPs))
		ips := make([]string, 0, len(rawIPs))
		for _, rawIP := range rawIPs {
			ip := net.ParseIP(strings.TrimSpace(rawIP))
			if ip == nil {
				continue
			}
			canonical := ip.String()
			if _, ok := seen[canonical]; ok {
				continue
			}
			seen[canonical] = struct{}{}
			ips = append(ips, canonical)
		}
		if len(ips) > 0 {
			out[name] = ips
		}
	}
	return out
}

func buildDNSNodeRecords(nodes []store.Node) []dnsNodeRecord {
	out := make([]dnsNodeRecord, 0, len(nodes))
	for _, n := range nodes {
		ips := n.InterfaceIPs
		if ips == nil {
			ips = map[string][]string{}
		}
		out = append(out, dnsNodeRecord{
			NodeID:       n.ID,
			Name:         n.Name,
			MeshIP:       n.MeshIP,
			InterfaceIPs: ips,
		})
	}
	return out
}

func (s *Server) listOrgDNSRecords(ctx context.Context, node *store.Node) ([]dnsNodeRecord, error) {
	if !node.Authorized {
		return []dnsNodeRecord{}, nil
	}
	nodes, err := s.Store.ListAuthorizedOrgNodes(ctx, node.OrgID)
	if err != nil {
		return nil, err
	}
	return buildDNSNodeRecords(nodes), nil
}

func nodeDNSResolvers(node *store.Node) []string {
	if node.DNSResolvers == nil {
		return []string{}
	}
	return node.DNSResolvers
}

func (s *Server) stunServers() []string {
	out := []string{}
	ep := strings.TrimSpace(s.Config.PublicSTUNEndpoint)
	if ep == "" {
		ep = strings.TrimSpace(s.Config.STUNAddr)
	}
	if ep != "" {
		out = append(out, ep)
	}
	return out
}

func hubsToInfo(hubs []store.Node) []HubInfo {
	out := make([]HubInfo, 0, len(hubs))
	for _, h := range hubs {
		out = append(out, HubInfo{
			NodeID:    h.ID,
			Name:      h.Name,
			PublicKey: h.PublicKey,
			Endpoint:  h.Endpoint,
			RelayPort: h.RelayPort,
		})
	}
	return out
}

func (s *Server) listOrgHubs(ctx context.Context, node *store.Node) ([]HubInfo, error) {
	if !node.Authorized {
		return []HubInfo{}, nil
	}
	hubs, err := s.Store.ListOrgHubs(ctx, node.OrgID, node.ID)
	if err != nil {
		return nil, err
	}
	return hubsToInfo(hubs), nil
}

func validWireGuardPublicKey(raw string) bool {
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	return len(decoded) == 32
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

type vpnRegisterRequest struct {
	AuthKey        string              `json:"auth_key"`
	PublicKey      string              `json:"public_key"`
	Hostname       string              `json:"hostname"`
	ListenPort     int                 `json:"listen_port"`
	Endpoint       string              `json:"endpoint"`
	LocalEndpoints []string            `json:"local_endpoints"`
	RelayPort      int                 `json:"relay_port"`
	HubLatencies   map[string]int64    `json:"hub_latencies"`
	ConnectionMode string              `json:"connection_mode"`
	RelayHubID     string              `json:"relay_hub_id"`
	InterfaceIPs   map[string][]string `json:"interface_ips"`
}

type vpnRegisterResponse struct {
	NodeID       string          `json:"node_id"`
	NodeToken    string          `json:"node_token"`
	MeshIP       string          `json:"mesh_ip"`
	OrgCIDR      string          `json:"org_cidr"`
	DNSDomain    string          `json:"dns_domain"`
	DNSEnabled   bool            `json:"dns_enabled"`
	DNSResolvers []string        `json:"dns_resolvers"`
	DNSRecords   []dnsNodeRecord `json:"dns_records"`
	TopologyMode string          `json:"topology_mode"`
	IsHub        bool            `json:"is_hub"`
	IsExitNode   bool            `json:"is_exit_node"`
	ExitNodeID   string          `json:"exit_node_id"`
	Peers        []peerConfig    `json:"peers"`
	STUNServers  []string        `json:"stun_servers"`
	Hubs         []HubInfo       `json:"hubs"`
}

func (s *Server) handleVPNRegister(w http.ResponseWriter, r *http.Request) {
	var req vpnRegisterRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	rawKey := strings.TrimSpace(req.AuthKey)
	publicKey := strings.TrimSpace(req.PublicKey)
	if rawKey == "" || publicKey == "" {
		writeError(w, http.StatusBadRequest, "auth_key and public_key are required")
		return
	}
	connectionMode, ok := normalizeConnectionMode(req.ConnectionMode)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid connection_mode")
		return
	}
	if !validWireGuardPublicKey(publicKey) {
		writeError(w, http.StatusBadRequest, "invalid wireguard public key")
		return
	}
	key, err := s.Store.GetPreAuthKeyByHash(r.Context(), sha256Hex(rawKey))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusUnauthorized, "invalid auth key")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to validate auth key")
		return
	}
	if key.Revoked || (key.ExpiresAt > 0 && time.Now().Unix() >= key.ExpiresAt) || (!key.Reusable && key.UsedCount > 0) {
		writeError(w, http.StatusUnauthorized, "invalid auth key")
		return
	}

	tokenBytes := make([]byte, 32)
	if _, err := rand.Read(tokenBytes); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate node token")
		return
	}
	nodeToken := base64.RawURLEncoding.EncodeToString(tokenBytes)

	hostname := strings.TrimSpace(req.Hostname)
	if hostname == "" {
		hostname = "node"
	}
	listenPort := req.ListenPort
	if listenPort <= 0 {
		listenPort = 51820
	}
	tags := key.Tags
	if tags == nil {
		tags = []string{}
	}
	node, err := s.Store.RegisterNodeWithPreAuthKey(r.Context(), key.ID, time.Now().Unix(), &store.Node{
		OrgID:          key.OrgID,
		UserID:         key.CreatedBy,
		Name:           hostname,
		Hostname:       hostname,
		PublicKey:      publicKey,
		TokenHash:      sha256Hex(nodeToken),
		Endpoint:       strings.TrimSpace(req.Endpoint),
		ListenPort:     listenPort,
		LocalEndpoints: normalizeLocalEndpoints(req.LocalEndpoints),
		RelayPort:      req.RelayPort,
		HubLatencies:   normalizeHubLatencies(req.HubLatencies),
		ConnectionMode: connectionMode,
		RelayHubID:     strings.TrimSpace(req.RelayHubID),
		InterfaceIPs:   normalizeInterfaceIPs(req.InterfaceIPs),
		Tags:           tags,
		Ephemeral:      key.Ephemeral,
	})
	if err != nil {
		if errors.Is(err, store.ErrInvalidPreAuthKey) {
			writeError(w, http.StatusUnauthorized, "invalid auth key")
			return
		}
		if errors.Is(err, store.ErrNoAvailableMeshIP) {
			writeError(w, http.StatusConflict, "no available mesh IP addresses")
			return
		}
		if strings.Contains(strings.ToUpper(err.Error()), "UNIQUE") {
			writeError(w, http.StatusConflict, "node public key already registered")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to register node")
		return
	}
	org, err := s.Store.GetOrgByID(r.Context(), node.OrgID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load organization")
		return
	}
	peers, err := s.Store.ListActivePeersForNode(r.Context(), node.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list peers")
		return
	}
	hubs, err := s.listOrgHubs(r.Context(), node)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list hubs")
		return
	}
	dnsRecords, err := s.listOrgDNSRecords(r.Context(), node)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list DNS records")
		return
	}
	s.audit(r, key.CreatedBy, "", "vpn_node_registered", "org="+node.OrgID+" node="+node.ID)
	writeJSON(w, http.StatusCreated, vpnRegisterResponse{
		NodeID:       node.ID,
		NodeToken:    nodeToken,
		MeshIP:       node.MeshIP,
		OrgCIDR:      org.CIDR,
		DNSDomain:    org.DNSDomain,
		DNSEnabled:   node.DNSEnabled,
		DNSResolvers: nodeDNSResolvers(node),
		DNSRecords:   dnsRecords,
		TopologyMode: org.TopologyMode,
		IsHub:        node.IsHub,
		IsExitNode:   node.IsExitNode,
		ExitNodeID:   node.ExitNodeID,
		Peers:        buildPeers(peers),
		STUNServers:  s.stunServers(),
		Hubs:         hubs,
	})
}

type vpnSyncRequest struct {
	Endpoint       string              `json:"endpoint"`
	ListenPort     int                 `json:"listen_port"`
	RxBytes        int64               `json:"rx_bytes"`
	TxBytes        int64               `json:"tx_bytes"`
	LocalEndpoints []string            `json:"local_endpoints"`
	RelayPort      int                 `json:"relay_port"`
	HubLatencies   map[string]int64    `json:"hub_latencies"`
	ConnectionMode string              `json:"connection_mode"`
	RelayHubID     string              `json:"relay_hub_id"`
	InterfaceIPs   map[string][]string `json:"interface_ips"`
}

type vpnSyncResponse struct {
	NodeID       string          `json:"node_id"`
	MeshIP       string          `json:"mesh_ip"`
	OrgCIDR      string          `json:"org_cidr"`
	DNSDomain    string          `json:"dns_domain"`
	DNSEnabled   bool            `json:"dns_enabled"`
	DNSResolvers []string        `json:"dns_resolvers"`
	DNSRecords   []dnsNodeRecord `json:"dns_records"`
	Authorized   bool            `json:"authorized"`
	TopologyMode string          `json:"topology_mode"`
	IsHub        bool            `json:"is_hub"`
	IsExitNode   bool            `json:"is_exit_node"`
	ExitNodeID   string          `json:"exit_node_id"`
	Peers        []peerConfig    `json:"peers"`
	STUNServers  []string        `json:"stun_servers"`
	Hubs         []HubInfo       `json:"hubs"`
}

func (s *Server) handleVPNSync(w http.ResponseWriter, r *http.Request) {
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	fields := strings.Fields(header)
	if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") || fields[1] == "" {
		writeError(w, http.StatusUnauthorized, "missing or invalid node token")
		return
	}
	node, err := s.Store.GetNodeByTokenHash(r.Context(), sha256Hex(fields[1]))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusUnauthorized, "invalid node token")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to authenticate node")
		return
	}
	var req vpnSyncRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	listenPort := req.ListenPort
	if listenPort <= 0 {
		listenPort = node.ListenPort
	}
	if listenPort <= 0 {
		listenPort = 51820
	}
	endpoint := strings.TrimSpace(req.Endpoint)
	if endpoint == "" {
		if ip := auth.ClientIP(r); ip != "" {
			endpoint = net.JoinHostPort(ip, strconv.Itoa(listenPort))
		}
	}
	connectionMode, ok := normalizeConnectionMode(req.ConnectionMode)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid connection_mode")
		return
	}
	var interfaceIPs map[string][]string
	if req.InterfaceIPs != nil {
		interfaceIPs = normalizeInterfaceIPs(req.InterfaceIPs)
	}
	if err := s.Store.UpdateNodeSyncFull(r.Context(), node.ID, store.NodeSyncUpdate{
		Endpoint:       endpoint,
		ListenPort:     listenPort,
		LocalEndpoints: normalizeLocalEndpoints(req.LocalEndpoints),
		RelayPort:      req.RelayPort,
		HubLatencies:   normalizeHubLatencies(req.HubLatencies),
		ConnectionMode: connectionMode,
		RelayHubID:     strings.TrimSpace(req.RelayHubID),
		RxBytes:        req.RxBytes,
		TxBytes:        req.TxBytes,
		InterfaceIPs:   interfaceIPs,
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update node sync")
		return
	}
	// Reload the node so newly reported hub latencies are visible when
	// computing the peer list (latency-based primary hub selection).
	node, err = s.Store.GetNodeByID(r.Context(), node.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to reload node")
		return
	}
	org, err := s.Store.GetOrgByID(r.Context(), node.OrgID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load organization")
		return
	}
	var peers []peerConfig
	if node.Authorized {
		activePeers, err := s.Store.ListActivePeersForNode(r.Context(), node.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to list peers")
			return
		}
		peers = buildPeers(activePeers)
	} else {
		peers = []peerConfig{}
	}
	hubs, err := s.listOrgHubs(r.Context(), node)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list hubs")
		return
	}
	dnsRecords, err := s.listOrgDNSRecords(r.Context(), node)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list DNS records")
		return
	}
	writeJSON(w, http.StatusOK, vpnSyncResponse{
		NodeID:       node.ID,
		MeshIP:       node.MeshIP,
		OrgCIDR:      org.CIDR,
		DNSDomain:    org.DNSDomain,
		DNSEnabled:   node.DNSEnabled,
		DNSResolvers: nodeDNSResolvers(node),
		DNSRecords:   dnsRecords,
		Authorized:   node.Authorized,
		TopologyMode: org.TopologyMode,
		IsHub:        node.IsHub,
		IsExitNode:   node.IsExitNode,
		ExitNodeID:   node.ExitNodeID,
		Peers:        peers,
		STUNServers:  s.stunServers(),
		Hubs:         hubs,
	})
}
