package api

import (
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

type peerConfig struct {
	NodeID                 string   `json:"node_id"`
	Name                   string   `json:"name"`
	PublicKey              string   `json:"public_key"`
	MeshIP                 string   `json:"mesh_ip"`
	Endpoint               string   `json:"endpoint"`
	AllowedIPs             []string `json:"allowed_ips"`
	PersistentKeepaliveSec int      `json:"persistent_keepalive_sec"`
}

func buildPeers(nodes []store.Node) []peerConfig {
	peers := make([]peerConfig, 0, len(nodes))
	for _, n := range nodes {
		allowed := n.AllowedIPs
		if allowed == nil {
			allowed = []string{}
		}
		peers = append(peers, peerConfig{
			NodeID:                 n.ID,
			Name:                   n.Name,
			PublicKey:              n.PublicKey,
			MeshIP:                 n.MeshIP,
			Endpoint:               n.Endpoint,
			AllowedIPs:             allowed,
			PersistentKeepaliveSec: persistentKeepaliveSec,
		})
	}
	return peers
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
	AuthKey    string `json:"auth_key"`
	PublicKey  string `json:"public_key"`
	Hostname   string `json:"hostname"`
	ListenPort int    `json:"listen_port"`
	Endpoint   string `json:"endpoint"`
}

type vpnRegisterResponse struct {
	NodeID       string       `json:"node_id"`
	NodeToken    string       `json:"node_token"`
	MeshIP       string       `json:"mesh_ip"`
	OrgCIDR      string       `json:"org_cidr"`
	DNSDomain    string       `json:"dns_domain"`
	TopologyMode string       `json:"topology_mode"`
	IsHub        bool         `json:"is_hub"`
	Peers        []peerConfig `json:"peers"`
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
		OrgID:      key.OrgID,
		UserID:     key.CreatedBy,
		Name:       hostname,
		Hostname:   hostname,
		PublicKey:  publicKey,
		TokenHash:  sha256Hex(nodeToken),
		Endpoint:   strings.TrimSpace(req.Endpoint),
		ListenPort: listenPort,
		Tags:       tags,
		Ephemeral:  key.Ephemeral,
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
	s.audit(r, key.CreatedBy, "", "vpn_node_registered", "org="+node.OrgID+" node="+node.ID)
	writeJSON(w, http.StatusCreated, vpnRegisterResponse{
		NodeID:       node.ID,
		NodeToken:    nodeToken,
		MeshIP:       node.MeshIP,
		OrgCIDR:      org.CIDR,
		DNSDomain:    org.DNSDomain,
		TopologyMode: org.TopologyMode,
		IsHub:        node.IsHub,
		Peers:        buildPeers(peers),
	})
}

type vpnSyncRequest struct {
	Endpoint   string `json:"endpoint"`
	ListenPort int    `json:"listen_port"`
	RxBytes    int64  `json:"rx_bytes"`
	TxBytes    int64  `json:"tx_bytes"`
}

type vpnSyncResponse struct {
	NodeID       string       `json:"node_id"`
	MeshIP       string       `json:"mesh_ip"`
	OrgCIDR      string       `json:"org_cidr"`
	Authorized   bool         `json:"authorized"`
	TopologyMode string       `json:"topology_mode"`
	IsHub        bool         `json:"is_hub"`
	Peers        []peerConfig `json:"peers"`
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
	if err := s.Store.UpdateNodeSync(r.Context(), node.ID, endpoint, listenPort, req.RxBytes, req.TxBytes); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update node sync")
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
	writeJSON(w, http.StatusOK, vpnSyncResponse{
		NodeID:       node.ID,
		MeshIP:       node.MeshIP,
		OrgCIDR:      org.CIDR,
		Authorized:   node.Authorized,
		TopologyMode: org.TopologyMode,
		IsHub:        node.IsHub,
		Peers:        peers,
	})
}
