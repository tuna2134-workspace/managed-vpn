package store

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"

	"github.com/google/uuid"
)

const preAuthKeyColumns = `id, org_id, created_by, key_hash, key_prefix, reusable,
	ephemeral, used_count, tags, expires_at, revoked, created_at`

func scanPreAuthKey(sc rowScanner) (*PreAuthKey, error) {
	var k PreAuthKey
	var reusable, ephemeral, revoked int
	var tagsRaw string
	if err := sc.Scan(
		&k.ID, &k.OrgID, &k.CreatedBy, &k.KeyHash, &k.KeyPrefix, &reusable,
		&ephemeral, &k.UsedCount, &tagsRaw, &k.ExpiresAt, &revoked, &k.CreatedAt,
	); err != nil {
		return nil, err
	}
	tags, err := unmarshalStringList(tagsRaw)
	if err != nil {
		return nil, fmt.Errorf("store: parse pre-auth key tags: %w", err)
	}
	k.Reusable = reusable != 0
	k.Ephemeral = ephemeral != 0
	k.Revoked = revoked != 0
	k.Tags = tags
	return &k, nil
}

// CreatePreAuthKey stores a new enrollment key. Callers are responsible for
// generating the raw key and providing its hash and display prefix.
func (s *Store) CreatePreAuthKey(ctx context.Context, k *PreAuthKey) (*PreAuthKey, error) {
	if k == nil {
		return nil, errors.New("store: nil pre-auth key")
	}
	if k.OrgID == "" || k.CreatedBy == "" || k.KeyHash == "" {
		return nil, errors.New("store: pre-auth key requires org_id, created_by and key_hash")
	}
	if k.ID == "" {
		k.ID = uuid.NewString()
	}
	if k.CreatedAt == 0 {
		k.CreatedAt = nowUnix()
	}
	tags, err := marshalStringList(k.Tags)
	if err != nil {
		return nil, fmt.Errorf("store: encode pre-auth key tags: %w", err)
	}
	if k.Tags == nil {
		k.Tags = []string{}
	}
	_, err = s.db.ExecContext(ctx, `
		INSERT INTO pre_auth_keys (id, org_id, created_by, key_hash, key_prefix, reusable,
			ephemeral, used_count, tags, expires_at, revoked, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		k.ID, k.OrgID, k.CreatedBy, k.KeyHash, k.KeyPrefix, boolToInt(k.Reusable),
		boolToInt(k.Ephemeral), k.UsedCount, tags, k.ExpiresAt, boolToInt(k.Revoked), k.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("store: create pre-auth key: %w", err)
	}
	return k, nil
}

// GetPreAuthKeyByHash looks up a pre-auth key by SHA-256 hex hash.
func (s *Store) GetPreAuthKeyByHash(ctx context.Context, keyHash string) (*PreAuthKey, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+preAuthKeyColumns+` FROM pre_auth_keys WHERE key_hash = ?`, keyHash)
	k, err := scanPreAuthKey(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: get pre-auth key by hash: %w", err)
	}
	return k, nil
}

// IncrementUsed atomically increments a pre-auth key's used_count.
func (s *Store) IncrementUsed(ctx context.Context, keyID string) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE pre_auth_keys SET used_count = used_count + 1 WHERE id = ?`, keyID)
	if err != nil {
		return fmt.Errorf("store: increment pre-auth key used: %w", err)
	}
	return requireAffected(res, "pre-auth key")
}

// ListPreAuthKeysByOrg returns all pre-auth keys for an organization, newest
// first.
func (s *Store) ListPreAuthKeysByOrg(ctx context.Context, orgID string) ([]PreAuthKey, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+preAuthKeyColumns+`
		FROM pre_auth_keys WHERE org_id = ?
		ORDER BY created_at DESC, id`, orgID)
	if err != nil {
		return nil, fmt.Errorf("store: list pre-auth keys: %w", err)
	}
	defer rows.Close()

	out := []PreAuthKey{}
	for rows.Next() {
		k, err := scanPreAuthKey(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan pre-auth key: %w", err)
		}
		out = append(out, *k)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate pre-auth keys: %w", err)
	}
	return out, nil
}

// RevokePreAuthKey marks a pre-auth key as revoked.
func (s *Store) RevokePreAuthKey(ctx context.Context, keyID string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE pre_auth_keys SET revoked = 1 WHERE id = ?`, keyID)
	if err != nil {
		return fmt.Errorf("store: revoke pre-auth key: %w", err)
	}
	return requireAffected(res, "pre-auth key")
}

const nodeColumns = `id, org_id, COALESCE(user_id, ''), name, hostname, public_key,
	token_hash, mesh_ip, endpoint, listen_port, allowed_ips, tags, is_hub,
	COALESCE(hub_node_id, ''), authorized, ephemeral, last_seen_at, rx_bytes,
	tx_bytes, created_at, local_endpoints, relay_port, hub_latencies,
	connection_mode, relay_hub_id, dns_enabled, dns_resolvers, interface_ips,
	is_exit_node, COALESCE(exit_node_id, '')`

func scanNode(sc rowScanner) (*Node, error) {
	var n Node
	var isHub, authorized, ephemeral, dnsEnabled, isExitNode int
	var allowedRaw, tagsRaw, localEndpointsRaw, hubLatenciesRaw string
	var dnsResolversRaw, interfaceIPsRaw string
	if err := sc.Scan(
		&n.ID, &n.OrgID, &n.UserID, &n.Name, &n.Hostname, &n.PublicKey,
		&n.TokenHash, &n.MeshIP, &n.Endpoint, &n.ListenPort, &allowedRaw, &tagsRaw,
		&isHub, &n.HubNodeID, &authorized, &ephemeral, &n.LastSeenAt, &n.RxBytes,
		&n.TxBytes, &n.CreatedAt, &localEndpointsRaw, &n.RelayPort,
		&hubLatenciesRaw, &n.ConnectionMode, &n.RelayHubID,
		&dnsEnabled, &dnsResolversRaw, &interfaceIPsRaw,
		&isExitNode, &n.ExitNodeID,
	); err != nil {
		return nil, err
	}
	allowed, err := unmarshalStringList(allowedRaw)
	if err != nil {
		return nil, fmt.Errorf("store: parse node allowed_ips: %w", err)
	}
	tags, err := unmarshalStringList(tagsRaw)
	if err != nil {
		return nil, fmt.Errorf("store: parse node tags: %w", err)
	}
	localEndpoints, err := unmarshalStringList(localEndpointsRaw)
	if err != nil {
		return nil, fmt.Errorf("store: parse node local_endpoints: %w", err)
	}
	hubLatencies, err := unmarshalInt64Map(hubLatenciesRaw)
	if err != nil {
		return nil, fmt.Errorf("store: parse node hub_latencies: %w", err)
	}
	dnsResolvers, err := unmarshalStringList(dnsResolversRaw)
	if err != nil {
		return nil, fmt.Errorf("store: parse node dns_resolvers: %w", err)
	}
	interfaceIPs, err := unmarshalStringListMap(interfaceIPsRaw)
	if err != nil {
		return nil, fmt.Errorf("store: parse node interface_ips: %w", err)
	}
	n.AllowedIPs = allowed
	n.Tags = tags
	n.LocalEndpoints = localEndpoints
	n.HubLatencies = hubLatencies
	n.DNSResolvers = dnsResolvers
	n.InterfaceIPs = interfaceIPs
	n.IsHub = isHub != 0
	n.IsExitNode = isExitNode != 0
	n.DNSEnabled = dnsEnabled != 0
	n.Authorized = authorized != 0
	n.Ephemeral = ephemeral != 0
	if n.ConnectionMode == "" {
		n.ConnectionMode = "direct"
	}
	return &n, nil
}

// ErrInvalidPreAuthKey is returned when a pre-auth key is revoked, expired, or
// already consumed.
var ErrInvalidPreAuthKey = errors.New("store: invalid or consumed pre-auth key")

// RegisterNodeWithPreAuthKey atomically validates and consumes a pre-auth key
// and registers a node inside the key's organization with a unique mesh IP.
// If registration fails (for example duplicate public key or exhausted CIDR),
// the pre-auth key consumption is rolled back.
func (s *Store) RegisterNodeWithPreAuthKey(ctx context.Context, keyID string, now int64, node *Node) (*Node, error) {
	if node == nil {
		return nil, errors.New("store: nil node")
	}
	if node.OrgID == "" || node.PublicKey == "" || node.TokenHash == "" {
		return nil, errors.New("store: node requires org_id, public_key and token_hash")
	}
	if node.Name == "" {
		node.Name = node.Hostname
	}
	if node.Hostname == "" {
		node.Hostname = node.Name
	}
	if node.ListenPort <= 0 {
		node.ListenPort = 51820
	}
	if node.ID == "" {
		node.ID = uuid.NewString()
	}
	if node.CreatedAt == 0 {
		node.CreatedAt = nowUnix()
	}
	tags, err := marshalStringList(node.Tags)
	if err != nil {
		return nil, fmt.Errorf("store: encode node tags: %w", err)
	}
	if node.Tags == nil {
		node.Tags = []string{}
	}
	allowedIPs, err := marshalStringList(node.AllowedIPs)
	if err != nil {
		return nil, fmt.Errorf("store: encode node allowed_ips: %w", err)
	}
	if node.AllowedIPs == nil {
		node.AllowedIPs = []string{}
	}
	localEndpoints, err := marshalStringList(node.LocalEndpoints)
	if err != nil {
		return nil, fmt.Errorf("store: encode node local_endpoints: %w", err)
	}
	if node.LocalEndpoints == nil {
		node.LocalEndpoints = []string{}
	}
	hubLatencies, err := marshalInt64Map(node.HubLatencies)
	if err != nil {
		return nil, fmt.Errorf("store: encode node hub_latencies: %w", err)
	}
	if node.HubLatencies == nil {
		node.HubLatencies = map[string]int64{}
	}
	dnsResolvers, err := marshalStringList(node.DNSResolvers)
	if err != nil {
		return nil, fmt.Errorf("store: encode node dns_resolvers: %w", err)
	}
	if node.DNSResolvers == nil {
		node.DNSResolvers = []string{}
	}
	interfaceIPs, err := marshalStringListMap(node.InterfaceIPs)
	if err != nil {
		return nil, fmt.Errorf("store: encode node interface_ips: %w", err)
	}
	if node.InterfaceIPs == nil {
		node.InterfaceIPs = map[string][]string{}
	}
	if node.ConnectionMode == "" {
		node.ConnectionMode = "direct"
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("store: begin register node with key: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
		UPDATE pre_auth_keys
		SET used_count = used_count + 1
		WHERE id = ?
		  AND revoked = 0
		  AND (expires_at = 0 OR expires_at > ?)
		  AND (reusable = 1 OR used_count = 0)`, keyID, now)
	if err != nil {
		return nil, fmt.Errorf("store: consume pre-auth key: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return nil, fmt.Errorf("store: check consumed pre-auth key: %w", err)
	}
	if affected == 0 {
		return nil, ErrInvalidPreAuthKey
	}

	var orgCIDR string
	if err := tx.QueryRowContext(ctx, `SELECT cidr FROM organizations WHERE id = ?`, node.OrgID).Scan(&orgCIDR); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("store: load org CIDR for node: %w", err)
	}
	meshIP, err := allocateMeshIP(ctx, tx, node.OrgID, orgCIDR)
	if err != nil {
		return nil, err
	}
	node.MeshIP = meshIP
	node.Authorized = true
	node.LastSeenAt = 0
	node.RxBytes = 0
	node.TxBytes = 0

	_, err = tx.ExecContext(ctx, `
		INSERT INTO nodes (id, org_id, user_id, name, hostname, public_key, token_hash,
			mesh_ip, endpoint, listen_port, allowed_ips, tags, is_hub, hub_node_id,
			authorized, ephemeral, last_seen_at, rx_bytes, tx_bytes, created_at,
			local_endpoints, relay_port, hub_latencies, connection_mode, relay_hub_id,
			dns_enabled, dns_resolvers, interface_ips, is_exit_node, exit_node_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		node.ID, node.OrgID, nullString(node.UserID), node.Name, node.Hostname,
		node.PublicKey, node.TokenHash, node.MeshIP, node.Endpoint, node.ListenPort,
		allowedIPs, tags, boolToInt(node.IsHub), nullString(node.HubNodeID),
		boolToInt(node.Authorized), boolToInt(node.Ephemeral),
		node.LastSeenAt, node.RxBytes, node.TxBytes, node.CreatedAt,
		localEndpoints, node.RelayPort, hubLatencies, node.ConnectionMode, node.RelayHubID,
		boolToInt(node.DNSEnabled), dnsResolvers, interfaceIPs,
		boolToInt(node.IsExitNode), nullString(node.ExitNodeID))
	if err != nil {
		return nil, fmt.Errorf("store: register node: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("store: commit register node: %w", err)
	}
	return node, nil
}

// RegisterNode registers a node inside its organization, atomically allocating
// the next unused mesh IP in the organization's CIDR (excluding network and
// broadcast addresses).
func (s *Store) RegisterNode(ctx context.Context, node *Node) (*Node, error) {
	if node == nil {
		return nil, errors.New("store: nil node")
	}
	if node.OrgID == "" || node.PublicKey == "" || node.TokenHash == "" {
		return nil, errors.New("store: node requires org_id, public_key and token_hash")
	}
	if node.Name == "" {
		node.Name = node.Hostname
	}
	if node.Hostname == "" {
		node.Hostname = node.Name
	}
	if node.ListenPort <= 0 {
		node.ListenPort = 51820
	}
	if node.ID == "" {
		node.ID = uuid.NewString()
	}
	if node.CreatedAt == 0 {
		node.CreatedAt = nowUnix()
	}
	tags, err := marshalStringList(node.Tags)
	if err != nil {
		return nil, fmt.Errorf("store: encode node tags: %w", err)
	}
	if node.Tags == nil {
		node.Tags = []string{}
	}
	allowedIPs, err := marshalStringList(node.AllowedIPs)
	if err != nil {
		return nil, fmt.Errorf("store: encode node allowed_ips: %w", err)
	}
	if node.AllowedIPs == nil {
		node.AllowedIPs = []string{}
	}
	localEndpoints, err := marshalStringList(node.LocalEndpoints)
	if err != nil {
		return nil, fmt.Errorf("store: encode node local_endpoints: %w", err)
	}
	if node.LocalEndpoints == nil {
		node.LocalEndpoints = []string{}
	}
	hubLatencies, err := marshalInt64Map(node.HubLatencies)
	if err != nil {
		return nil, fmt.Errorf("store: encode node hub_latencies: %w", err)
	}
	if node.HubLatencies == nil {
		node.HubLatencies = map[string]int64{}
	}
	dnsResolvers, err := marshalStringList(node.DNSResolvers)
	if err != nil {
		return nil, fmt.Errorf("store: encode node dns_resolvers: %w", err)
	}
	if node.DNSResolvers == nil {
		node.DNSResolvers = []string{}
	}
	interfaceIPs, err := marshalStringListMap(node.InterfaceIPs)
	if err != nil {
		return nil, fmt.Errorf("store: encode node interface_ips: %w", err)
	}
	if node.InterfaceIPs == nil {
		node.InterfaceIPs = map[string][]string{}
	}
	if node.ConnectionMode == "" {
		node.ConnectionMode = "direct"
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("store: begin register node: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var orgCIDR string
	if err := tx.QueryRowContext(ctx, `SELECT cidr FROM organizations WHERE id = ?`, node.OrgID).Scan(&orgCIDR); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("store: load org CIDR for node: %w", err)
	}
	meshIP, err := allocateMeshIP(ctx, tx, node.OrgID, orgCIDR)
	if err != nil {
		return nil, err
	}
	node.MeshIP = meshIP
	node.Authorized = true
	node.LastSeenAt = 0
	node.RxBytes = 0
	node.TxBytes = 0

	_, err = tx.ExecContext(ctx, `
		INSERT INTO nodes (id, org_id, user_id, name, hostname, public_key, token_hash,
			mesh_ip, endpoint, listen_port, allowed_ips, tags, is_hub, hub_node_id,
			authorized, ephemeral, last_seen_at, rx_bytes, tx_bytes, created_at,
			local_endpoints, relay_port, hub_latencies, connection_mode, relay_hub_id,
			dns_enabled, dns_resolvers, interface_ips, is_exit_node, exit_node_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		node.ID, node.OrgID, nullString(node.UserID), node.Name, node.Hostname,
		node.PublicKey, node.TokenHash, node.MeshIP, node.Endpoint, node.ListenPort,
		allowedIPs, tags, boolToInt(node.IsHub), nullString(node.HubNodeID),
		boolToInt(node.Authorized), boolToInt(node.Ephemeral),
		node.LastSeenAt, node.RxBytes, node.TxBytes, node.CreatedAt,
		localEndpoints, node.RelayPort, hubLatencies, node.ConnectionMode, node.RelayHubID,
		boolToInt(node.DNSEnabled), dnsResolvers, interfaceIPs,
		boolToInt(node.IsExitNode), nullString(node.ExitNodeID))
	if err != nil {
		return nil, fmt.Errorf("store: register node: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("store: commit register node: %w", err)
	}
	return node, nil
}

func allocateMeshIP(ctx context.Context, q txQuerier, orgID, cidr string) (string, error) {
	_, ipnet, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil {
		return "", fmt.Errorf("store: parse org CIDR %q: %w", cidr, err)
	}
	ip4 := ipnet.IP.To4()
	if ip4 == nil {
		return "", fmt.Errorf("store: org CIDR %q is not IPv4", cidr)
	}
	ones, bits := ipnet.Mask.Size()
	if bits != 32 || ones > 30 {
		return "", ErrNoAvailableMeshIP
	}
	network := binary.BigEndian.Uint32(ip4)
	hostBits := uint(32 - ones)
	broadcast := network | (^uint32(0) >> (32 - hostBits))
	if hostBits == 32 {
		broadcast = ^uint32(0)
	}
	start := network + 1
	if broadcast <= start {
		return "", ErrNoAvailableMeshIP
	}
	end := broadcast - 1

	rows, err := q.QueryContext(ctx, `SELECT mesh_ip FROM nodes WHERE org_id = ?`, orgID)
	if err != nil {
		return "", fmt.Errorf("store: list used mesh IPs: %w", err)
	}
	used := make(map[uint32]struct{})
	for rows.Next() {
		var ipStr string
		if err := rows.Scan(&ipStr); err != nil {
			rows.Close()
			return "", fmt.Errorf("store: scan used mesh IP: %w", err)
		}
		parsed := net.ParseIP(ipStr).To4()
		if parsed != nil {
			used[binary.BigEndian.Uint32(parsed)] = struct{}{}
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return "", fmt.Errorf("store: iterate used mesh IPs: %w", err)
	}
	rows.Close()

	for ip := start; ip <= end; ip++ {
		if _, ok := used[ip]; ok {
			continue
		}
		b := []byte{byte(ip >> 24), byte(ip >> 16), byte(ip >> 8), byte(ip)}
		return net.IP(b).String(), nil
	}
	return "", ErrNoAvailableMeshIP
}

// GetNodeByTokenHash returns a node by the SHA-256 hash of its bearer token.
func (s *Store) GetNodeByTokenHash(ctx context.Context, tokenHash string) (*Node, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+nodeColumns+` FROM nodes WHERE token_hash = ?`, tokenHash)
	n, err := scanNode(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: get node by token hash: %w", err)
	}
	return n, nil
}

// GetNodeByID returns a node by ID.
func (s *Store) GetNodeByID(ctx context.Context, id string) (*Node, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+nodeColumns+` FROM nodes WHERE id = ?`, id)
	n, err := scanNode(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: get node by id: %w", err)
	}
	return n, nil
}

func queryNodes(ctx context.Context, q interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}, query string, args ...any) ([]Node, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list nodes: %w", err)
	}
	defer rows.Close()

	out := []Node{}
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan node: %w", err)
		}
		out = append(out, *n)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate nodes: %w", err)
	}
	return out, nil
}

// ListOrgNodes returns all nodes in an organization.
func (s *Store) ListOrgNodes(ctx context.Context, orgID string) ([]Node, error) {
	return queryNodes(ctx, s.db, `
		SELECT `+nodeColumns+` FROM nodes WHERE org_id = ?
		ORDER BY created_at, id`, orgID)
}

// ListAuthorizedOrgNodes returns all authorized nodes in an organization
// (including the requesting node itself), ordered by created_at, id.
func (s *Store) ListAuthorizedOrgNodes(ctx context.Context, orgID string) ([]Node, error) {
	return queryNodes(ctx, s.db, `
		SELECT `+nodeColumns+` FROM nodes WHERE org_id = ? AND authorized = 1
		ORDER BY created_at, id`, orgID)
}

// ListOrgHubs returns all authorized hub nodes in an organization, excluding
// excludeNodeID, ordered by created_at, id.
func (s *Store) ListOrgHubs(ctx context.Context, orgID, excludeNodeID string) ([]Node, error) {
	return queryNodes(ctx, s.db, `
		SELECT `+nodeColumns+` FROM nodes
		WHERE org_id = ? AND authorized = 1 AND is_hub = 1 AND id <> ?
		ORDER BY created_at, id`, orgID, excludeNodeID)
}

// ListActivePeersForNode returns authorized peers in the same organization as
// nodeID, excluding nodeID itself. Peer selection and AllowedIPs follow the
// organization's topology mode (mesh or hub-spoke).
func (s *Store) ListActivePeersForNode(ctx context.Context, nodeID string) ([]Node, error) {
	self, err := s.GetNodeByID(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	org, err := s.GetOrgByID(ctx, self.OrgID)
	if err != nil {
		return nil, err
	}
	nodes, err := queryNodes(ctx, s.db, `
		SELECT `+nodeColumns+` FROM nodes
		WHERE org_id = ? AND id <> ? AND authorized = 1
		ORDER BY created_at, id`, self.OrgID, nodeID)
	if err != nil {
		return nil, err
	}
	var peers []Node
	switch {
	case org.TopologyMode != "hub-spoke":
		peers = nodes
	case self.IsHub:
		peers = hubSpokeHubPeers(self, org, nodes)
	case self.HubNodeID != "":
		peers = hubSpokePinnedSpokePeers(self, org, nodes)
	default:
		peers = hubSpokeUnpinnedSpokePeers(self, org, nodes)
	}
	return applyExitNodePeers(self, nodes, peers), nil
}

const exitNodeDefaultRoute = "0.0.0.0/0"

func stripAllowedIP(allowed []string, cidr string) []string {
	out := make([]string, 0, len(allowed))
	for _, v := range allowed {
		if v == cidr {
			continue
		}
		out = append(out, v)
	}
	return out
}

// applyExitNodePeers applies Exit Node routing rules to the computed peer
// list: a client using an exit node gets that exit node as a peer carrying
// 0.0.0.0/0, and an exit node gets every authorized client using it as a peer.
func applyExitNodePeers(self *Node, nodes, peers []Node) []Node {
	if !self.IsExitNode && self.ExitNodeID != "" {
		var exit *Node
		for i := range nodes {
			if nodes[i].ID == self.ExitNodeID && nodes[i].IsExitNode {
				exit = &nodes[i]
				break
			}
		}
		if exit != nil {
			idx := -1
			for i := range peers {
				if peers[i].ID == exit.ID {
					idx = i
					break
				}
			}
			// Only the target exit node may carry the default route.
			for i := range peers {
				if peers[i].ID == exit.ID {
					continue
				}
				peers[i] = copyNodeWithAllowedIPs(peers[i], stripAllowedIP(peers[i].AllowedIPs, exitNodeDefaultRoute))
			}
			if idx >= 0 {
				seen := make(map[string]struct{})
				allowed := appendUniqueStrings([]string{}, seen, peers[idx].AllowedIPs...)
				allowed = appendUniqueStrings(allowed, seen, exitNodeDefaultRoute)
				peers[idx] = copyNodeWithAllowedIPs(peers[idx], allowed)
			} else {
				used := make(map[string]struct{})
				for _, p := range peers {
					for _, a := range p.AllowedIPs {
						used[a] = struct{}{}
					}
				}
				seen := map[string]struct{}{exitNodeDefaultRoute: {}}
				allowed := []string{exitNodeDefaultRoute}
				for _, a := range exit.AllowedIPs {
					if _, dup := used[a]; dup {
						continue
					}
					allowed = appendUniqueStrings(allowed, seen, a)
				}
				peers = append(peers, copyNodeWithAllowedIPs(*exit, allowed))
			}
		}
	}
	if self.IsExitNode {
		present := make(map[string]struct{}, len(peers)+1)
		used := make(map[string]struct{})
		for _, p := range peers {
			present[p.ID] = struct{}{}
			for _, a := range p.AllowedIPs {
				used[a] = struct{}{}
			}
		}
		for _, n := range nodes {
			if n.ExitNodeID != self.ID {
				continue
			}
			if _, ok := present[n.ID]; ok {
				continue
			}
			allowed := make([]string, 0, len(n.AllowedIPs))
			seen := make(map[string]struct{})
			for _, a := range n.AllowedIPs {
				if _, dup := used[a]; dup {
					continue
				}
				allowed = appendUniqueStrings(allowed, seen, a)
			}
			peers = append(peers, copyNodeWithAllowedIPs(n, allowed))
			present[n.ID] = struct{}{}
			for _, a := range allowed {
				used[a] = struct{}{}
			}
		}
	}
	return peers
}

func appendUniqueStrings(dst []string, seen map[string]struct{}, values ...string) []string {
	for _, v := range values {
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		dst = append(dst, v)
	}
	return dst
}

func copyNodeWithAllowedIPs(n Node, allowed []string) Node {
	n.AllowedIPs = allowed
	if n.AllowedIPs == nil {
		n.AllowedIPs = []string{}
	}
	return n
}

func hubSpokeHubPeers(self *Node, org *Organization, nodes []Node) []Node {
	spokesByHub := make(map[string][]Node)
	used := make(map[string]struct{})
	// Reserve every directly connected peer's own /32 mesh IP so another peer's
	// extra AllowedIPs cannot collide with it on the WireGuard interface.
	for _, n := range nodes {
		if n.IsHub {
			used[n.MeshIP+"/32"] = struct{}{}
		} else {
			if n.HubNodeID != "" {
				spokesByHub[n.HubNodeID] = append(spokesByHub[n.HubNodeID], n)
			}
			if n.HubNodeID == "" || n.HubNodeID == self.ID {
				used[n.MeshIP+"/32"] = struct{}{}
			}
		}
	}
	peers := make([]Node, 0, len(nodes))
	for _, n := range nodes {
		if n.IsHub {
			allowed := make([]string, 0, len(n.AllowedIPs))
			peerSeen := make(map[string]struct{})
			allowed = appendUniqueStrings(allowed, peerSeen, n.AllowedIPs...)
			for _, spoke := range spokesByHub[n.ID] {
				allowed = appendUniqueStrings(allowed, peerSeen, spoke.MeshIP+"/32")
				allowed = appendUniqueStrings(allowed, peerSeen, spoke.AllowedIPs...)
			}
			// Avoid assigning the same exact CIDR string to two peers.
			allowed = appendUniqueStrings([]string{}, used, allowed...)
			peers = append(peers, copyNodeWithAllowedIPs(n, allowed))
			continue
		}
		if n.HubNodeID == "" || n.HubNodeID == self.ID {
			allowed := make([]string, 0, len(n.AllowedIPs))
			allowed = appendUniqueStrings(allowed, used, n.AllowedIPs...)
			peers = append(peers, copyNodeWithAllowedIPs(n, allowed))
		}
	}
	return peers
}

func hubSpokePinnedSpokePeers(self *Node, org *Organization, nodes []Node) []Node {
	var hub *Node
	for i := range nodes {
		if nodes[i].ID == self.HubNodeID && nodes[i].IsHub {
			hub = &nodes[i]
			break
		}
	}
	if hub == nil {
		return []Node{}
	}
	allowed := make([]string, 0)
	seen := make(map[string]struct{})
	allowed = appendUniqueStrings(allowed, seen, org.CIDR)
	for _, n := range nodes {
		allowed = appendUniqueStrings(allowed, seen, n.AllowedIPs...)
	}
	// If the hub itself appears in nodes its extra AllowedIPs are included above.
	// Otherwise include them explicitly.
	allowed = appendUniqueStrings(allowed, seen, hub.AllowedIPs...)
	return []Node{copyNodeWithAllowedIPs(*hub, allowed)}
}

func hubSpokeUnpinnedSpokePeers(self *Node, org *Organization, nodes []Node) []Node {
	hubs := make([]Node, 0)
	spokesByHub := make(map[string][]Node)
	for _, n := range nodes {
		if n.IsHub {
			hubs = append(hubs, n)
			continue
		}
		if n.HubNodeID != "" {
			spokesByHub[n.HubNodeID] = append(spokesByHub[n.HubNodeID], n)
		}
	}
	if len(hubs) == 0 {
		return []Node{}
	}
	// Prefer the lowest measured-latency hub as the primary hub. Measured hubs
	// sort ahead of unmeasured hubs; stable sort preserves created_at, id order
	// for ties and unmeasured hubs.
	sort.SliceStable(hubs, func(i, j int) bool {
		li, measuredI := self.HubLatencies[hubs[i].ID]
		lj, measuredJ := self.HubLatencies[hubs[j].ID]
		measuredI = measuredI && li > 0
		measuredJ = measuredJ && lj > 0
		if measuredI != measuredJ {
			return measuredI
		}
		if measuredI && li != lj {
			return li < lj
		}
		return false
	})
	used := make(map[string]struct{})
	assignedToSecondary := make(map[string]struct{})
	peers := make([]Node, 0, len(hubs))

	// Primary hub: receives org.CIDR plus extra AllowedIPs not assigned to a
	// secondary hub.
	primary := hubs[0]
	primaryAllowed := make([]string, 0)
	peers = append(peers, copyNodeWithAllowedIPs(primary, primaryAllowed))

	// Reserve secondary hub peer lists first so the primary hub knows which
	// extra AllowedIPs are already routed to a secondary hub.
	secondaryPeers := make([]Node, 0, len(hubs)-1)
	for _, hub := range hubs[1:] {
		allowed := make([]string, 0)
		peerSeen := make(map[string]struct{})
		allowed = appendUniqueStrings(allowed, peerSeen, hub.MeshIP+"/32")
		allowed = appendUniqueStrings(allowed, peerSeen, hub.AllowedIPs...)
		for _, spoke := range spokesByHub[hub.ID] {
			allowed = appendUniqueStrings(allowed, peerSeen, spoke.MeshIP+"/32")
			allowed = appendUniqueStrings(allowed, peerSeen, spoke.AllowedIPs...)
		}
		for _, cidr := range allowed {
			assignedToSecondary[cidr] = struct{}{}
		}
		secondaryPeers = append(secondaryPeers, copyNodeWithAllowedIPs(hub, allowed))
	}

	// Primary gets org.CIDR plus every extra AllowedIP not already assigned to
	// a secondary hub (and not equal to org.CIDR).
	primarySeen := make(map[string]struct{})
	primaryAllowed = appendUniqueStrings(primaryAllowed, primarySeen, org.CIDR)
	for _, n := range nodes {
		for _, cidr := range n.AllowedIPs {
			if _, assigned := assignedToSecondary[cidr]; assigned {
				continue
			}
			primaryAllowed = appendUniqueStrings(primaryAllowed, primarySeen, cidr)
		}
	}
	// Enforce that no exact CIDR string is duplicated across peers in the
	// response.
	for _, cidr := range primaryAllowed {
		used[cidr] = struct{}{}
	}
	peers[0] = copyNodeWithAllowedIPs(primary, primaryAllowed)
	for i := range secondaryPeers {
		allowed := make([]string, 0, len(secondaryPeers[i].AllowedIPs))
		allowed = appendUniqueStrings(allowed, used, secondaryPeers[i].AllowedIPs...)
		secondaryPeers[i] = copyNodeWithAllowedIPs(secondaryPeers[i], allowed)
	}
	peers = append(peers, secondaryPeers...)
	return peers
}

// NodeSyncUpdate carries runtime synchronization fields reported by a node.
type NodeSyncUpdate struct {
	Endpoint       string
	ListenPort     int
	LocalEndpoints []string
	RelayPort      int
	HubLatencies   map[string]int64
	ConnectionMode string
	RelayHubID     string
	RxBytes        int64
	TxBytes        int64
	InterfaceIPs   map[string][]string
}

// UpdateNodeSyncFull updates all runtime synchronization fields reported by a
// node, including NAT traversal, relay metadata and per-interface IPs.
// InterfaceIPs is only persisted when non-nil.
func (s *Store) UpdateNodeSyncFull(ctx context.Context, nodeID string, upd NodeSyncUpdate) error {
	localEndpoints, err := marshalStringList(upd.LocalEndpoints)
	if err != nil {
		return fmt.Errorf("store: encode node local_endpoints: %w", err)
	}
	hubLatencies, err := marshalInt64Map(upd.HubLatencies)
	if err != nil {
		return fmt.Errorf("store: encode node hub_latencies: %w", err)
	}
	var interfaceIPs any
	if upd.InterfaceIPs != nil {
		raw, err := marshalStringListMap(upd.InterfaceIPs)
		if err != nil {
			return fmt.Errorf("store: encode node interface_ips: %w", err)
		}
		interfaceIPs = raw
	}
	if upd.ConnectionMode == "" {
		upd.ConnectionMode = "direct"
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE nodes
		SET endpoint = ?, listen_port = ?, local_endpoints = ?, relay_port = ?,
			hub_latencies = ?, connection_mode = ?, relay_hub_id = ?,
			rx_bytes = ?, tx_bytes = ?, last_seen_at = ?,
			interface_ips = COALESCE(?, interface_ips)
		WHERE id = ?`,
		upd.Endpoint, upd.ListenPort, localEndpoints, upd.RelayPort,
		hubLatencies, upd.ConnectionMode, upd.RelayHubID,
		upd.RxBytes, upd.TxBytes, nowUnix(), interfaceIPs, nodeID)
	if err != nil {
		return fmt.Errorf("store: update node sync: %w", err)
	}
	return requireAffected(res, "node")
}

// UpdateNodeSync updates the legacy runtime synchronization fields reported by
// a node.
func (s *Store) UpdateNodeSync(ctx context.Context, nodeID, endpoint string, listenPort int, rxBytes, txBytes int64) error {
	return s.UpdateNodeSyncFull(ctx, nodeID, NodeSyncUpdate{
		Endpoint:   endpoint,
		ListenPort: listenPort,
		RxBytes:    rxBytes,
		TxBytes:    txBytes,
	})
}

// UpdateNode updates administrative node fields (name, authorized, tags,
// allowed_ips, hub designation and hub pin, exit node designation). Demoting a
// hub clears hub_node_id on all nodes in the same organization referencing it;
// demoting an exit node clears exit_node_id on all nodes in the same
// organization referencing it.
func (s *Store) UpdateNode(ctx context.Context, node *Node) error {
	if node == nil {
		return errors.New("store: nil node")
	}
	tags, err := marshalStringList(node.Tags)
	if err != nil {
		return fmt.Errorf("store: encode node tags: %w", err)
	}
	allowedIPs, err := marshalStringList(node.AllowedIPs)
	if err != nil {
		return fmt.Errorf("store: encode node allowed_ips: %w", err)
	}
	dnsResolvers, err := marshalStringList(node.DNSResolvers)
	if err != nil {
		return fmt.Errorf("store: encode node dns_resolvers: %w", err)
	}
	if node.DNSResolvers == nil {
		node.DNSResolvers = []string{}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin update node: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var orgID string
	if err := tx.QueryRowContext(ctx, `SELECT org_id FROM nodes WHERE id = ?`, node.ID).Scan(&orgID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		return fmt.Errorf("store: load node org for update: %w", err)
	}
	res, err := tx.ExecContext(ctx, `
		UPDATE nodes
		SET name = ?, authorized = ?, tags = ?, allowed_ips = ?, is_hub = ?, hub_node_id = ?,
			dns_enabled = ?, dns_resolvers = ?, is_exit_node = ?, exit_node_id = ?
		WHERE id = ?`,
		node.Name, boolToInt(node.Authorized), tags, allowedIPs,
		boolToInt(node.IsHub), nullString(node.HubNodeID),
		boolToInt(node.DNSEnabled), dnsResolvers,
		boolToInt(node.IsExitNode), nullString(node.ExitNodeID), node.ID)
	if err != nil {
		return fmt.Errorf("store: update node: %w", err)
	}
	if err := requireAffected(res, "node"); err != nil {
		return err
	}
	if !node.IsHub {
		if _, err := tx.ExecContext(ctx, `
			UPDATE nodes SET hub_node_id = NULL
			WHERE org_id = ? AND hub_node_id = ?`, orgID, node.ID); err != nil {
			return fmt.Errorf("store: clear spoke hub references: %w", err)
		}
	}
	if !node.IsExitNode {
		if _, err := tx.ExecContext(ctx, `
			UPDATE nodes SET exit_node_id = NULL
			WHERE org_id = ? AND exit_node_id = ?`, orgID, node.ID); err != nil {
			return fmt.Errorf("store: clear exit node references: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("store: commit update node: %w", err)
	}
	return nil
}

// DeleteNode removes a node.
func (s *Store) DeleteNode(ctx context.Context, nodeID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM nodes WHERE id = ?`, nodeID)
	if err != nil {
		return fmt.Errorf("store: delete node: %w", err)
	}
	return requireAffected(res, "node")
}
