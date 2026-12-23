package store

import (
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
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
	token_hash, mesh_ip, endpoint, listen_port, allowed_ips, tags, authorized,
	ephemeral, last_seen_at, rx_bytes, tx_bytes, created_at`

func scanNode(sc rowScanner) (*Node, error) {
	var n Node
	var authorized, ephemeral int
	var allowedRaw, tagsRaw string
	if err := sc.Scan(
		&n.ID, &n.OrgID, &n.UserID, &n.Name, &n.Hostname, &n.PublicKey,
		&n.TokenHash, &n.MeshIP, &n.Endpoint, &n.ListenPort, &allowedRaw, &tagsRaw,
		&authorized, &ephemeral, &n.LastSeenAt, &n.RxBytes, &n.TxBytes, &n.CreatedAt,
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
	n.AllowedIPs = allowed
	n.Tags = tags
	n.Authorized = authorized != 0
	n.Ephemeral = ephemeral != 0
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
			mesh_ip, endpoint, listen_port, allowed_ips, tags, authorized, ephemeral,
			last_seen_at, rx_bytes, tx_bytes, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		node.ID, node.OrgID, nullString(node.UserID), node.Name, node.Hostname,
		node.PublicKey, node.TokenHash, node.MeshIP, node.Endpoint, node.ListenPort,
		allowedIPs, tags, boolToInt(node.Authorized), boolToInt(node.Ephemeral),
		node.LastSeenAt, node.RxBytes, node.TxBytes, node.CreatedAt)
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
			mesh_ip, endpoint, listen_port, allowed_ips, tags, authorized, ephemeral,
			last_seen_at, rx_bytes, tx_bytes, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		node.ID, node.OrgID, nullString(node.UserID), node.Name, node.Hostname,
		node.PublicKey, node.TokenHash, node.MeshIP, node.Endpoint, node.ListenPort,
		allowedIPs, tags, boolToInt(node.Authorized), boolToInt(node.Ephemeral),
		node.LastSeenAt, node.RxBytes, node.TxBytes, node.CreatedAt)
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

// ListActivePeersForNode returns authorized nodes in the same organization as
// nodeID, excluding nodeID itself.
func (s *Store) ListActivePeersForNode(ctx context.Context, nodeID string) ([]Node, error) {
	var orgID string
	if err := s.db.QueryRowContext(ctx, `SELECT org_id FROM nodes WHERE id = ?`, nodeID).Scan(&orgID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("store: load node org for peers: %w", err)
	}
	return queryNodes(ctx, s.db, `
		SELECT `+nodeColumns+` FROM nodes
		WHERE org_id = ? AND id <> ? AND authorized = 1
		ORDER BY created_at, id`, orgID, nodeID)
}

// UpdateNodeSync updates runtime synchronization fields reported by a node.
func (s *Store) UpdateNodeSync(ctx context.Context, nodeID, endpoint string, listenPort int, rxBytes, txBytes int64) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE nodes
		SET endpoint = ?, listen_port = ?, rx_bytes = ?, tx_bytes = ?, last_seen_at = ?
		WHERE id = ?`,
		endpoint, listenPort, rxBytes, txBytes, nowUnix(), nodeID)
	if err != nil {
		return fmt.Errorf("store: update node sync: %w", err)
	}
	return requireAffected(res, "node")
}

// UpdateNode updates administrative node fields (name, authorized, tags,
// allowed_ips).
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
	res, err := s.db.ExecContext(ctx, `
		UPDATE nodes
		SET name = ?, authorized = ?, tags = ?, allowed_ips = ?
		WHERE id = ?`,
		node.Name, boolToInt(node.Authorized), tags, allowedIPs, node.ID)
	if err != nil {
		return fmt.Errorf("store: update node: %w", err)
	}
	return requireAffected(res, "node")
}

// DeleteNode removes a node.
func (s *Store) DeleteNode(ctx context.Context, nodeID string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM nodes WHERE id = ?`, nodeID)
	if err != nil {
		return fmt.Errorf("store: delete node: %w", err)
	}
	return requireAffected(res, "node")
}
