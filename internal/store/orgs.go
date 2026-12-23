package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/google/uuid"
)

const (
	meshCIDRBase    = uint32(100)<<24 | uint32(64)<<16 // 100.64.0.0
	meshCIDRSubnets = 1 << 14                          // /10 -> /24 = 16384 subnets
)

type txQuerier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

const orgColumns = `id, name, slug, cidr, dns_domain, topology_mode, created_at`

func scanOrg(sc rowScanner) (*Organization, error) {
	var o Organization
	if err := sc.Scan(&o.ID, &o.Name, &o.Slug, &o.CIDR, &o.DNSDomain, &o.TopologyMode, &o.CreatedAt); err != nil {
		return nil, err
	}
	return &o, nil
}

// CreateOrg creates an organization. If slug is empty it is derived from name.
// If cidr is empty the next unused /24 subnet from 100.64.0.0/10 is allocated.
// If dnsDomain is empty it defaults to "<slug>.mesh".
func (s *Store) CreateOrg(ctx context.Context, name, slug, cidr, dnsDomain string) (*Organization, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("store: begin create org: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	org, err := insertOrg(ctx, tx, name, slug, cidr, dnsDomain, nowUnix())
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("store: commit create org: %w", err)
	}
	return org, nil
}

func insertOrg(ctx context.Context, q txQuerier, name, slug, cidr, dnsDomain string, now int64) (*Organization, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("store: organization name is required")
	}
	slug = strings.TrimSpace(slug)
	if slug == "" {
		base := slugify(name)
		slug = base
		for i := 2; ; i++ {
			var exists int
			if err := q.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM organizations WHERE slug = ?`, slug).Scan(&exists); err != nil {
				return nil, fmt.Errorf("store: check org slug: %w", err)
			}
			if exists == 0 {
				break
			}
			slug = fmt.Sprintf("%s-%d", base, i)
		}
	}

	if cidr == "" {
		allocated, err := allocateOrgCIDR(ctx, q)
		if err != nil {
			return nil, err
		}
		cidr = allocated
	} else {
		ip, ipnet, err := net.ParseCIDR(strings.TrimSpace(cidr))
		if err != nil || ip.To4() == nil {
			return nil, fmt.Errorf("store: invalid IPv4 CIDR %q", cidr)
		}
		cidr = ipnet.String()
	}

	dnsDomain = strings.TrimSpace(dnsDomain)
	if dnsDomain == "" {
		dnsDomain = slug + ".mesh"
	}

	org := &Organization{
		ID:           uuid.NewString(),
		Name:         name,
		Slug:         slug,
		CIDR:         cidr,
		DNSDomain:    dnsDomain,
		TopologyMode: "mesh",
		CreatedAt:    now,
	}
	_, err := q.ExecContext(ctx, `
		INSERT INTO organizations (id, name, slug, cidr, dns_domain, topology_mode, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		org.ID, org.Name, org.Slug, org.CIDR, org.DNSDomain, org.TopologyMode, org.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("store: create organization: %w", err)
	}
	return org, nil
}

func allocateOrgCIDR(ctx context.Context, q txQuerier) (string, error) {
	rows, err := q.QueryContext(ctx, `SELECT cidr FROM organizations`)
	if err != nil {
		return "", fmt.Errorf("store: list used org CIDRs: %w", err)
	}
	used := make(map[string]struct{})
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			rows.Close()
			return "", fmt.Errorf("store: scan org CIDR: %w", err)
		}
		used[c] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return "", fmt.Errorf("store: iterate org CIDRs: %w", err)
	}
	rows.Close()

	for i := uint32(1); i < meshCIDRSubnets; i++ {
		addr := meshCIDRBase + (i << 8)
		cidr := fmt.Sprintf("%d.%d.%d.0/24",
			byte(addr>>24), byte(addr>>16), byte(addr>>8))
		if _, ok := used[cidr]; !ok {
			return cidr, nil
		}
	}
	return "", ErrNoAvailableCIDR
}

// GetOrgByID returns an organization by ID.
func (s *Store) GetOrgByID(ctx context.Context, id string) (*Organization, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+orgColumns+` FROM organizations WHERE id = ?`, id)
	o, err := scanOrg(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: get org: %w", err)
	}
	return o, nil
}

// GetOrgBySlug returns an organization by unique slug.
func (s *Store) GetOrgBySlug(ctx context.Context, slug string) (*Organization, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+orgColumns+` FROM organizations WHERE slug = ?`, slug)
	o, err := scanOrg(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: get org by slug: %w", err)
	}
	return o, nil
}

func queryOrgs(ctx context.Context, q interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}, query string, args ...any) ([]Organization, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list orgs: %w", err)
	}
	defer rows.Close()

	out := []Organization{}
	for rows.Next() {
		o, err := scanOrg(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan org: %w", err)
		}
		out = append(out, *o)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate orgs: %w", err)
	}
	return out, nil
}

// ListUserOrgs returns organizations the user is a member of.
func (s *Store) ListUserOrgs(ctx context.Context, userID string) ([]Organization, error) {
	return queryOrgs(ctx, s.db, `
		SELECT o.id, o.name, o.slug, o.cidr, o.dns_domain, o.topology_mode, o.created_at
		FROM organizations o
		JOIN org_members m ON m.org_id = o.id
		WHERE m.user_id = ?
		ORDER BY o.created_at, o.id`, userID)
}

// UpdateOrg updates an organization's name and topology mode.
func (s *Store) UpdateOrg(ctx context.Context, orgID, name, topologyMode string) (*Organization, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("store: organization name is required")
	}
	if topologyMode != "mesh" && topologyMode != "hub-spoke" {
		return nil, fmt.Errorf("store: invalid topology mode %q", topologyMode)
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE organizations SET name = ?, topology_mode = ? WHERE id = ?`,
		name, topologyMode, orgID)
	if err != nil {
		return nil, fmt.Errorf("store: update organization: %w", err)
	}
	if err := requireAffected(res, "organization"); err != nil {
		return nil, err
	}
	org, err := s.GetOrgByID(ctx, orgID)
	if err != nil {
		return nil, err
	}
	return org, nil
}

// ListAllOrgs returns every organization.
func (s *Store) ListAllOrgs(ctx context.Context) ([]Organization, error) {
	return queryOrgs(ctx, s.db, `SELECT `+orgColumns+` FROM organizations ORDER BY created_at, id`)
}

func validRole(role string) bool {
	return role == "owner" || role == "admin" || role == "member"
}

const memberColumns = `m.org_id, m.user_id, m.role, m.created_at,
	COALESCE(u.username, ''), COALESCE(u.email, '')`

func scanMember(sc rowScanner) (*OrgMember, error) {
	var m OrgMember
	if err := sc.Scan(&m.OrgID, &m.UserID, &m.Role, &m.CreatedAt, &m.Username, &m.Email); err != nil {
		return nil, err
	}
	return &m, nil
}

// GetMembership returns a user's membership in an organization.
func (s *Store) GetMembership(ctx context.Context, orgID, userID string) (*OrgMember, error) {
	row := s.db.QueryRowContext(ctx, `
		SELECT `+memberColumns+`
		FROM org_members m
		LEFT JOIN users u ON u.id = m.user_id
		WHERE m.org_id = ? AND m.user_id = ?`, orgID, userID)
	m, err := scanMember(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: get membership: %w", err)
	}
	return m, nil
}

// AddMember adds a user to an organization with the given role.
func (s *Store) AddMember(ctx context.Context, orgID, userID, role string) (*OrgMember, error) {
	if !validRole(role) {
		return nil, fmt.Errorf("store: invalid role %q", role)
	}
	now := nowUnix()
	if _, err := s.db.ExecContext(ctx, `
		INSERT INTO org_members (org_id, user_id, role, created_at)
		VALUES (?, ?, ?, ?)`, orgID, userID, role, now); err != nil {
		return nil, fmt.Errorf("store: add member: %w", err)
	}
	m := &OrgMember{OrgID: orgID, UserID: userID, Role: role, CreatedAt: now}
	if user, err := s.GetUserByID(ctx, userID); err == nil {
		m.Username = user.Username
		m.Email = user.Email
	}
	return m, nil
}

// UpdateMemberRole changes a member's role.
func (s *Store) UpdateMemberRole(ctx context.Context, orgID, userID, role string) error {
	if !validRole(role) {
		return fmt.Errorf("store: invalid role %q", role)
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE org_members SET role = ? WHERE org_id = ? AND user_id = ?`,
		role, orgID, userID)
	if err != nil {
		return fmt.Errorf("store: update member role: %w", err)
	}
	return requireAffected(res, "membership")
}

// RemoveMember removes a user from an organization.
func (s *Store) RemoveMember(ctx context.Context, orgID, userID string) error {
	res, err := s.db.ExecContext(ctx, `
		DELETE FROM org_members WHERE org_id = ? AND user_id = ?`, orgID, userID)
	if err != nil {
		return fmt.Errorf("store: remove member: %w", err)
	}
	return requireAffected(res, "membership")
}

// ListMembers returns organization members with user display fields.
func (s *Store) ListMembers(ctx context.Context, orgID string) ([]OrgMember, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+memberColumns+`
		FROM org_members m
		LEFT JOIN users u ON u.id = m.user_id
		WHERE m.org_id = ?
		ORDER BY m.created_at, m.user_id`, orgID)
	if err != nil {
		return nil, fmt.Errorf("store: list members: %w", err)
	}
	defer rows.Close()

	out := []OrgMember{}
	for rows.Next() {
		m, err := scanMember(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan member: %w", err)
		}
		out = append(out, *m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate members: %w", err)
	}
	return out, nil
}
