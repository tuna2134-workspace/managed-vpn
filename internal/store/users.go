package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/google/uuid"
)

const userColumns = `id, username, email, COALESCE(password_hash, ''), is_system_admin, disabled,
	failed_login_count, locked_until, created_at, updated_at`

func scanUser(sc rowScanner) (*User, error) {
	var u User
	var isAdmin, disabled int
	if err := sc.Scan(
		&u.ID, &u.Username, &u.Email, &u.PasswordHash, &isAdmin, &disabled,
		&u.FailedLoginCount, &u.LockedUntil, &u.CreatedAt, &u.UpdatedAt,
	); err != nil {
		return nil, err
	}
	u.IsSystemAdmin = isAdmin != 0
	u.Disabled = disabled != 0
	return &u, nil
}

// CreateUser creates a new user. passwordHash may be empty for OIDC-only users.
func (s *Store) CreateUser(ctx context.Context, username, email, passwordHash string, isSystemAdmin bool) (*User, error) {
	now := nowUnix()
	return insertUser(ctx, s.db, username, email, passwordHash, isSystemAdmin, now)
}

type execQuerier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func insertUser(ctx context.Context, q execQuerier, username, email, passwordHash string, isSystemAdmin bool, now int64) (*User, error) {
	u := &User{
		ID:               uuid.NewString(),
		Username:         username,
		Email:            email,
		PasswordHash:     passwordHash,
		IsSystemAdmin:    isSystemAdmin,
		CreatedAt:        now,
		UpdatedAt:        now,
		FailedLoginCount: 0,
		LockedUntil:      0,
	}
	_, err := q.ExecContext(ctx, `
		INSERT INTO users (id, username, email, password_hash, is_system_admin, disabled,
			failed_login_count, locked_until, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, 0, 0, 0, ?, ?)`,
		u.ID, u.Username, u.Email, nullString(u.PasswordHash), boolToInt(u.IsSystemAdmin), now, now)
	if err != nil {
		return nil, fmt.Errorf("store: create user: %w", err)
	}
	return u, nil
}

// GetUserByID returns a user by primary key.
func (s *Store) GetUserByID(ctx context.Context, id string) (*User, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+userColumns+` FROM users WHERE id = ?`, id)
	u, err := scanUser(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: get user by id: %w", err)
	}
	return u, nil
}

// GetUserByIdentifier returns a user matching username or email.
func (s *Store) GetUserByIdentifier(ctx context.Context, identifier string) (*User, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+userColumns+` FROM users WHERE username = ? OR email = ? LIMIT 1`,
		identifier, identifier)
	u, err := scanUser(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: get user by identifier: %w", err)
	}
	return u, nil
}

// CountUsers returns the total number of users.
func (s *Store) CountUsers(ctx context.Context) (int, error) {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&n); err != nil {
		return 0, fmt.Errorf("store: count users: %w", err)
	}
	return n, nil
}

// InitAdminAndOrg atomically creates the initial system administrator and
// initial organization (with the admin as owner). It returns
// ErrAlreadyInitialized if any user already exists.
func (s *Store) InitAdminAndOrg(ctx context.Context, username, email, passwordHash, orgName string) (*User, *Organization, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("store: begin init: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
		return nil, nil, fmt.Errorf("store: count users during init: %w", err)
	}
	if count > 0 {
		return nil, nil, ErrAlreadyInitialized
	}

	now := nowUnix()
	user, err := insertUser(ctx, tx, username, email, passwordHash, true, now)
	if err != nil {
		return nil, nil, err
	}
	org, err := insertOrg(ctx, tx, orgName, "", "", "", now)
	if err != nil {
		return nil, nil, err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO org_members (org_id, user_id, role, created_at)
		VALUES (?, ?, 'owner', ?)`, org.ID, user.ID, now); err != nil {
		return nil, nil, fmt.Errorf("store: add initial org owner: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, fmt.Errorf("store: commit init: %w", err)
	}
	return user, org, nil
}

// UpdatePassword replaces a user's password hash and bumps updated_at.
func (s *Store) UpdatePassword(ctx context.Context, userID, passwordHash string) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?`,
		nullString(passwordHash), nowUnix(), userID)
	if err != nil {
		return fmt.Errorf("store: update password: %w", err)
	}
	return requireAffected(res, "user")
}

// RecordFailedLogin atomically increments failed_login_count, sets locked_until,
// and returns the new failed login count.
func (s *Store) RecordFailedLogin(ctx context.Context, userID string, lockedUntil int64) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("store: begin record failed login: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
		UPDATE users
		SET failed_login_count = failed_login_count + 1, locked_until = ?, updated_at = ?
		WHERE id = ?`, lockedUntil, nowUnix(), userID)
	if err != nil {
		return 0, fmt.Errorf("store: record failed login: %w", err)
	}
	if err := requireAffected(res, "user"); err != nil {
		return 0, err
	}
	var count int
	if err := tx.QueryRowContext(ctx, `SELECT failed_login_count FROM users WHERE id = ?`, userID).Scan(&count); err != nil {
		return 0, fmt.Errorf("store: read failed login count: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("store: commit record failed login: %w", err)
	}
	return count, nil
}

// ResetFailedLogin clears failed_login_count and locked_until.
func (s *Store) ResetFailedLogin(ctx context.Context, userID string) error {
	res, err := s.db.ExecContext(ctx, `
		UPDATE users SET failed_login_count = 0, locked_until = 0, updated_at = ? WHERE id = ?`,
		nowUnix(), userID)
	if err != nil {
		return fmt.Errorf("store: reset failed login: %w", err)
	}
	return requireAffected(res, "user")
}

func requireAffected(res sql.Result, entity string) error {
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: rows affected: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

const federatedColumns = `id, user_id, provider_id, issuer, subject, email, created_at`

func scanFederated(sc rowScanner) (*FederatedIdentity, error) {
	var fi FederatedIdentity
	if err := sc.Scan(&fi.ID, &fi.UserID, &fi.ProviderID, &fi.Issuer, &fi.Subject, &fi.Email, &fi.CreatedAt); err != nil {
		return nil, err
	}
	return &fi, nil
}

// CreateFederatedIdentity links a user to an external (issuer, subject).
func (s *Store) CreateFederatedIdentity(ctx context.Context, fi *FederatedIdentity) (*FederatedIdentity, error) {
	if fi == nil {
		return nil, errors.New("store: nil federated identity")
	}
	if fi.ID == "" {
		fi.ID = uuid.NewString()
	}
	if fi.CreatedAt == 0 {
		fi.CreatedAt = nowUnix()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO federated_identities (id, user_id, provider_id, issuer, subject, email, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		fi.ID, fi.UserID, fi.ProviderID, fi.Issuer, fi.Subject, fi.Email, fi.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("store: create federated identity: %w", err)
	}
	return fi, nil
}

// GetFederatedIdentityByIssuerSub looks up an identity by (issuer, subject).
func (s *Store) GetFederatedIdentityByIssuerSub(ctx context.Context, issuer, subject string) (*FederatedIdentity, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+federatedColumns+` FROM federated_identities WHERE issuer = ? AND subject = ?`,
		issuer, subject)
	fi, err := scanFederated(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: get federated identity: %w", err)
	}
	return fi, nil
}

// GetByIssuerSub is an alias for GetFederatedIdentityByIssuerSub.
func (s *Store) GetByIssuerSub(ctx context.Context, issuer, subject string) (*FederatedIdentity, error) {
	return s.GetFederatedIdentityByIssuerSub(ctx, issuer, subject)
}

// ListFederatedIdentitiesByUser returns all identities linked to a user.
func (s *Store) ListFederatedIdentitiesByUser(ctx context.Context, userID string) ([]FederatedIdentity, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+federatedColumns+` FROM federated_identities WHERE user_id = ? ORDER BY created_at, id`, userID)
	if err != nil {
		return nil, fmt.Errorf("store: list federated identities: %w", err)
	}
	defer rows.Close()

	out := []FederatedIdentity{}
	for rows.Next() {
		fi, err := scanFederated(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan federated identity: %w", err)
		}
		out = append(out, *fi)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate federated identities: %w", err)
	}
	return out, nil
}

// ListByUser is an alias for ListFederatedIdentitiesByUser.
func (s *Store) ListByUser(ctx context.Context, userID string) ([]FederatedIdentity, error) {
	return s.ListFederatedIdentitiesByUser(ctx, userID)
}

// DeleteFederatedIdentity unlinks an identity by its ID.
func (s *Store) DeleteFederatedIdentity(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM federated_identities WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("store: delete federated identity: %w", err)
	}
	return requireAffected(res, "federated identity")
}

const oidcProviderColumns = `id, name, issuer_url, client_id, client_secret, scopes,
	allow_jit_provisioning, COALESCE(default_org_id, ''), enabled, created_at`

func scanOIDCProvider(sc rowScanner) (*OIDCProvider, error) {
	var p OIDCProvider
	var allowJIT, enabled int
	if err := sc.Scan(
		&p.ID, &p.Name, &p.IssuerURL, &p.ClientID, &p.ClientSecret, &p.Scopes,
		&allowJIT, &p.DefaultOrgID, &enabled, &p.CreatedAt,
	); err != nil {
		return nil, err
	}
	p.AllowJITProvisioning = allowJIT != 0
	p.Enabled = enabled != 0
	return &p, nil
}

// CreateOIDCProvider creates a new OIDC provider.
func (s *Store) CreateOIDCProvider(ctx context.Context, p *OIDCProvider) (*OIDCProvider, error) {
	if p == nil {
		return nil, errors.New("store: nil OIDC provider")
	}
	if p.ID == "" {
		p.ID = uuid.NewString()
	}
	if p.Scopes == "" {
		p.Scopes = "openid profile email"
	}
	if p.CreatedAt == 0 {
		p.CreatedAt = nowUnix()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO oidc_providers (id, name, issuer_url, client_id, client_secret, scopes,
			allow_jit_provisioning, default_org_id, enabled, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.ID, p.Name, p.IssuerURL, p.ClientID, p.ClientSecret, p.Scopes,
		boolToInt(p.AllowJITProvisioning), nullString(p.DefaultOrgID), boolToInt(p.Enabled), p.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("store: create OIDC provider: %w", err)
	}
	return p, nil
}

// GetOIDCProviderByID returns a provider by ID.
func (s *Store) GetOIDCProviderByID(ctx context.Context, id string) (*OIDCProvider, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+oidcProviderColumns+` FROM oidc_providers WHERE id = ?`, id)
	p, err := scanOIDCProvider(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: get OIDC provider: %w", err)
	}
	return p, nil
}

// GetOIDCProviderByIssuer returns a provider by its unique issuer URL.
func (s *Store) GetOIDCProviderByIssuer(ctx context.Context, issuerURL string) (*OIDCProvider, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+oidcProviderColumns+` FROM oidc_providers WHERE issuer_url = ?`, issuerURL)
	p, err := scanOIDCProvider(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: get OIDC provider by issuer: %w", err)
	}
	return p, nil
}

// ListOIDCProviders returns all providers ordered by name.
func (s *Store) ListOIDCProviders(ctx context.Context) ([]OIDCProvider, error) {
	return s.listOIDCProviders(ctx, false)
}

// ListEnabledOIDCProviders returns only enabled providers.
func (s *Store) ListEnabledOIDCProviders(ctx context.Context) ([]OIDCProvider, error) {
	return s.listOIDCProviders(ctx, true)
}

func (s *Store) listOIDCProviders(ctx context.Context, onlyEnabled bool) ([]OIDCProvider, error) {
	query := `SELECT ` + oidcProviderColumns + ` FROM oidc_providers`
	if onlyEnabled {
		query += ` WHERE enabled = 1`
	}
	query += ` ORDER BY name, id`
	rows, err := s.db.QueryContext(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("store: list OIDC providers: %w", err)
	}
	defer rows.Close()

	out := []OIDCProvider{}
	for rows.Next() {
		p, err := scanOIDCProvider(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan OIDC provider: %w", err)
		}
		out = append(out, *p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate OIDC providers: %w", err)
	}
	return out, nil
}

// UpdateOIDCProvider updates all mutable fields of a provider.
func (s *Store) UpdateOIDCProvider(ctx context.Context, p *OIDCProvider) error {
	if p == nil {
		return errors.New("store: nil OIDC provider")
	}
	if p.Scopes == "" {
		p.Scopes = "openid profile email"
	}
	res, err := s.db.ExecContext(ctx, `
		UPDATE oidc_providers
		SET name = ?, issuer_url = ?, client_id = ?, client_secret = ?, scopes = ?,
			allow_jit_provisioning = ?, default_org_id = ?, enabled = ?
		WHERE id = ?`,
		p.Name, p.IssuerURL, p.ClientID, p.ClientSecret, p.Scopes,
		boolToInt(p.AllowJITProvisioning), nullString(p.DefaultOrgID), boolToInt(p.Enabled), p.ID)
	if err != nil {
		return fmt.Errorf("store: update OIDC provider: %w", err)
	}
	return requireAffected(res, "OIDC provider")
}

// DeleteOIDCProvider deletes a provider by ID. Cascading deletes remove its
// federated identities.
func (s *Store) DeleteOIDCProvider(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM oidc_providers WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("store: delete OIDC provider: %w", err)
	}
	return requireAffected(res, "OIDC provider")
}
