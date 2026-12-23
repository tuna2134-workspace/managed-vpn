package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
)

const sessionColumns = `id, user_id, verifier_hash, ip_address, user_agent,
	created_at, last_seen_at, expires_at, revoked`

func scanSession(sc rowScanner) (*Session, error) {
	var sess Session
	var revoked int
	if err := sc.Scan(
		&sess.ID, &sess.UserID, &sess.VerifierHash, &sess.IPAddress, &sess.UserAgent,
		&sess.CreatedAt, &sess.LastSeenAt, &sess.ExpiresAt, &revoked,
	); err != nil {
		return nil, err
	}
	sess.Revoked = revoked != 0
	return &sess, nil
}

// CreateSession stores a new session. If ID is empty, a random 128-bit
// base64url session ID is generated.
func (s *Store) CreateSession(ctx context.Context, sess *Session) (*Session, error) {
	if sess == nil {
		return nil, errors.New("store: nil session")
	}
	if sess.ID == "" {
		id, err := randomSessionID()
		if err != nil {
			return nil, err
		}
		sess.ID = id
	}
	now := nowUnix()
	if sess.CreatedAt == 0 {
		sess.CreatedAt = now
	}
	if sess.LastSeenAt == 0 {
		sess.LastSeenAt = sess.CreatedAt
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO sessions (id, user_id, verifier_hash, ip_address, user_agent,
			created_at, last_seen_at, expires_at, revoked)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		sess.ID, sess.UserID, sess.VerifierHash, sess.IPAddress, sess.UserAgent,
		sess.CreatedAt, sess.LastSeenAt, sess.ExpiresAt, boolToInt(sess.Revoked))
	if err != nil {
		return nil, fmt.Errorf("store: create session: %w", err)
	}
	return sess, nil
}

func randomSessionID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("store: generate session id: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// GetSessionByID returns a session by its ID (including revoked/expired rows so
// callers can distinguish reasons for invalidity).
func (s *Store) GetSessionByID(ctx context.Context, id string) (*Session, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+sessionColumns+` FROM sessions WHERE id = ?`, id)
	sess, err := scanSession(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: get session: %w", err)
	}
	return sess, nil
}

// TouchSession updates last_seen_at to the current time. An optional Unix
// timestamp may be supplied instead of the current time.
func (s *Store) TouchSession(ctx context.Context, id string, nowUnixArg ...int64) error {
	now := nowUnix()
	if len(nowUnixArg) > 0 {
		now = nowUnixArg[0]
	}
	res, err := s.db.ExecContext(ctx, `UPDATE sessions SET last_seen_at = ? WHERE id = ?`, now, id)
	if err != nil {
		return fmt.Errorf("store: touch session: %w", err)
	}
	return requireAffected(res, "session")
}

// RevokeSession marks a session as revoked.
func (s *Store) RevokeSession(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE sessions SET revoked = 1 WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("store: revoke session: %w", err)
	}
	return requireAffected(res, "session")
}

// RevokeOtherUserSessions revokes every active session for userID except
// keepSessionID.
func (s *Store) RevokeOtherUserSessions(ctx context.Context, userID, keepSessionID string) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE sessions SET revoked = 1
		WHERE user_id = ? AND id <> ? AND revoked = 0`, userID, keepSessionID)
	if err != nil {
		return fmt.Errorf("store: revoke other sessions: %w", err)
	}
	return nil
}

// RevokeAllUserSessions revokes every active session for userID.
func (s *Store) RevokeAllUserSessions(ctx context.Context, userID string) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE sessions SET revoked = 1 WHERE user_id = ? AND revoked = 0`, userID)
	if err != nil {
		return fmt.Errorf("store: revoke all user sessions: %w", err)
	}
	return nil
}

// ListActiveUserSessions returns non-revoked, unexpired sessions for userID.
// An optional Unix timestamp may be supplied for "now".
func (s *Store) ListActiveUserSessions(ctx context.Context, userID string, nowUnixArg ...int64) ([]Session, error) {
	now := nowUnix()
	if len(nowUnixArg) > 0 {
		now = nowUnixArg[0]
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+sessionColumns+`
		FROM sessions
		WHERE user_id = ? AND revoked = 0 AND expires_at > ?
		ORDER BY last_seen_at DESC, created_at DESC, id`, userID, now)
	if err != nil {
		return nil, fmt.Errorf("store: list active sessions: %w", err)
	}
	defer rows.Close()

	out := []Session{}
	for rows.Next() {
		sess, err := scanSession(rows)
		if err != nil {
			return nil, fmt.Errorf("store: scan session: %w", err)
		}
		out = append(out, *sess)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate sessions: %w", err)
	}
	return out, nil
}
