package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/google/uuid"
)

// InsertAuditLog appends a security audit log entry. ID and CreatedAt are
// populated on the supplied entry if unset.
func (s *Store) InsertAuditLog(ctx context.Context, entry *AuditLog) error {
	if entry == nil {
		return errors.New("store: nil audit log")
	}
	if entry.ID == "" {
		entry.ID = uuid.NewString()
	}
	if entry.CreatedAt == 0 {
		entry.CreatedAt = nowUnix()
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO audit_logs (id, actor_user_id, session_hash, event_type, ip_address, detail, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		entry.ID, nullString(entry.ActorUserID), nullString(entry.SessionHash),
		entry.EventType, entry.IPAddress, entry.Detail, entry.CreatedAt)
	if err != nil {
		return fmt.Errorf("store: insert audit log: %w", err)
	}
	return nil
}

const auditColumns = `id, COALESCE(actor_user_id, ''), COALESCE(session_hash, ''),
	event_type, ip_address, detail, created_at`

// ListRecentAuditLogs returns the most recent audit entries, newest first.
func (s *Store) ListRecentAuditLogs(ctx context.Context, limit int) ([]AuditLog, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT `+auditColumns+` FROM audit_logs
		ORDER BY created_at DESC, rowid DESC
		LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("store: list audit logs: %w", err)
	}
	defer rows.Close()

	out := []AuditLog{}
	for rows.Next() {
		var l AuditLog
		if err := rows.Scan(
			&l.ID, &l.ActorUserID, &l.SessionHash, &l.EventType,
			&l.IPAddress, &l.Detail, &l.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("store: scan audit log: %w", err)
		}
		out = append(out, l)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("store: iterate audit logs: %w", err)
	}
	return out, nil
}
