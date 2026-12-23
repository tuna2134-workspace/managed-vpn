package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/tuna2134-workspace/managed-vpn/internal/store"
)

// Session cookie names. The __Host- prefix requires Secure, Path=/ and no
// Domain attribute (enforced by the Set-Cookie helper below).
const (
	SessionCookieName       = "sid"
	SecureSessionCookieName = "__Host-sid"
)

// ErrInvalidSession is returned whenever a browser session cookie is missing,
// malformed, unknown, revoked, or expired.
var ErrInvalidSession = errors.New("auth: invalid session")

// SessionManager handles split-token browser sessions stored server-side.
type SessionManager struct {
	Store           *store.Store
	SecureCookies   bool
	IdleTimeout     time.Duration
	AbsoluteTimeout time.Duration
	// Now is injectable for tests; defaults to time.Now.
	Now func() time.Time
}

// NewSessionManager constructs a SessionManager with the configured timeouts.
func NewSessionManager(st *store.Store, secureCookies bool, idleTimeout, absoluteTimeout time.Duration) *SessionManager {
	if idleTimeout <= 0 {
		idleTimeout = 30 * time.Minute
	}
	if absoluteTimeout <= 0 {
		absoluteTimeout = 8 * time.Hour
	}
	return &SessionManager{
		Store:           st,
		SecureCookies:   secureCookies,
		IdleTimeout:     idleTimeout,
		AbsoluteTimeout: absoluteTimeout,
		Now:             time.Now,
	}
}

func (m *SessionManager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// CookieName returns the session cookie name for the current security mode.
func (m *SessionManager) CookieName() string {
	if m.SecureCookies {
		return SecureSessionCookieName
	}
	return SessionCookieName
}

// GenerateSessionToken generates a random 128-bit session ID and 256-bit
// verifier, both base64url encoded, and returns the cookie token
// "<session_id>.<verifier>" together with the SHA-256 hex hash of the verifier
// (the only part that is persisted).
func GenerateSessionToken() (sessionID, verifier, verifierHash, token string, err error) {
	idBytes := make([]byte, 16)
	if _, err = rand.Read(idBytes); err != nil {
		return "", "", "", "", fmt.Errorf("auth: generate session id: %w", err)
	}
	verBytes := make([]byte, 32)
	if _, err = rand.Read(verBytes); err != nil {
		return "", "", "", "", fmt.Errorf("auth: generate session verifier: %w", err)
	}
	sessionID = base64.RawURLEncoding.EncodeToString(idBytes)
	verifier = base64.RawURLEncoding.EncodeToString(verBytes)
	verifierHash = hashVerifier(verifier)
	token = sessionID + "." + verifier
	return sessionID, verifier, verifierHash, token, nil
}

func hashVerifier(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return hex.EncodeToString(sum[:])
}

func parseSessionToken(token string) (sessionID, verifier string, ok bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", false
	}
	return parts[0], parts[1], true
}

// CreateSession creates a new server-side session for userID, sets the session
// cookie on w, and returns the stored session.
func (m *SessionManager) CreateSession(ctx context.Context, w http.ResponseWriter, r *http.Request, userID string) (*store.Session, error) {
	sessionID, _, verifierHash, token, err := GenerateSessionToken()
	if err != nil {
		return nil, err
	}
	now := m.now()
	expires := now.Add(m.AbsoluteTimeout)
	sess := &store.Session{
		ID:           sessionID,
		UserID:       userID,
		VerifierHash: verifierHash,
		IPAddress:    ClientIP(r),
		UserAgent:    r.UserAgent(),
		CreatedAt:    now.Unix(),
		LastSeenAt:   now.Unix(),
		ExpiresAt:    expires.Unix(),
		Revoked:      false,
	}
	if _, err := m.Store.CreateSession(ctx, sess); err != nil {
		return nil, err
	}
	m.SetSessionCookie(w, token, expires)
	return sess, nil
}

// RotateSession revokes oldSessionID (if non-empty) and creates a fresh session
// for userID, setting a new cookie and therefore regenerating the session ID.
func (m *SessionManager) RotateSession(ctx context.Context, w http.ResponseWriter, r *http.Request, oldSessionID, userID string) (*store.Session, error) {
	if oldSessionID != "" {
		if err := m.Store.RevokeSession(ctx, oldSessionID); err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
	}
	return m.CreateSession(ctx, w, r, userID)
}

// SetSessionCookie writes the session cookie with hardened attributes.
func (m *SessionManager) SetSessionCookie(w http.ResponseWriter, token string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     m.CookieName(),
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		Secure:   m.SecureCookies,
		SameSite: http.SameSiteLaxMode,
		Expires:  expires,
		MaxAge:   int(expires.Sub(m.now()).Seconds()),
	})
}

// ClearSessionCookie instructs the browser to delete the session cookie.
func (m *SessionManager) ClearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     m.CookieName(),
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   m.SecureCookies,
		SameSite: http.SameSiteLaxMode,
		Expires:  time.Unix(1, 0).UTC(),
		MaxAge:   -1,
	})
}

// TokenFromRequest extracts the raw session cookie token. It ONLY reads the
// session cookie: URL query parameters and Authorization headers are ignored.
func (m *SessionManager) TokenFromRequest(r *http.Request) (string, bool) {
	c, err := r.Cookie(m.CookieName())
	if err != nil || c == nil || c.Value == "" {
		return "", false
	}
	return c.Value, true
}

// SessionIDFromRequest returns the unverified session ID portion of the cookie
// (or "" if missing). Used for audit correlation and logout cleanup.
func (m *SessionManager) SessionIDFromRequest(r *http.Request) string {
	token, ok := m.TokenFromRequest(r)
	if !ok {
		return ""
	}
	id, _, ok := parseSessionToken(token)
	if !ok {
		return ""
	}
	return id
}

// ValidateSession validates the browser session cookie on r. It checks the
// verifier hash in constant time, revocation status, absolute expiry and idle
// timeout. Expired/revoked sessions are revoked server-side and rejected with
// ErrInvalidSession. Valid sessions have last_seen_at touched and the
// associated user returned.
func (m *SessionManager) ValidateSession(ctx context.Context, r *http.Request) (*store.Session, *store.User, error) {
	token, ok := m.TokenFromRequest(r)
	if !ok {
		return nil, nil, ErrInvalidSession
	}
	sessionID, verifier, ok := parseSessionToken(token)
	if !ok {
		return nil, nil, ErrInvalidSession
	}
	sess, err := m.Store.GetSessionByID(ctx, sessionID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil, ErrInvalidSession
		}
		return nil, nil, err
	}
	expectedHash := hashVerifier(verifier)
	if subtle.ConstantTimeCompare([]byte(expectedHash), []byte(sess.VerifierHash)) != 1 {
		return nil, nil, ErrInvalidSession
	}

	now := m.now()
	nowUnix := now.Unix()
	if sess.Revoked || nowUnix >= sess.ExpiresAt ||
		nowUnix-sess.LastSeenAt > int64(m.IdleTimeout.Seconds()) {
		if !sess.Revoked {
			_ = m.Store.RevokeSession(ctx, sess.ID)
		}
		return nil, nil, ErrInvalidSession
	}

	user, err := m.Store.GetUserByID(ctx, sess.UserID)
	if err != nil {
		_ = m.Store.RevokeSession(ctx, sess.ID)
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil, ErrInvalidSession
		}
		return nil, nil, err
	}
	if user.Disabled {
		_ = m.Store.RevokeSession(ctx, sess.ID)
		return nil, nil, ErrInvalidSession
	}

	if err := m.Store.TouchSession(ctx, sess.ID, nowUnix); err != nil {
		return nil, nil, err
	}
	sess.LastSeenAt = nowUnix
	return sess, user, nil
}

// RevokeSessionFromRequest validates and revokes the session referenced by the
// request cookie, if any. It returns the session ID that was revoked (or "").
func (m *SessionManager) RevokeSessionFromRequest(ctx context.Context, r *http.Request) string {
	token, ok := m.TokenFromRequest(r)
	if !ok {
		return ""
	}
	sessionID, verifier, ok := parseSessionToken(token)
	if !ok {
		return ""
	}
	sess, err := m.Store.GetSessionByID(ctx, sessionID)
	if err != nil {
		return ""
	}
	expectedHash := hashVerifier(verifier)
	if subtle.ConstantTimeCompare([]byte(expectedHash), []byte(sess.VerifierHash)) != 1 {
		return ""
	}
	_ = m.Store.RevokeSession(ctx, sess.ID)
	return sess.ID
}

// AuditSessionHash returns the first 16 hex characters of
// SHA-256(salt + ":" + sessionID) so raw session IDs are never logged.
func AuditSessionHash(salt, sessionID string) string {
	sum := sha256.Sum256([]byte(salt + ":" + sessionID))
	return hex.EncodeToString(sum[:])[:16]
}

// ClientIP extracts the remote peer IP from r.RemoteAddr.
func ClientIP(r *http.Request) string {
	if r == nil {
		return ""
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		return strings.TrimSpace(r.RemoteAddr)
	}
	return host
}
