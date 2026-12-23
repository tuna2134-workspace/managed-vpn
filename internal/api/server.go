// Package api implements the control plane HTTP API and SPA server.
package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/tuna2134-workspace/managed-vpn/internal/auth"
	"github.com/tuna2134-workspace/managed-vpn/internal/config"
	"github.com/tuna2134-workspace/managed-vpn/internal/store"
)

// Server wires the store, configuration, auth managers and HTTP routes.
type Server struct {
	Store    *store.Store
	Config   *config.Config
	Sessions *auth.SessionManager
	OIDC     *auth.OIDCManager
	mux      *http.ServeMux
	handler  http.Handler
}

// NewServer constructs the API server and registers all routes from SPEC.md.
func NewServer(st *store.Store, cfg *config.Config) *Server {
	if cfg == nil {
		cfg = &config.Config{}
	}
	sessions := auth.NewSessionManager(st, cfg.SecureCookies, cfg.SessionIdleTimeout, cfg.SessionAbsoluteTimeout)
	oidcManager := auth.NewOIDCManager(st, sessions, cfg.BaseURL, cfg.SecureCookies, []byte(cfg.AuditSalt))

	s := &Server{
		Store:    st,
		Config:   cfg,
		Sessions: sessions,
		OIDC:     oidcManager,
		mux:      http.NewServeMux(),
	}
	s.routes()

	// Security headers wrap everything; CSRF protects browser mutations.
	csrf := auth.CSRF(cfg.BaseURL, s.mux)
	s.handler = securityHeaders(csrf)
	return s
}

// Handler returns the fully wrapped HTTP handler.
func (s *Server) Handler() http.Handler { return s.handler }

func (s *Server) routes() {
	m := s.mux

	// Setup
	m.HandleFunc("GET /api/v1/setup/status", s.handleSetupStatus)
	m.HandleFunc("POST /api/v1/setup/init", s.handleSetupInit)

	// Authentication
	m.HandleFunc("POST /api/v1/auth/login", s.handleLogin)
	m.HandleFunc("POST /api/v1/auth/logout", s.handleLogout)
	m.HandleFunc("GET /api/v1/auth/me", s.handleMe)
	m.HandleFunc("POST /api/v1/auth/change-password", s.handleChangePassword)
	m.HandleFunc("GET /api/v1/auth/sessions", s.handleListSessions)
	m.HandleFunc("DELETE /api/v1/auth/sessions/{sessionId}", s.handleRevokeSession)
	m.HandleFunc("GET /api/v1/auth/oidc/providers", s.handlePublicOIDCProviders)
	m.HandleFunc("GET /api/v1/auth/oidc/{providerId}/login", s.handleOIDCLogin)
	m.HandleFunc("GET /api/v1/auth/oidc/{providerId}/link", s.handleOIDCLink)
	m.HandleFunc("GET /api/v1/auth/oidc/{providerId}/callback", s.handleOIDCCallback)
	m.HandleFunc("DELETE /api/v1/auth/oidc/identities/{identityId}", s.handleUnlinkOIDCIdentity)

	// Organizations, members, keys and nodes
	m.HandleFunc("GET /api/v1/orgs", s.handleListOrgs)
	m.HandleFunc("POST /api/v1/orgs", s.handleCreateOrg)
	m.HandleFunc("PATCH /api/v1/orgs/{orgId}", s.handleUpdateOrg)
	m.HandleFunc("GET /api/v1/orgs/{orgId}/members", s.handleListMembers)
	m.HandleFunc("POST /api/v1/orgs/{orgId}/members", s.handleAddMember)
	m.HandleFunc("PATCH /api/v1/orgs/{orgId}/members/{userId}", s.handleUpdateMemberRole)
	m.HandleFunc("DELETE /api/v1/orgs/{orgId}/members/{userId}", s.handleRemoveMember)
	m.HandleFunc("GET /api/v1/orgs/{orgId}/keys", s.handleListKeys)
	m.HandleFunc("POST /api/v1/orgs/{orgId}/keys", s.handleCreateKey)
	m.HandleFunc("DELETE /api/v1/orgs/{orgId}/keys/{keyId}", s.handleRevokeKey)
	m.HandleFunc("GET /api/v1/orgs/{orgId}/nodes", s.handleListNodes)
	m.HandleFunc("PATCH /api/v1/orgs/{orgId}/nodes/{nodeId}", s.handleUpdateNode)
	m.HandleFunc("DELETE /api/v1/orgs/{orgId}/nodes/{nodeId}", s.handleDeleteNode)

	// System administration
	m.HandleFunc("GET /api/v1/admin/oidc/providers", s.handleAdminListOIDCProviders)
	m.HandleFunc("POST /api/v1/admin/oidc/providers", s.handleAdminCreateOIDCProvider)
	m.HandleFunc("PATCH /api/v1/admin/oidc/providers/{id}", s.handleAdminUpdateOIDCProvider)
	m.HandleFunc("DELETE /api/v1/admin/oidc/providers/{id}", s.handleAdminDeleteOIDCProvider)
	m.HandleFunc("GET /api/v1/admin/audit-logs", s.handleAdminAuditLogs)

	// VPN node APIs (Bearer node tokens, not browser sessions)
	m.HandleFunc("POST /api/v1/vpn/register", s.handleVPNRegister)
	m.HandleFunc("POST /api/v1/vpn/sync", s.handleVPNSync)

	// SPA / static files fallback
	m.HandleFunc("GET /", s.handleSPA)
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if v == nil {
		return
	}
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func decodeJSON(r *http.Request, dst any) error {
	if r.Body == nil {
		return errors.New("empty request body")
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

func (s *Server) audit(r *http.Request, actorUserID, sessionID, eventType, detail string) {
	entry := &store.AuditLog{
		ActorUserID: actorUserID,
		EventType:   eventType,
		IPAddress:   auth.ClientIP(r),
		Detail:      detail,
	}
	if sessionID != "" {
		entry.SessionHash = auth.AuditSessionHash(s.Config.AuditSalt, sessionID)
	}
	_ = s.Store.InsertAuditLog(r.Context(), entry)
}

// currentUser authenticates the browser session cookie and returns the active
// session and user. It writes a 401 response and returns ok=false on failure.
func (s *Server) currentUser(w http.ResponseWriter, r *http.Request) (*store.Session, *store.User, bool) {
	sess, user, err := s.Sessions.ValidateSession(r.Context(), r)
	if err != nil {
		if errors.Is(err, auth.ErrInvalidSession) {
			writeError(w, http.StatusUnauthorized, "unauthorized")
		} else {
			writeError(w, http.StatusInternalServerError, "session validation failed")
		}
		return nil, nil, false
	}
	return sess, user, true
}

func (s *Server) handleSPA(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	staticDir := strings.TrimSpace(s.Config.StaticDir)
	if staticDir == "" {
		http.NotFound(w, r)
		return
	}
	root, err := filepath.Abs(staticDir)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	info, err := os.Stat(root)
	if err != nil || !info.IsDir() {
		http.NotFound(w, r)
		return
	}
	rel := filepath.Clean("/" + r.URL.Path)
	full := filepath.Join(root, filepath.FromSlash(rel))
	if full != root && !strings.HasPrefix(full, root+string(filepath.Separator)) {
		http.NotFound(w, r)
		return
	}
	if fi, err := os.Stat(full); err == nil && !fi.IsDir() {
		http.ServeFile(w, r, full)
		return
	}
	index := filepath.Join(root, "index.html")
	if _, err := os.Stat(index); err == nil {
		http.ServeFile(w, r, index)
		return
	}
	http.NotFound(w, r)
}
