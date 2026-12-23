package api

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/tuna2134-workspace/managed-vpn/internal/auth"
	"github.com/tuna2134-workspace/managed-vpn/internal/store"
)

type loginRequest struct {
	Identifier string `json:"identifier"`
	Password   string `json:"password"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	identifier := strings.TrimSpace(req.Identifier)
	now := time.Now()

	user, err := s.Store.GetUserByIdentifier(r.Context(), identifier)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusInternalServerError, "login failed")
			return
		}
		// Unknown user: still perform full Argon2id work to avoid user enumeration.
		auth.VerifyWithTimingProtection(req.Password, "")
		s.audit(r, "", "", "login_failure", "unknown identifier")
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	// Always run the timing-safe verification path, even for disabled/locked users.
	passwordOK := auth.VerifyWithTimingProtection(req.Password, user.PasswordHash)

	if user.Disabled {
		s.audit(r, user.ID, "", "login_failure", "account disabled")
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if auth.IsLocked(user.LockedUntil, now) {
		s.audit(r, user.ID, "", "login_locked", "account locked")
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	if !passwordOK {
		nextCount := user.FailedLoginCount + 1
		lockedUntil := auth.NextLockedUntil(nextCount, now)
		newCount, recErr := s.Store.RecordFailedLogin(r.Context(), user.ID, lockedUntil)
		if recErr != nil {
			writeError(w, http.StatusInternalServerError, "login failed")
			return
		}
		s.audit(r, user.ID, "", "login_failure", fmt.Sprintf("failed attempts: %d", newCount))
		if newCount >= auth.LockoutThreshold && lockedUntil > now.Unix() {
			s.audit(r, user.ID, "", "login_lockout", fmt.Sprintf("locked until %d", lockedUntil))
		}
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}

	if err := s.Store.ResetFailedLogin(r.Context(), user.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "login failed")
		return
	}
	// Revoke any pre-existing browser session on login to prevent fixation.
	s.Sessions.RevokeSessionFromRequest(r.Context(), r)
	sess, err := s.Sessions.CreateSession(r.Context(), w, r, user.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	s.audit(r, user.ID, sess.ID, "login_success", "password authentication")
	writeJSON(w, http.StatusOK, map[string]any{"user": user})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	sessionID := s.Sessions.RevokeSessionFromRequest(r.Context(), r)
	if sessionID != "" {
		s.audit(r, "", sessionID, "logout", "session revoked")
	}
	s.Sessions.ClearSessionCookie(w)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Clear-Site-Data", `"cache", "cookies", "storage"`)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request) {
	_, user, ok := s.currentUser(w, r)
	if !ok {
		return
	}
	orgs, err := s.Store.ListUserOrgs(r.Context(), user.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list organizations")
		return
	}
	identities, err := s.Store.ListFederatedIdentitiesByUser(r.Context(), user.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list federated identities")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"user":                 user,
		"organizations":        orgs,
		"federated_identities": identities,
	})
}

type changePasswordRequest struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	sess, user, ok := s.currentUser(w, r)
	if !ok {
		return
	}
	var req changePasswordRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if !auth.VerifyWithTimingProtection(req.CurrentPassword, user.PasswordHash) {
		writeError(w, http.StatusBadRequest, "current password is incorrect")
		return
	}
	if err := auth.ValidatePassword(req.NewPassword); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	newHash, err := auth.HashPassword(req.NewPassword)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to hash password")
		return
	}
	if err := s.Store.UpdatePassword(r.Context(), user.ID, newHash); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update password")
		return
	}
	newSess, err := s.Sessions.RotateSession(r.Context(), w, r, sess.ID, user.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to rotate session")
		return
	}
	if err := s.Store.RevokeOtherUserSessions(r.Context(), user.ID, newSess.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to revoke other sessions")
		return
	}
	s.audit(r, user.ID, newSess.ID, "password_changed", "password updated and other sessions revoked")
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

type sessionResponse struct {
	ID         string `json:"id"`
	UserID     string `json:"user_id"`
	IPAddress  string `json:"ip_address"`
	UserAgent  string `json:"user_agent"`
	CreatedAt  int64  `json:"created_at"`
	LastSeenAt int64  `json:"last_seen_at"`
	ExpiresAt  int64  `json:"expires_at"`
	Revoked    bool   `json:"revoked"`
	Current    bool   `json:"current"`
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	current, user, ok := s.currentUser(w, r)
	if !ok {
		return
	}
	sessions, err := s.Store.ListActiveUserSessions(r.Context(), user.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list sessions")
		return
	}
	out := make([]sessionResponse, 0, len(sessions))
	for _, sess := range sessions {
		out = append(out, sessionResponse{
			ID:         sess.ID,
			UserID:     sess.UserID,
			IPAddress:  sess.IPAddress,
			UserAgent:  sess.UserAgent,
			CreatedAt:  sess.CreatedAt,
			LastSeenAt: sess.LastSeenAt,
			ExpiresAt:  sess.ExpiresAt,
			Revoked:    sess.Revoked,
			Current:    sess.ID == current.ID,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": out})
}

func (s *Server) handleRevokeSession(w http.ResponseWriter, r *http.Request) {
	current, user, ok := s.currentUser(w, r)
	if !ok {
		return
	}
	sessionID := r.PathValue("sessionId")
	sess, err := s.Store.GetSessionByID(r.Context(), sessionID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "session not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load session")
		return
	}
	if sess.UserID != user.ID {
		writeError(w, http.StatusNotFound, "session not found")
		return
	}
	if err := s.Store.RevokeSession(r.Context(), sess.ID); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to revoke session")
		return
	}
	if sess.ID == current.ID {
		s.Sessions.ClearSessionCookie(w)
	}
	s.audit(r, user.ID, sess.ID, "session_revoked", "session revoked by user")
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handlePublicOIDCProviders(w http.ResponseWriter, r *http.Request) {
	providers, err := s.Store.ListEnabledOIDCProviders(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list providers")
		return
	}
	type publicProvider struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	out := make([]publicProvider, 0, len(providers))
	for _, p := range providers {
		out = append(out, publicProvider{ID: p.ID, Name: p.Name})
	}
	writeJSON(w, http.StatusOK, map[string]any{"providers": out})
}

func (s *Server) handleOIDCLogin(w http.ResponseWriter, r *http.Request) {
	provider, err := s.Store.GetOIDCProviderByID(r.Context(), r.PathValue("providerId"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "provider not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load provider")
		return
	}
	if !provider.Enabled {
		writeError(w, http.StatusForbidden, "provider is disabled")
		return
	}
	authURL, err := s.OIDC.BeginAuth(r.Context(), w, r, provider, "login")
	if err != nil {
		writeError(w, http.StatusBadGateway, "failed to start oidc login")
		return
	}
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *Server) handleOIDCLink(w http.ResponseWriter, r *http.Request) {
	_, user, ok := s.currentUser(w, r)
	if !ok {
		return
	}
	provider, err := s.Store.GetOIDCProviderByID(r.Context(), r.PathValue("providerId"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "provider not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load provider")
		return
	}
	if !provider.Enabled {
		writeError(w, http.StatusForbidden, "provider is disabled")
		return
	}
	authURL, err := s.OIDC.BeginAuth(r.Context(), w, r, provider, "link", user.ID)
	if err != nil {
		writeError(w, http.StatusBadGateway, "failed to start oidc linking")
		return
	}
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	provider, err := s.Store.GetOIDCProviderByID(r.Context(), r.PathValue("providerId"))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "provider not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load provider")
		return
	}
	if !provider.Enabled {
		writeError(w, http.StatusForbidden, "provider is disabled")
		return
	}
	result, err := s.OIDC.CompleteAuth(r.Context(), w, r, provider)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	switch result.Mode {
	case "link":
		sess, user, err := s.Sessions.ValidateSession(r.Context(), r)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "authentication required to link an identity")
			return
		}
		if result.BoundUserID != "" && result.BoundUserID != user.ID {
			writeError(w, http.StatusForbidden, "linking session does not match authenticated user")
			return
		}
		existing, err := s.Store.GetFederatedIdentityByIssuerSub(r.Context(), result.Issuer, result.Subject)
		if err == nil {
			if existing.UserID == user.ID {
				http.Redirect(w, r, "/settings/security", http.StatusFound)
				return
			}
			writeError(w, http.StatusConflict, "identity already linked to another user")
			return
		}
		if !errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusInternalServerError, "failed to check federated identity")
			return
		}
		_, err = s.Store.CreateFederatedIdentity(r.Context(), &store.FederatedIdentity{
			UserID:     user.ID,
			ProviderID: provider.ID,
			Issuer:     result.Issuer,
			Subject:    result.Subject,
			Email:      result.Email,
		})
		if err != nil {
			writeError(w, http.StatusConflict, "failed to link identity")
			return
		}
		s.audit(r, user.ID, sess.ID, "oidc_identity_linked", "provider="+provider.ID)
		http.Redirect(w, r, "/settings/security", http.StatusFound)

	case "login":
		fi, err := s.Store.GetFederatedIdentityByIssuerSub(r.Context(), result.Issuer, result.Subject)
		if err == nil {
			user, uerr := s.Store.GetUserByID(r.Context(), fi.UserID)
			if uerr != nil || user.Disabled {
				writeError(w, http.StatusForbidden, "account is disabled")
				return
			}
			_ = s.Store.ResetFailedLogin(r.Context(), user.ID)
			s.Sessions.RevokeSessionFromRequest(r.Context(), r)
			sess, serr := s.Sessions.CreateSession(r.Context(), w, r, user.ID)
			if serr != nil {
				writeError(w, http.StatusInternalServerError, "failed to create session")
				return
			}
			s.audit(r, user.ID, sess.ID, "login_success", "oidc authentication provider="+provider.ID)
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		if !errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusInternalServerError, "failed to look up federated identity")
			return
		}
		if !provider.AllowJITProvisioning {
			writeError(w, http.StatusForbidden, "no linked account found and JIT provisioning is disabled")
			return
		}
		user, err := s.provisionOIDCUser(r, provider, result)
		if err != nil {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		s.Sessions.RevokeSessionFromRequest(r.Context(), r)
		sess, err := s.Sessions.CreateSession(r.Context(), w, r, user.ID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "failed to create session")
			return
		}
		s.audit(r, user.ID, sess.ID, "login_success", "oidc jit provisioning provider="+provider.ID)
		http.Redirect(w, r, "/", http.StatusFound)
	}
}

func (s *Server) provisionOIDCUser(r *http.Request, provider *store.OIDCProvider, result *auth.OIDCAuthResult) (*store.User, error) {
	ctx := r.Context()
	email := strings.TrimSpace(result.Email)
	if email != "" {
		if existing, err := s.Store.GetUserByIdentifier(ctx, email); err == nil && existing != nil {
			return nil, errors.New("an account with this email already exists; sign in and link this provider explicitly")
		}
		if !strings.Contains(email, "@") {
			email = ""
		}
	}
	if email == "" {
		base := shortSubject(result.Subject)
		email = fmt.Sprintf("%s@%s.oidc.local", base, provider.ID)
		for i := 2; ; i++ {
			if _, err := s.Store.GetUserByIdentifier(ctx, email); errors.Is(err, store.ErrNotFound) {
				break
			}
			email = fmt.Sprintf("%s-%d@%s.oidc.local", base, i, provider.ID)
		}
	}
	username := strings.TrimSpace(result.PreferredUsername)
	if username == "" && result.Email != "" {
		if at := strings.Index(result.Email, "@"); at > 0 {
			username = result.Email[:at]
		}
	}
	if username == "" {
		username = "oidc-" + shortSubject(result.Subject)
	}
	for i := 2; ; i++ {
		if _, err := s.Store.GetUserByIdentifier(ctx, username); errors.Is(err, store.ErrNotFound) {
			break
		}
		username = fmt.Sprintf("%s-%d", strings.SplitN(username, "-", 2)[0], i)
	}
	user, err := s.Store.CreateUser(ctx, username, email, "", false)
	if err != nil {
		return nil, errors.New("failed to provision user account")
	}
	_, _ = s.Store.CreateFederatedIdentity(ctx, &store.FederatedIdentity{
		UserID:     user.ID,
		ProviderID: provider.ID,
		Issuer:     result.Issuer,
		Subject:    result.Subject,
		Email:      result.Email,
	})
	if provider.DefaultOrgID != "" {
		if _, err := s.Store.GetOrgByID(ctx, provider.DefaultOrgID); err == nil {
			_, _ = s.Store.AddMember(ctx, provider.DefaultOrgID, user.ID, "member")
		}
	}
	s.audit(r, user.ID, "", "oidc_user_provisioned", "provider="+provider.ID)
	return user, nil
}

func shortSubject(subject string) string {
	const max = 16
	clean := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			return r
		default:
			return '-'
		}
	}, subject)
	if clean == "" {
		return "user"
	}
	if len(clean) > max {
		clean = clean[:max]
	}
	return clean
}

func (s *Server) handleUnlinkOIDCIdentity(w http.ResponseWriter, r *http.Request) {
	sess, user, ok := s.currentUser(w, r)
	if !ok {
		return
	}
	identityID := r.PathValue("identityId")
	identities, err := s.Store.ListFederatedIdentitiesByUser(r.Context(), user.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list identities")
		return
	}
	found := false
	for _, fi := range identities {
		if fi.ID == identityID {
			found = true
			break
		}
	}
	if !found {
		writeError(w, http.StatusNotFound, "identity not found")
		return
	}
	if user.PasswordHash == "" && len(identities) <= 1 {
		writeError(w, http.StatusBadRequest, "cannot unlink the last authentication method")
		return
	}
	if err := s.Store.DeleteFederatedIdentity(r.Context(), identityID); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to unlink identity")
		return
	}
	s.audit(r, user.ID, sess.ID, "oidc_identity_unlinked", "identity="+identityID)
	w.WriteHeader(http.StatusNoContent)
}
