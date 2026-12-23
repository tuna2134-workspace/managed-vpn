package api

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/tuna2134-workspace/managed-vpn/internal/store"
)

func (s *Server) requireSystemAdmin(w http.ResponseWriter, r *http.Request) (*store.Session, *store.User, bool) {
	sess, user, ok := s.currentUser(w, r)
	if !ok {
		return nil, nil, false
	}
	if !user.IsSystemAdmin {
		writeError(w, http.StatusForbidden, "system administrator required")
		return nil, nil, false
	}
	return sess, user, true
}

func (s *Server) handleAdminListOIDCProviders(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.requireSystemAdmin(w, r); !ok {
		return
	}
	providers, err := s.Store.ListOIDCProviders(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list providers")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"providers": providers})
}

type adminCreateProviderRequest struct {
	Name                 string `json:"name"`
	IssuerURL            string `json:"issuer_url"`
	ClientID             string `json:"client_id"`
	ClientSecret         string `json:"client_secret"`
	Scopes               string `json:"scopes"`
	AllowJITProvisioning bool   `json:"allow_jit_provisioning"`
	DefaultOrgID         string `json:"default_org_id"`
	Enabled              *bool  `json:"enabled"`
}

func validIssuerURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return false
	}
	return u.Scheme == "http" || u.Scheme == "https"
}

func (s *Server) handleAdminCreateOIDCProvider(w http.ResponseWriter, r *http.Request) {
	sess, user, ok := s.requireSystemAdmin(w, r)
	if !ok {
		return
	}
	var req adminCreateProviderRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	name := strings.TrimSpace(req.Name)
	issuer := strings.TrimSpace(req.IssuerURL)
	clientID := strings.TrimSpace(req.ClientID)
	if name == "" || issuer == "" || clientID == "" || req.ClientSecret == "" {
		writeError(w, http.StatusBadRequest, "name, issuer_url, client_id and client_secret are required")
		return
	}
	if !validIssuerURL(issuer) {
		writeError(w, http.StatusBadRequest, "issuer_url must be a valid http(s) URL")
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	scopes := strings.TrimSpace(req.Scopes)
	if scopes == "" {
		scopes = "openid profile email"
	}
	defaultOrgID := strings.TrimSpace(req.DefaultOrgID)
	if defaultOrgID != "" {
		if _, err := s.Store.GetOrgByID(r.Context(), defaultOrgID); err != nil {
			writeError(w, http.StatusBadRequest, "default_org_id does not exist")
			return
		}
	}
	provider, err := s.Store.CreateOIDCProvider(r.Context(), &store.OIDCProvider{
		Name:                 name,
		IssuerURL:            issuer,
		ClientID:             clientID,
		ClientSecret:         req.ClientSecret,
		Scopes:               scopes,
		AllowJITProvisioning: req.AllowJITProvisioning,
		DefaultOrgID:         defaultOrgID,
		Enabled:              enabled,
	})
	if err != nil {
		if strings.Contains(strings.ToUpper(err.Error()), "UNIQUE") {
			writeError(w, http.StatusConflict, "issuer_url already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to create provider")
		return
	}
	s.audit(r, user.ID, sess.ID, "oidc_provider_created", "provider="+provider.ID)
	writeJSON(w, http.StatusCreated, provider)
}

type adminUpdateProviderRequest struct {
	Name                 *string `json:"name"`
	IssuerURL            *string `json:"issuer_url"`
	ClientID             *string `json:"client_id"`
	ClientSecret         *string `json:"client_secret"`
	Scopes               *string `json:"scopes"`
	AllowJITProvisioning *bool   `json:"allow_jit_provisioning"`
	DefaultOrgID         *string `json:"default_org_id"`
	Enabled              *bool   `json:"enabled"`
}

func (s *Server) handleAdminUpdateOIDCProvider(w http.ResponseWriter, r *http.Request) {
	sess, user, ok := s.requireSystemAdmin(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	provider, err := s.Store.GetOIDCProviderByID(r.Context(), id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "provider not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load provider")
		return
	}
	var req adminUpdateProviderRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Name != nil {
		name := strings.TrimSpace(*req.Name)
		if name == "" {
			writeError(w, http.StatusBadRequest, "name cannot be empty")
			return
		}
		provider.Name = name
	}
	if req.IssuerURL != nil {
		issuer := strings.TrimSpace(*req.IssuerURL)
		if !validIssuerURL(issuer) {
			writeError(w, http.StatusBadRequest, "issuer_url must be a valid http(s) URL")
			return
		}
		provider.IssuerURL = issuer
	}
	if req.ClientID != nil {
		clientID := strings.TrimSpace(*req.ClientID)
		if clientID == "" {
			writeError(w, http.StatusBadRequest, "client_id cannot be empty")
			return
		}
		provider.ClientID = clientID
	}
	if req.ClientSecret != nil && strings.TrimSpace(*req.ClientSecret) != "" {
		provider.ClientSecret = *req.ClientSecret
	}
	if req.Scopes != nil {
		scopes := strings.TrimSpace(*req.Scopes)
		if scopes != "" {
			provider.Scopes = scopes
		}
	}
	if req.AllowJITProvisioning != nil {
		provider.AllowJITProvisioning = *req.AllowJITProvisioning
	}
	if req.DefaultOrgID != nil {
		orgID := strings.TrimSpace(*req.DefaultOrgID)
		if orgID != "" {
			if _, err := s.Store.GetOrgByID(r.Context(), orgID); err != nil {
				writeError(w, http.StatusBadRequest, "default_org_id does not exist")
				return
			}
		}
		provider.DefaultOrgID = orgID
	}
	if req.Enabled != nil {
		provider.Enabled = *req.Enabled
	}
	if err := s.Store.UpdateOIDCProvider(r.Context(), provider); err != nil {
		if strings.Contains(strings.ToUpper(err.Error()), "UNIQUE") {
			writeError(w, http.StatusConflict, "issuer_url already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to update provider")
		return
	}
	s.audit(r, user.ID, sess.ID, "oidc_provider_updated", "provider="+provider.ID)
	writeJSON(w, http.StatusOK, provider)
}

func (s *Server) handleAdminDeleteOIDCProvider(w http.ResponseWriter, r *http.Request) {
	sess, user, ok := s.requireSystemAdmin(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if err := s.Store.DeleteOIDCProvider(r.Context(), id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "provider not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete provider")
		return
	}
	s.audit(r, user.ID, sess.ID, "oidc_provider_deleted", "provider="+id)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleAdminAuditLogs(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.requireSystemAdmin(w, r); !ok {
		return
	}
	limit := 100
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			limit = v
		}
	}
	if limit > 1000 {
		limit = 1000
	}
	logs, err := s.Store.ListRecentAuditLogs(r.Context(), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list audit logs")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"audit_logs": logs,
		"logs":       logs,
	})
}
