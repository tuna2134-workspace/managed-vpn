package api

import (
	"errors"
	"net/http"
	"strings"

	"github.com/tuna2134-workspace/managed-vpn/internal/auth"
	"github.com/tuna2134-workspace/managed-vpn/internal/store"
)

func (s *Server) handleSetupStatus(w http.ResponseWriter, r *http.Request) {
	count, err := s.Store.CountUsers(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to read setup status")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"initialized": count > 0})
}

type setupInitRequest struct {
	Username string `json:"username"`
	Email    string `json:"email"`
	Password string `json:"password"`
	OrgName  string `json:"org_name"`
}

func (s *Server) handleSetupInit(w http.ResponseWriter, r *http.Request) {
	var req setupInitRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	username := strings.TrimSpace(req.Username)
	email := strings.TrimSpace(req.Email)
	orgName := strings.TrimSpace(req.OrgName)
	if username == "" || email == "" || orgName == "" {
		writeError(w, http.StatusBadRequest, "username, email and org_name are required")
		return
	}
	if !strings.Contains(email, "@") {
		writeError(w, http.StatusBadRequest, "invalid email address")
		return
	}
	if err := auth.ValidatePassword(req.Password); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	pwHash, err := auth.HashPassword(req.Password)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to hash password")
		return
	}
	user, org, err := s.Store.InitAdminAndOrg(r.Context(), username, email, pwHash, orgName)
	if err != nil {
		if errors.Is(err, store.ErrAlreadyInitialized) {
			writeError(w, http.StatusConflict, "already initialized")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to initialize server")
		return
	}
	sess, err := s.Sessions.CreateSession(r.Context(), w, r, user.ID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	s.audit(r, user.ID, sess.ID, "setup.init", "initial admin and organization created")
	writeJSON(w, http.StatusCreated, map[string]any{
		"user":         user,
		"organization": org,
	})
}
