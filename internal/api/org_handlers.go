package api

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/tuna2134-workspace/managed-vpn/internal/store"
)

func roleRank(role string) int {
	switch role {
	case "owner":
		return 3
	case "admin":
		return 2
	case "member":
		return 1
	default:
		return 0
	}
}

func validOrgRole(role string) bool {
	return role == "owner" || role == "admin" || role == "member"
}

// requireOrgAccess enforces strict tenant isolation: the user must either be a
// system admin or a member of orgID with at least the required role.
func (s *Server) requireOrgAccess(w http.ResponseWriter, r *http.Request, user *store.User, orgID, requiredRole string) bool {
	if _, err := s.Store.GetOrgByID(r.Context(), orgID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "organization not found")
			return false
		}
		writeError(w, http.StatusInternalServerError, "failed to load organization")
		return false
	}
	if user.IsSystemAdmin {
		return true
	}
	membership, err := s.Store.GetMembership(r.Context(), orgID, user.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusForbidden, "forbidden")
			return false
		}
		writeError(w, http.StatusInternalServerError, "failed to load membership")
		return false
	}
	if roleRank(membership.Role) < roleRank(requiredRole) {
		writeError(w, http.StatusForbidden, "forbidden")
		return false
	}
	return true
}

func (s *Server) handleListOrgs(w http.ResponseWriter, r *http.Request) {
	_, user, ok := s.currentUser(w, r)
	if !ok {
		return
	}
	var (
		orgs []store.Organization
		err  error
	)
	if user.IsSystemAdmin {
		orgs, err = s.Store.ListAllOrgs(r.Context())
	} else {
		orgs, err = s.Store.ListUserOrgs(r.Context(), user.ID)
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list organizations")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"organizations": orgs})
}

type createOrgRequest struct {
	Name      string `json:"name"`
	Slug      string `json:"slug"`
	CIDR      string `json:"cidr"`
	DNSDomain string `json:"dns_domain"`
}

func (s *Server) handleCreateOrg(w http.ResponseWriter, r *http.Request) {
	_, user, ok := s.currentUser(w, r)
	if !ok {
		return
	}
	if !user.IsSystemAdmin {
		writeError(w, http.StatusForbidden, "system administrator required")
		return
	}
	var req createOrgRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	org, err := s.Store.CreateOrg(r.Context(), name, strings.TrimSpace(req.Slug), strings.TrimSpace(req.CIDR), strings.TrimSpace(req.DNSDomain))
	if err != nil {
		if errors.Is(err, store.ErrNoAvailableCIDR) {
			writeError(w, http.StatusConflict, "no available CIDR subnet")
			return
		}
		if strings.Contains(strings.ToUpper(err.Error()), "UNIQUE") {
			writeError(w, http.StatusConflict, "organization slug or CIDR already exists")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, user.ID, "", "org_created", "org="+org.ID)
	writeJSON(w, http.StatusCreated, org)
}

type updateOrgRequest struct {
	Name         *string `json:"name"`
	TopologyMode *string `json:"topology_mode"`
}

func (s *Server) handleUpdateOrg(w http.ResponseWriter, r *http.Request) {
	_, user, ok := s.currentUser(w, r)
	if !ok {
		return
	}
	orgID := r.PathValue("orgId")
	if !s.requireOrgAccess(w, r, user, orgID, "admin") {
		return
	}
	org, err := s.Store.GetOrgByID(r.Context(), orgID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "organization not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load organization")
		return
	}
	var req updateOrgRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	name := org.Name
	if req.Name != nil {
		name = strings.TrimSpace(*req.Name)
		if name == "" {
			writeError(w, http.StatusBadRequest, "name cannot be empty")
			return
		}
	}
	topologyMode := org.TopologyMode
	if req.TopologyMode != nil {
		topologyMode = strings.TrimSpace(*req.TopologyMode)
		if topologyMode != "mesh" && topologyMode != "hub-spoke" {
			writeError(w, http.StatusBadRequest, "topology_mode must be mesh or hub-spoke")
			return
		}
	}
	updated, err := s.Store.UpdateOrg(r.Context(), orgID, name, topologyMode)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "organization not found")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.audit(r, user.ID, "", "org_updated", "org="+orgID+" topology_mode="+updated.TopologyMode)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleListMembers(w http.ResponseWriter, r *http.Request) {
	_, user, ok := s.currentUser(w, r)
	if !ok {
		return
	}
	orgID := r.PathValue("orgId")
	if !s.requireOrgAccess(w, r, user, orgID, "member") {
		return
	}
	members, err := s.Store.ListMembers(r.Context(), orgID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list members")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"members": members})
}

type addMemberRequest struct {
	Identifier string `json:"identifier"`
	Role       string `json:"role"`
}

func (s *Server) handleAddMember(w http.ResponseWriter, r *http.Request) {
	_, user, ok := s.currentUser(w, r)
	if !ok {
		return
	}
	orgID := r.PathValue("orgId")
	if !s.requireOrgAccess(w, r, user, orgID, "admin") {
		return
	}
	var req addMemberRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	identifier := strings.TrimSpace(req.Identifier)
	if identifier == "" || !validOrgRole(req.Role) {
		writeError(w, http.StatusBadRequest, "identifier and valid role are required")
		return
	}
	if req.Role == "owner" && !s.requireOrgAccess(w, r, user, orgID, "owner") {
		return
	}
	target, err := s.Store.GetUserByIdentifier(r.Context(), identifier)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "user not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to look up user")
		return
	}
	if _, err := s.Store.GetMembership(r.Context(), orgID, target.ID); err == nil {
		writeError(w, http.StatusConflict, "user is already a member")
		return
	} else if !errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "failed to check membership")
		return
	}
	member, err := s.Store.AddMember(r.Context(), orgID, target.ID, req.Role)
	if err != nil {
		writeError(w, http.StatusConflict, "failed to add member")
		return
	}
	s.audit(r, user.ID, "", "org_member_added", "org="+orgID+" user="+target.ID+" role="+req.Role)
	writeJSON(w, http.StatusCreated, member)
}

type updateMemberRoleRequest struct {
	Role string `json:"role"`
}

func (s *Server) handleUpdateMemberRole(w http.ResponseWriter, r *http.Request) {
	_, user, ok := s.currentUser(w, r)
	if !ok {
		return
	}
	orgID := r.PathValue("orgId")
	if !s.requireOrgAccess(w, r, user, orgID, "owner") {
		return
	}
	userID := r.PathValue("userId")
	var req updateMemberRoleRequest
	if err := decodeJSON(r, &req); err != nil || !validOrgRole(req.Role) {
		writeError(w, http.StatusBadRequest, "valid role is required")
		return
	}
	if _, err := s.Store.GetMembership(r.Context(), orgID, userID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "member not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load membership")
		return
	}
	if err := s.Store.UpdateMemberRole(r.Context(), orgID, userID, req.Role); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update member role")
		return
	}
	member, err := s.Store.GetMembership(r.Context(), orgID, userID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load membership")
		return
	}
	s.audit(r, user.ID, "", "org_member_role_updated", "org="+orgID+" user="+userID+" role="+req.Role)
	writeJSON(w, http.StatusOK, member)
}

func (s *Server) handleRemoveMember(w http.ResponseWriter, r *http.Request) {
	_, user, ok := s.currentUser(w, r)
	if !ok {
		return
	}
	orgID := r.PathValue("orgId")
	if !s.requireOrgAccess(w, r, user, orgID, "admin") {
		return
	}
	userID := r.PathValue("userId")
	targetMember, err := s.Store.GetMembership(r.Context(), orgID, userID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "member not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load membership")
		return
	}
	if targetMember.Role == "owner" && !s.requireOrgAccess(w, r, user, orgID, "owner") {
		return
	}
	if err := s.Store.RemoveMember(r.Context(), orgID, userID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "member not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to remove member")
		return
	}
	s.audit(r, user.ID, "", "org_member_removed", "org="+orgID+" user="+userID)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListKeys(w http.ResponseWriter, r *http.Request) {
	_, user, ok := s.currentUser(w, r)
	if !ok {
		return
	}
	orgID := r.PathValue("orgId")
	if !s.requireOrgAccess(w, r, user, orgID, "admin") {
		return
	}
	keys, err := s.Store.ListPreAuthKeysByOrg(r.Context(), orgID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list pre-auth keys")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"keys": keys})
}

type createKeyRequest struct {
	Reusable       bool     `json:"reusable"`
	Ephemeral      bool     `json:"ephemeral"`
	ExpiresInHours int      `json:"expires_in_hours"`
	Tags           []string `json:"tags"`
}

func (s *Server) handleCreateKey(w http.ResponseWriter, r *http.Request) {
	_, user, ok := s.currentUser(w, r)
	if !ok {
		return
	}
	orgID := r.PathValue("orgId")
	if !s.requireOrgAccess(w, r, user, orgID, "admin") {
		return
	}
	var req createKeyRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.ExpiresInHours < 0 {
		writeError(w, http.StatusBadRequest, "expires_in_hours must be positive")
		return
	}
	if req.ExpiresInHours == 0 {
		req.ExpiresInHours = 24
	}
	rawBytes := make([]byte, 32)
	if _, err := rand.Read(rawBytes); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate key")
		return
	}
	rawKey := "vpk_" + base64.RawURLEncoding.EncodeToString(rawBytes)
	hashBytes := sha256.Sum256([]byte(rawKey))
	keyHash := hex.EncodeToString(hashBytes[:])
	prefix := rawKey
	if len(prefix) > 12 {
		prefix = prefix[:12]
	}
	tags := req.Tags
	if tags == nil {
		tags = []string{}
	}
	now := time.Now()
	key := &store.PreAuthKey{
		OrgID:     orgID,
		CreatedBy: user.ID,
		KeyHash:   keyHash,
		KeyPrefix: prefix,
		Reusable:  req.Reusable,
		Ephemeral: req.Ephemeral,
		Tags:      tags,
		ExpiresAt: now.Add(time.Duration(req.ExpiresInHours) * time.Hour).Unix(),
	}
	created, err := s.Store.CreatePreAuthKey(r.Context(), key)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create pre-auth key")
		return
	}
	s.audit(r, user.ID, "", "preauth_key_created", "org="+orgID+" key="+created.ID)
	writeJSON(w, http.StatusCreated, map[string]any{
		"key":     created,
		"raw_key": rawKey,
	})
}

func (s *Server) handleRevokeKey(w http.ResponseWriter, r *http.Request) {
	_, user, ok := s.currentUser(w, r)
	if !ok {
		return
	}
	orgID := r.PathValue("orgId")
	if !s.requireOrgAccess(w, r, user, orgID, "admin") {
		return
	}
	keyID := r.PathValue("keyId")
	keys, err := s.Store.ListPreAuthKeysByOrg(r.Context(), orgID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list pre-auth keys")
		return
	}
	found := false
	for _, k := range keys {
		if k.ID == keyID {
			found = true
			break
		}
	}
	if !found {
		writeError(w, http.StatusNotFound, "pre-auth key not found")
		return
	}
	if err := s.Store.RevokePreAuthKey(r.Context(), keyID); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to revoke pre-auth key")
		return
	}
	s.audit(r, user.ID, "", "preauth_key_revoked", "org="+orgID+" key="+keyID)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListNodes(w http.ResponseWriter, r *http.Request) {
	_, user, ok := s.currentUser(w, r)
	if !ok {
		return
	}
	orgID := r.PathValue("orgId")
	if !s.requireOrgAccess(w, r, user, orgID, "member") {
		return
	}
	nodes, err := s.Store.ListOrgNodes(r.Context(), orgID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to list nodes")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodes": nodes})
}

type updateNodeRequest struct {
	Name         *string   `json:"name"`
	Authorized   *bool     `json:"authorized"`
	Tags         *[]string `json:"tags"`
	AllowedIPs   *[]string `json:"allowed_ips"`
	IsHub        *bool     `json:"is_hub"`
	HubNodeID    *string   `json:"hub_node_id"`
	DNSEnabled   *bool     `json:"dns_enabled"`
	DNSResolvers *[]string `json:"dns_resolvers"`
	IsExitNode   *bool     `json:"is_exit_node"`
	ExitNodeID   *string   `json:"exit_node_id"`
}

// normalizeDNSResolvers validates and normalizes upstream DNS resolver entries.
// Bare IPs are normalized to port 53; ip:port entries keep their port. Empty
// entries are skipped and duplicates are removed while preserving order.
func normalizeDNSResolvers(entries []string) ([]string, error) {
	out := make([]string, 0, len(entries))
	seen := make(map[string]struct{}, len(entries))
	for _, raw := range entries {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		var normalized string
		if ip := net.ParseIP(entry); ip != nil {
			normalized = net.JoinHostPort(ip.String(), "53")
		} else {
			host, portStr, err := net.SplitHostPort(entry)
			if err != nil {
				return nil, fmt.Errorf("invalid DNS resolver %q", entry)
			}
			ip := net.ParseIP(host)
			if ip == nil {
				return nil, fmt.Errorf("invalid DNS resolver IP in %q", entry)
			}
			port, err := strconv.Atoi(portStr)
			if err != nil || port < 1 || port > 65535 {
				return nil, fmt.Errorf("invalid DNS resolver port in %q", entry)
			}
			normalized = net.JoinHostPort(ip.String(), strconv.Itoa(port))
		}
		if _, ok := seen[normalized]; ok {
			continue
		}
		seen[normalized] = struct{}{}
		out = append(out, normalized)
	}
	return out, nil
}

func (s *Server) handleUpdateNode(w http.ResponseWriter, r *http.Request) {
	_, user, ok := s.currentUser(w, r)
	if !ok {
		return
	}
	orgID := r.PathValue("orgId")
	if !s.requireOrgAccess(w, r, user, orgID, "admin") {
		return
	}
	nodeID := r.PathValue("nodeId")
	node, err := s.Store.GetNodeByID(r.Context(), nodeID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load node")
		return
	}
	if node.OrgID != orgID {
		writeError(w, http.StatusNotFound, "node not found")
		return
	}
	var req updateNodeRequest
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
		node.Name = name
	}
	if req.Authorized != nil {
		node.Authorized = *req.Authorized
	}
	if req.Tags != nil {
		node.Tags = append([]string(nil), (*req.Tags)...)
	}
	if req.AllowedIPs != nil {
		normalized := make([]string, 0, len(*req.AllowedIPs))
		for _, raw := range *req.AllowedIPs {
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" {
				continue
			}
			_, ipn, err := net.ParseCIDR(trimmed)
			if err != nil {
				writeError(w, http.StatusBadRequest, "invalid CIDR in allowed_ips: "+trimmed)
				return
			}
			normalized = append(normalized, ipn.String())
		}
		node.AllowedIPs = normalized
	}
	if req.IsHub != nil {
		node.IsHub = *req.IsHub
		if node.IsHub {
			node.HubNodeID = ""
		}
	}
	if req.DNSEnabled != nil {
		node.DNSEnabled = *req.DNSEnabled
	}
	if req.DNSResolvers != nil {
		resolvers, err := normalizeDNSResolvers(*req.DNSResolvers)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		node.DNSResolvers = resolvers
	}
	if req.IsExitNode != nil {
		node.IsExitNode = *req.IsExitNode
		if node.IsExitNode {
			node.ExitNodeID = ""
		}
	}
	if req.ExitNodeID != nil {
		exitNodeID := strings.TrimSpace(*req.ExitNodeID)
		if exitNodeID == "" {
			node.ExitNodeID = ""
		} else {
			if node.IsExitNode {
				writeError(w, http.StatusBadRequest, "an exit node cannot use another exit node")
				return
			}
			if exitNodeID == node.ID {
				writeError(w, http.StatusBadRequest, "a node cannot use itself as an exit node")
				return
			}
			target, err := s.Store.GetNodeByID(r.Context(), exitNodeID)
			if err != nil {
				if errors.Is(err, store.ErrNotFound) {
					writeError(w, http.StatusBadRequest, "exit_node_id must reference an exit node in the same organization")
					return
				}
				writeError(w, http.StatusInternalServerError, "failed to load exit node")
				return
			}
			if target.OrgID != node.OrgID || !target.IsExitNode || !target.Authorized {
				writeError(w, http.StatusBadRequest, "exit_node_id must reference an authorized exit node in the same organization")
				return
			}
			node.ExitNodeID = target.ID
		}
	}
	if req.HubNodeID != nil {
		hubNodeID := strings.TrimSpace(*req.HubNodeID)
		if hubNodeID == "" {
			node.HubNodeID = ""
		} else {
			if node.IsHub {
				writeError(w, http.StatusBadRequest, "a hub node cannot be pinned to another hub")
				return
			}
			if hubNodeID == node.ID {
				writeError(w, http.StatusBadRequest, "a node cannot be pinned to itself")
				return
			}
			target, err := s.Store.GetNodeByID(r.Context(), hubNodeID)
			if err != nil {
				if errors.Is(err, store.ErrNotFound) {
					writeError(w, http.StatusBadRequest, "hub_node_id must reference a hub in the same organization")
					return
				}
				writeError(w, http.StatusInternalServerError, "failed to load hub node")
				return
			}
			if target.OrgID != node.OrgID || !target.IsHub || !target.Authorized {
				writeError(w, http.StatusBadRequest, "hub_node_id must reference an authorized hub in the same organization")
				return
			}
			node.HubNodeID = target.ID
		}
	}
	if err := s.Store.UpdateNode(r.Context(), node); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update node")
		return
	}
	s.audit(r, user.ID, "", "node_updated", "org="+orgID+" node="+node.ID)
	writeJSON(w, http.StatusOK, node)
}

func (s *Server) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	_, user, ok := s.currentUser(w, r)
	if !ok {
		return
	}
	orgID := r.PathValue("orgId")
	if !s.requireOrgAccess(w, r, user, orgID, "admin") {
		return
	}
	nodeID := r.PathValue("nodeId")
	node, err := s.Store.GetNodeByID(r.Context(), nodeID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "node not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load node")
		return
	}
	if node.OrgID != orgID {
		writeError(w, http.StatusNotFound, "node not found")
		return
	}
	if err := s.Store.DeleteNode(r.Context(), nodeID); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to delete node")
		return
	}
	s.audit(r, user.ID, "", "node_deleted", "org="+orgID+" node="+nodeID)
	w.WriteHeader(http.StatusNoContent)
}
