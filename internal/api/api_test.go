package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tuna2134-workspace/managed-vpn/internal/auth"
	"github.com/tuna2134-workspace/managed-vpn/internal/config"
	"github.com/tuna2134-workspace/managed-vpn/internal/store"
)

const testAdminPassword = "correct horse battery staple"

type testEnv struct {
	t   *testing.T
	st  *store.Store
	srv *Server
	ts  *httptest.Server
	cfg *config.Config
	ctx context.Context
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "api-test.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cfg := &config.Config{
		ListenAddr:             ":0",
		DBPath:                 "",
		BaseURL:                "http://localhost:8080",
		SecureCookies:          false,
		SessionIdleTimeout:     30 * time.Minute,
		SessionAbsoluteTimeout: 8 * time.Hour,
		AuditSalt:              "test-audit-salt",
		StaticDir:              filepath.Join(t.TempDir(), "no-static-dir"),
	}
	srv := NewServer(st, cfg)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &testEnv{t: t, st: st, srv: srv, ts: ts, cfg: cfg, ctx: context.Background()}
}

func newClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar.New: %v", err)
	}
	return &http.Client{Jar: jar, Timeout: 15 * time.Second}
}

func (e *testEnv) do(c *http.Client, method, path string, body any) (*http.Response, []byte) {
	e.t.Helper()
	var rdr io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			e.t.Fatalf("marshal body: %v", err)
		}
		rdr = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(e.ctx, method, e.ts.URL+path, rdr)
	if err != nil {
		e.t.Fatalf("new request: %v", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Requested-With", auth.CSRFHeaderValue)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.Do(req)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		e.t.Fatalf("read body: %v", err)
	}
	return resp, data
}

func (e *testEnv) setupAdmin(c *http.Client) (store.User, store.Organization) {
	e.t.Helper()
	resp, data := e.do(c, http.MethodPost, "/api/v1/setup/init", map[string]any{
		"username": "admin",
		"email":    "admin@example.com",
		"password": testAdminPassword,
		"org_name": "Acme",
	})
	if resp.StatusCode != http.StatusCreated {
		e.t.Fatalf("setup init status = %d, body = %s", resp.StatusCode, data)
	}
	var out struct {
		User         store.User         `json:"user"`
		Organization store.Organization `json:"organization"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		e.t.Fatalf("decode setup response: %v (%s)", err, data)
	}
	return out.User, out.Organization
}

func (e *testEnv) createUserAndLogin(username, email, password string) *http.Client {
	e.t.Helper()
	hash, err := auth.HashPassword(password)
	if err != nil {
		e.t.Fatalf("HashPassword: %v", err)
	}
	if _, err := e.st.CreateUser(e.ctx, username, email, hash, false); err != nil {
		e.t.Fatalf("CreateUser: %v", err)
	}
	c := newClient(e.t)
	resp, data := e.do(c, http.MethodPost, "/api/v1/auth/login", map[string]string{
		"identifier": username,
		"password":   password,
	})
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("login %s status = %d, body = %s", username, resp.StatusCode, data)
	}
	return c
}

func (e *testEnv) createOrg(c *http.Client, name, slug string) store.Organization {
	e.t.Helper()
	resp, data := e.do(c, http.MethodPost, "/api/v1/orgs", map[string]any{
		"name": name,
		"slug": slug,
	})
	if resp.StatusCode != http.StatusCreated {
		e.t.Fatalf("create org status = %d, body = %s", resp.StatusCode, data)
	}
	var org store.Organization
	if err := json.Unmarshal(data, &org); err != nil {
		e.t.Fatalf("decode org: %v", err)
	}
	return org
}

func (e *testEnv) createKey(c *http.Client, orgID string, reusable bool) (store.PreAuthKey, string) {
	e.t.Helper()
	resp, data := e.do(c, http.MethodPost, "/api/v1/orgs/"+orgID+"/keys", map[string]any{
		"reusable":         reusable,
		"ephemeral":        false,
		"expires_in_hours": 24,
		"tags":             []string{"prod"},
	})
	if resp.StatusCode != http.StatusCreated {
		e.t.Fatalf("create key status = %d, body = %s", resp.StatusCode, data)
	}
	var out struct {
		Key    store.PreAuthKey `json:"key"`
		RawKey string           `json:"raw_key"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		e.t.Fatalf("decode key: %v", err)
	}
	return out.Key, out.RawKey
}

func cookieFromJar(c *http.Client, rawURL, name string) *http.Cookie {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil
	}
	for _, ck := range c.Jar.Cookies(u) {
		if ck.Name == name {
			return ck
		}
	}
	return nil
}

func findSetCookie(cookies []*http.Cookie, name string) *http.Cookie {
	for _, c := range cookies {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func wgPublicKey(seed byte) string {
	b := make([]byte, 32)
	for i := range b {
		b[i] = seed + byte(i)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func TestSetupInitAndDuplicateConflict(t *testing.T) {
	env := newTestEnv(t)
	client := newClient(t)

	resp, data := env.do(client, http.MethodGet, "/api/v1/setup/status", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("setup status = %d, body = %s", resp.StatusCode, data)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" ||
		resp.Header.Get("X-Frame-Options") != "DENY" ||
		resp.Header.Get("Referrer-Policy") != "no-referrer" ||
		resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("missing security headers: %v", resp.Header)
	}
	var status struct {
		Initialized bool `json:"initialized"`
	}
	if err := json.Unmarshal(data, &status); err != nil || status.Initialized {
		t.Fatalf("initial setup status = %+v, err = %v", status, err)
	}

	// Password policy: 14 chars is rejected.
	resp, _ = env.do(client, http.MethodPost, "/api/v1/setup/init", map[string]any{
		"username": "admin", "email": "admin@example.com",
		"password": strings.Repeat("a", 14), "org_name": "Acme",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("setup with 14-char password status = %d, want 400", resp.StatusCode)
	}

	// 15+ chars with unicode and spaces is accepted.
	password := "päss wörd 密码 15!"
	resp, data = env.do(client, http.MethodPost, "/api/v1/setup/init", map[string]any{
		"username": "admin", "email": "admin@example.com",
		"password": password, "org_name": "Acme",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("setup init status = %d, body = %s", resp.StatusCode, data)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("init missing Cache-Control no-store")
	}
	var out struct {
		User         store.User         `json:"user"`
		Organization store.Organization `json:"organization"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("decode init: %v", err)
	}
	if out.User.ID == "" || !out.User.IsSystemAdmin || out.Organization.ID == "" {
		t.Fatalf("unexpected init response: %+v", out)
	}
	sid := findSetCookie(resp.Cookies(), auth.SessionCookieName)
	if sid == nil || sid.Value == "" || !sid.HttpOnly || sid.SameSite != http.SameSiteLaxMode ||
		sid.Path != "/" || sid.Secure || sid.Domain != "" || sid.MaxAge <= 0 {
		t.Fatalf("unexpected session cookie on setup: %+v", sid)
	}

	// Duplicate setup returns 409 Conflict.
	resp, _ = env.do(newClient(t), http.MethodPost, "/api/v1/setup/init", map[string]any{
		"username": "admin2", "email": "admin2@example.com",
		"password": testAdminPassword, "org_name": "Other",
	})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate setup status = %d, want 409", resp.StatusCode)
	}
	if n, _ := env.st.CountUsers(env.ctx); n != 1 {
		t.Fatalf("user count after duplicate setup = %d, want 1", n)
	}

	// Setup creates an authenticated session; /auth/me returns user/orgs/identities.
	resp, data = env.do(client, http.MethodGet, "/api/v1/auth/me", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("me status = %d, body = %s", resp.StatusCode, data)
	}
	var me struct {
		User                store.User                `json:"user"`
		Organizations       []store.Organization      `json:"organizations"`
		FederatedIdentities []store.FederatedIdentity `json:"federated_identities"`
	}
	if err := json.Unmarshal(data, &me); err != nil {
		t.Fatalf("decode me: %v", err)
	}
	if me.User.Username != "admin" || len(me.Organizations) != 1 || len(me.FederatedIdentities) != 0 {
		t.Fatalf("unexpected /me: %+v", me)
	}
	resp, data = env.do(client, http.MethodGet, "/api/v1/setup/status", nil)
	if err := json.Unmarshal(data, &status); err != nil || !status.Initialized {
		t.Fatalf("initialized status after init = %+v, err = %v", status, err)
	}
	_ = resp
}

func TestLoginGenericErrorAndLockout(t *testing.T) {
	env := newTestEnv(t)
	adminClient := newClient(t)
	admin, _ := env.setupAdmin(adminClient)

	loginClient := newClient(t)
	// Unknown user and wrong password return the exact same generic error.
	resp, data := env.do(loginClient, http.MethodPost, "/api/v1/auth/login", map[string]string{
		"identifier": "nobody", "password": "whatever-long-password",
	})
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(data), `"error":"invalid credentials"`) {
		t.Fatalf("unknown user login = %d %s", resp.StatusCode, data)
	}
	for i := 0; i < 5; i++ {
		resp, data = env.do(loginClient, http.MethodPost, "/api/v1/auth/login", map[string]string{
			"identifier": "admin", "password": "wrong password that is long",
		})
		if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(data), `"error":"invalid credentials"`) {
			t.Fatalf("wrong password attempt %d = %d %s", i+1, resp.StatusCode, data)
		}
	}
	var failed int
	var lockedUntil int64
	if err := env.st.DB().QueryRow(`SELECT failed_login_count, locked_until FROM users WHERE id = ?`, admin.ID).Scan(&failed, &lockedUntil); err != nil {
		t.Fatalf("query lockout: %v", err)
	}
	if failed < 5 || lockedUntil <= time.Now().Unix() {
		t.Fatalf("failed_login_count=%d locked_until=%d, want locked after 5 failures", failed, lockedUntil)
	}
	// Correct password while locked still yields generic 401.
	resp, data = env.do(loginClient, http.MethodPost, "/api/v1/auth/login", map[string]string{
		"identifier": "admin", "password": testAdminPassword,
	})
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(data), `"error":"invalid credentials"`) {
		t.Fatalf("locked login = %d %s", resp.StatusCode, data)
	}
	// Disabled account also yields generic 401.
	disabledHash, _ := auth.HashPassword("disabled user password 15")
	disabled, err := env.st.CreateUser(env.ctx, "disabled", "disabled@example.com", disabledHash, false)
	if err != nil {
		t.Fatalf("CreateUser disabled: %v", err)
	}
	if _, err := env.st.DB().Exec(`UPDATE users SET disabled = 1 WHERE id = ?`, disabled.ID); err != nil {
		t.Fatalf("disable user: %v", err)
	}
	resp, data = env.do(newClient(t), http.MethodPost, "/api/v1/auth/login", map[string]string{
		"identifier": "disabled", "password": "disabled user password 15",
	})
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(data), `"error":"invalid credentials"`) {
		t.Fatalf("disabled login = %d %s", resp.StatusCode, data)
	}
	// Audit log contains lockout event.
	resp, data = env.do(adminClient, http.MethodGet, "/api/v1/admin/audit-logs", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("audit logs = %d %s", resp.StatusCode, data)
	}
	if !strings.Contains(string(data), "login_lockout") || !strings.Contains(string(data), "login_failure") {
		t.Fatalf("audit logs missing login events: %s", data)
	}
}

func TestLogoutClearsCookieAndRevokesSession(t *testing.T) {
	env := newTestEnv(t)
	client := newClient(t)
	_, _ = env.setupAdmin(client)
	cookie := cookieFromJar(client, env.ts.URL, auth.SessionCookieName)
	if cookie == nil {
		t.Fatalf("no session cookie after setup")
	}
	sessionID := strings.Split(cookie.Value, ".")[0]

	resp, _ := env.do(client, http.MethodPost, "/api/v1/auth/logout", nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("logout status = %d, want 204", resp.StatusCode)
	}
	if resp.Header.Get("Clear-Site-Data") != `"cache", "cookies", "storage"` {
		t.Fatalf("Clear-Site-Data = %q", resp.Header.Get("Clear-Site-Data"))
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("logout Cache-Control = %q", resp.Header.Get("Cache-Control"))
	}
	cleared := findSetCookie(resp.Cookies(), auth.SessionCookieName)
	if cleared == nil || cleared.Value != "" || cleared.MaxAge >= 0 {
		t.Fatalf("logout cookie not cleared: %+v", cleared)
	}
	// Reuse old cookie: must be rejected because session is revoked server-side.
	req, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/api/v1/auth/me", nil)
	req.Header.Set("X-Requested-With", auth.CSRFHeaderValue)
	req.Header.Set("Cookie", auth.SessionCookieName+"="+cookie.Value)
	oldResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("old cookie request: %v", err)
	}
	oldResp.Body.Close()
	if oldResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked session status = %d, want 401", oldResp.StatusCode)
	}
	var revoked int
	if err := env.st.DB().QueryRow(`SELECT revoked FROM sessions WHERE id = ?`, sessionID).Scan(&revoked); err != nil {
		t.Fatalf("query revoked: %v", err)
	}
	if revoked != 1 {
		t.Fatalf("session revoked = %d, want 1", revoked)
	}
}

func TestChangePasswordRotatesAndRevokesOtherSessions(t *testing.T) {
	env := newTestEnv(t)
	clientA := newClient(t)
	admin, _ := env.setupAdmin(clientA)
	oldCookie := cookieFromJar(clientA, env.ts.URL, auth.SessionCookieName)

	// Second independent session for the same user.
	clientB := newClient(t)
	resp, data := env.do(clientB, http.MethodPost, "/api/v1/auth/login", map[string]string{
		"identifier": "admin", "password": testAdminPassword,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("second login = %d %s", resp.StatusCode, data)
	}
	// List sessions: both active, exactly one marked current.
	resp, data = env.do(clientA, http.MethodGet, "/api/v1/auth/sessions", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list sessions = %d %s", resp.StatusCode, data)
	}
	var list struct {
		Sessions []sessionResponse `json:"sessions"`
	}
	if err := json.Unmarshal(data, &list); err != nil {
		t.Fatalf("decode sessions: %v", err)
	}
	currentCount := 0
	for _, s := range list.Sessions {
		if s.Current {
			currentCount++
		}
	}
	if len(list.Sessions) < 2 || currentCount != 1 {
		t.Fatalf("sessions = %+v, want >=2 with one current", list.Sessions)
	}

	newPassword := "new correct horse battery staple"
	// Wrong current password rejected without changing anything.
	resp, _ = env.do(clientA, http.MethodPost, "/api/v1/auth/change-password", map[string]string{
		"current_password": "not the current password",
		"new_password":     newPassword,
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("change password wrong current = %d, want 400", resp.StatusCode)
	}
	// New password shorter than 15 rejected.
	resp, _ = env.do(clientA, http.MethodPost, "/api/v1/auth/change-password", map[string]string{
		"current_password": testAdminPassword,
		"new_password":     "too short",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("change password short new = %d, want 400", resp.StatusCode)
	}
	resp, data = env.do(clientA, http.MethodPost, "/api/v1/auth/change-password", map[string]string{
		"current_password": testAdminPassword,
		"new_password":     newPassword,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("change password = %d %s", resp.StatusCode, data)
	}
	newCookie := cookieFromJar(clientA, env.ts.URL, auth.SessionCookieName)
	if newCookie == nil || newCookie.Value == oldCookie.Value {
		t.Fatalf("session was not rotated: old=%v new=%v", oldCookie, newCookie)
	}
	// Old cookie is revoked.
	req, _ := http.NewRequest(http.MethodGet, env.ts.URL+"/api/v1/auth/me", nil)
	req.Header.Set("X-Requested-With", auth.CSRFHeaderValue)
	req.Header.Set("Cookie", auth.SessionCookieName+"="+oldCookie.Value)
	oldResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("old cookie request: %v", err)
	}
	oldResp.Body.Close()
	if oldResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old rotated session status = %d, want 401", oldResp.StatusCode)
	}
	// Other session (clientB) is revoked.
	resp, _ = env.do(clientB, http.MethodGet, "/api/v1/auth/me", nil)
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("other session status = %d, want 401", resp.StatusCode)
	}
	// New session works and new password authenticates.
	resp, data = env.do(clientA, http.MethodGet, "/api/v1/auth/me", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("rotated session me = %d %s", resp.StatusCode, data)
	}
	resp, _ = env.do(newClient(t), http.MethodPost, "/api/v1/auth/login", map[string]string{
		"identifier": "admin", "password": testAdminPassword,
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old password login = %d, want 401", resp.StatusCode)
	}
	resp, data = env.do(newClient(t), http.MethodPost, "/api/v1/auth/login", map[string]string{
		"identifier": "admin", "password": newPassword,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("new password login = %d %s", resp.StatusCode, data)
	}
	_ = admin
}

func TestOrganizationIsolation(t *testing.T) {
	env := newTestEnv(t)
	adminClient := newClient(t)
	_, orgA := env.setupAdmin(adminClient)
	orgB := env.createOrg(adminClient, "Beta", "beta")

	// User B belongs only to org B.
	userB := env.createUserAndLogin("userb", "userb@example.com", "user b long password 15")
	var userBID string
	if err := env.st.DB().QueryRow(`SELECT id FROM users WHERE username = 'userb'`).Scan(&userBID); err != nil {
		t.Fatalf("query userB: %v", err)
	}
	if _, err := env.st.AddMember(env.ctx, orgB.ID, userBID, "owner"); err != nil {
		t.Fatalf("AddMember: %v", err)
	}

	// Admin creates a pre-auth key and registers a node in org A.
	_, rawKeyA := env.createKey(adminClient, orgA.ID, true)
	resp, data := env.do(adminClient, http.MethodPost, "/api/v1/vpn/register", map[string]any{
		"auth_key":    rawKeyA,
		"public_key":  wgPublicKey(1),
		"hostname":    "node-a",
		"listen_port": 51820,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register node A = %d %s", resp.StatusCode, data)
	}
	var regA vpnRegisterResponse
	if err := json.Unmarshal(data, &regA); err != nil {
		t.Fatalf("decode register A: %v", err)
	}

	// User B must not access org A resources.
	for _, tc := range []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodGet, "/api/v1/orgs/" + orgA.ID + "/nodes", nil},
		{http.MethodGet, "/api/v1/orgs/" + orgA.ID + "/keys", nil},
		{http.MethodPost, "/api/v1/orgs/" + orgA.ID + "/keys", map[string]any{"reusable": true, "expires_in_hours": 1}},
		{http.MethodPatch, "/api/v1/orgs/" + orgA.ID + "/nodes/" + regA.NodeID, map[string]any{"authorized": false}},
		{http.MethodDelete, "/api/v1/orgs/" + orgA.ID + "/nodes/" + regA.NodeID, nil},
		{http.MethodGet, "/api/v1/orgs/" + orgA.ID + "/members", nil},
		{http.MethodDelete, "/api/v1/orgs/" + orgA.ID + "/keys/whatever", nil},
	} {
		resp, data := env.do(userB, tc.method, tc.path, tc.body)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("user B %s %s = %d (%s), want 403", tc.method, tc.path, resp.StatusCode, data)
		}
	}
	// User B can access own org B resources.
	resp, data = env.do(userB, http.MethodGet, "/api/v1/orgs/"+orgB.ID+"/nodes", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("user B own org nodes = %d %s", resp.StatusCode, data)
	}
	resp, data = env.do(userB, http.MethodGet, "/api/v1/orgs/"+orgB.ID+"/keys", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("user B own org keys = %d %s", resp.StatusCode, data)
	}
	// Node from org A cannot be deleted via org B path even by org B owner.
	resp, data = env.do(userB, http.MethodDelete, "/api/v1/orgs/"+orgB.ID+"/nodes/"+regA.NodeID, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("cross-org node delete = %d %s, want 404", resp.StatusCode, data)
	}
	// Non-admin cannot create orgs.
	resp, data = env.do(userB, http.MethodPost, "/api/v1/orgs", map[string]any{"name": "Gamma", "slug": "gamma"})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("user B create org = %d %s, want 403", resp.StatusCode, data)
	}
	// System admin sees all organizations.
	resp, data = env.do(adminClient, http.MethodGet, "/api/v1/orgs", nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(data), orgA.ID) || !strings.Contains(string(data), orgB.ID) {
		t.Fatalf("admin list orgs = %d %s", resp.StatusCode, data)
	}
}

func TestPreAuthKeysVPNRegisterAndSyncPeers(t *testing.T) {
	env := newTestEnv(t)
	adminClient := newClient(t)
	_, orgA := env.setupAdmin(adminClient)
	orgB := env.createOrg(adminClient, "Beta", "beta")

	keyA, rawKeyA := env.createKey(adminClient, orgA.ID, true)
	_, rawKeyB := env.createKey(adminClient, orgB.ID, true)
	if !strings.HasPrefix(rawKeyA, "vpk_") || keyA.ID == "" || keyA.KeyPrefix != rawKeyA[:12] {
		t.Fatalf("unexpected created key: %+v raw=%q", keyA, rawKeyA)
	}
	// Only the SHA-256 hash is stored, never the raw key.
	var storedKeyHash string
	if err := env.st.DB().QueryRow(`SELECT key_hash FROM pre_auth_keys WHERE id = ?`, keyA.ID).Scan(&storedKeyHash); err != nil {
		t.Fatalf("query key hash: %v", err)
	}
	if storedKeyHash == rawKeyA || len(storedKeyHash) != 64 || strings.Contains(storedKeyHash, rawKeyA) {
		t.Fatalf("stored key hash %q is invalid or leaked raw key", storedKeyHash)
	}
	// Listing keys never exposes raw_key or key_hash.
	resp, data := env.do(adminClient, http.MethodGet, "/api/v1/orgs/"+orgA.ID+"/keys", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list keys = %d %s", resp.StatusCode, data)
	}
	if strings.Contains(string(data), rawKeyA) || strings.Contains(string(data), `"key_hash"`) {
		t.Fatalf("list keys leaked secret material: %s", data)
	}

	// Invalid WireGuard public key rejected.
	resp, _ = env.do(adminClient, http.MethodPost, "/api/v1/vpn/register", map[string]any{
		"auth_key": rawKeyA, "public_key": "not-base64", "hostname": "bad",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("register invalid pubkey status = %d, want 400", resp.StatusCode)
	}

	register := func(key, hostname string, seed byte) vpnRegisterResponse {
		t.Helper()
		resp, data := env.do(adminClient, http.MethodPost, "/api/v1/vpn/register", map[string]any{
			"auth_key":    key,
			"public_key":  wgPublicKey(seed),
			"hostname":    hostname,
			"listen_port": 51820,
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("register %s = %d %s", hostname, resp.StatusCode, data)
		}
		var out vpnRegisterResponse
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatalf("decode register %s: %v", hostname, err)
		}
		return out
	}
	node1 := register(rawKeyA, "node-1", 1)
	node2 := register(rawKeyA, "node-2", 2)
	node3 := register(rawKeyB, "node-3", 3)

	if node1.NodeID == "" || node1.NodeToken == "" || node1.MeshIP == "" || node1.OrgCIDR != orgA.CIDR || node1.DNSDomain != orgA.DNSDomain {
		t.Fatalf("unexpected node1 registration: %+v", node1)
	}
	if node1.MeshIP == node2.MeshIP || node2.OrgCIDR != orgA.CIDR || node2.MeshIP == node3.MeshIP {
		t.Fatalf("mesh IPs not unique: %q %q %q", node1.MeshIP, node2.MeshIP, node3.MeshIP)
	}
	if len(node1.Peers) != 0 {
		t.Fatalf("node1 peers = %+v, want empty", node1.Peers)
	}
	if len(node2.Peers) != 1 || node2.Peers[0].NodeID != node1.NodeID || node2.Peers[0].PersistentKeepaliveSec != 25 {
		t.Fatalf("node2 peers = %+v, want node1 only", node2.Peers)
	}
	if len(node3.Peers) != 0 {
		t.Fatalf("node3 (other org) peers = %+v, want empty", node3.Peers)
	}
	var storedTokenHash string
	if err := env.st.DB().QueryRow(`SELECT token_hash FROM nodes WHERE id = ?`, node1.NodeID).Scan(&storedTokenHash); err != nil {
		t.Fatalf("query node token hash: %v", err)
	}
	if storedTokenHash == node1.NodeToken || len(storedTokenHash) != 64 || strings.Contains(storedTokenHash, node1.NodeToken) {
		t.Fatalf("stored token hash %q invalid or leaked raw token", storedTokenHash)
	}

	// Sync node1: peers are authorized nodes in the same org only, excluding self.
	syncClient := &http.Client{Timeout: 10 * time.Second}
	body, _ := json.Marshal(map[string]any{
		"endpoint": "", "listen_port": 51821, "rx_bytes": 12345, "tx_bytes": 67890,
	})
	req, _ := http.NewRequest(http.MethodPost, env.ts.URL+"/api/v1/vpn/sync", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+node1.NodeToken)
	syncResp, err := syncClient.Do(req)
	if err != nil {
		t.Fatalf("sync request: %v", err)
	}
	syncData, _ := io.ReadAll(syncResp.Body)
	syncResp.Body.Close()
	if syncResp.StatusCode != http.StatusOK {
		t.Fatalf("sync status = %d, body = %s", syncResp.StatusCode, syncData)
	}
	var syncOut vpnSyncResponse
	if err := json.Unmarshal(syncData, &syncOut); err != nil {
		t.Fatalf("decode sync: %v", err)
	}
	if syncOut.NodeID != node1.NodeID || syncOut.MeshIP != node1.MeshIP || syncOut.OrgCIDR != orgA.CIDR || !syncOut.Authorized {
		t.Fatalf("unexpected sync response: %+v", syncOut)
	}
	if len(syncOut.Peers) != 1 || syncOut.Peers[0].NodeID != node2.NodeID {
		t.Fatalf("sync peers = %+v, want only same-org node2", syncOut.Peers)
	}
	for _, p := range syncOut.Peers {
		if p.NodeID == node1.NodeID || p.NodeID == node3.NodeID {
			t.Fatalf("sync peers contain self or cross-org node: %+v", p)
		}
		if p.PersistentKeepaliveSec != 25 || p.AllowedIPs == nil {
			t.Fatalf("peer missing keepalive/allowed_ips: %+v", p)
		}
	}
	// Endpoint fallback used remote IP + listen_port and stats/last_seen updated.
	resp, data = env.do(adminClient, http.MethodGet, "/api/v1/orgs/"+orgA.ID+"/nodes", nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("list nodes = %d %s", resp.StatusCode, data)
	}
	var nodeList struct {
		Nodes []store.Node `json:"nodes"`
	}
	if err := json.Unmarshal(data, &nodeList); err != nil {
		t.Fatalf("decode nodes: %v", err)
	}
	var foundNode1 *store.Node
	for i := range nodeList.Nodes {
		if nodeList.Nodes[i].ID == node1.NodeID {
			foundNode1 = &nodeList.Nodes[i]
		}
	}
	if foundNode1 == nil {
		t.Fatalf("node1 not in node list")
	}
	if !strings.HasSuffix(foundNode1.Endpoint, ":51821") || foundNode1.RxBytes != 12345 || foundNode1.TxBytes != 67890 || foundNode1.LastSeenAt == 0 {
		t.Fatalf("node1 sync fields not persisted: %+v", foundNode1)
	}

	// Unauthorized peers are excluded from sync.
	resp, data = env.do(adminClient, http.MethodPatch, "/api/v1/orgs/"+orgA.ID+"/nodes/"+node2.NodeID, map[string]any{"authorized": false})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update node2 = %d %s", resp.StatusCode, data)
	}
	body, _ = json.Marshal(map[string]any{"endpoint": "203.0.113.10:51820", "listen_port": 51820, "rx_bytes": 1, "tx_bytes": 2})
	req, _ = http.NewRequest(http.MethodPost, env.ts.URL+"/api/v1/vpn/sync", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+node1.NodeToken)
	syncResp, err = syncClient.Do(req)
	if err != nil {
		t.Fatalf("sync2 request: %v", err)
	}
	syncData, _ = io.ReadAll(syncResp.Body)
	syncResp.Body.Close()
	if syncResp.StatusCode != http.StatusOK {
		t.Fatalf("sync2 status = %d %s", syncResp.StatusCode, syncData)
	}
	if err := json.Unmarshal(syncData, &syncOut); err != nil {
		t.Fatalf("decode sync2: %v", err)
	}
	if len(syncOut.Peers) != 0 {
		t.Fatalf("sync2 peers = %+v, want empty after node2 unauthorized", syncOut.Peers)
	}

	// Invalid/missing node token rejected.
	resp, _ = env.do(adminClient, http.MethodPost, "/api/v1/vpn/sync", map[string]any{"rx_bytes": 0})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("sync without bearer = %d, want 401", resp.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodPost, env.ts.URL+"/api/v1/vpn/sync", bytes.NewReader([]byte(`{}`)))
	req.Header.Set("Authorization", "Bearer invalid-token")
	syncResp, err = syncClient.Do(req)
	if err != nil {
		t.Fatalf("invalid sync request: %v", err)
	}
	syncResp.Body.Close()
	if syncResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("sync invalid bearer = %d, want 401", syncResp.StatusCode)
	}

	// Single-use key works once, then is rejected.
	_, singleKey := env.createKey(adminClient, orgA.ID, false)
	_ = register(singleKey, "node-4", 4)
	resp, data = env.do(adminClient, http.MethodPost, "/api/v1/vpn/register", map[string]any{
		"auth_key": singleKey, "public_key": wgPublicKey(5), "hostname": "node-5",
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("reused single-use key status = %d (%s), want 401", resp.StatusCode, data)
	}

	// Revoked key is rejected.
	revokedKey, revokedRaw := env.createKey(adminClient, orgA.ID, true)
	resp, data = env.do(adminClient, http.MethodDelete, "/api/v1/orgs/"+orgA.ID+"/keys/"+revokedKey.ID, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("revoke key = %d %s", resp.StatusCode, data)
	}
	resp, _ = env.do(adminClient, http.MethodPost, "/api/v1/vpn/register", map[string]any{
		"auth_key": revokedRaw, "public_key": wgPublicKey(6), "hostname": "node-6",
	})
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked key register status = %d, want 401", resp.StatusCode)
	}
}

func TestHubSpokeTopologyAPI(t *testing.T) {
	env := newTestEnv(t)
	adminClient := newClient(t)
	_, orgA := env.setupAdmin(adminClient)
	orgB := env.createOrg(adminClient, "Beta", "beta")

	// PATCH /api/v1/orgs/{orgId} switches topology (and optional name).
	resp, data := env.do(adminClient, http.MethodPatch, "/api/v1/orgs/"+orgA.ID, map[string]any{
		"name":          "Acme Hub",
		"topology_mode": "hub-spoke",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update org = %d %s", resp.StatusCode, data)
	}
	var updatedOrg store.Organization
	if err := json.Unmarshal(data, &updatedOrg); err != nil {
		t.Fatalf("decode updated org: %v", err)
	}
	if updatedOrg.TopologyMode != "hub-spoke" || updatedOrg.Name != "Acme Hub" {
		t.Fatalf("updated org = %+v, want hub-spoke and renamed", updatedOrg)
	}
	resp, data = env.do(adminClient, http.MethodPatch, "/api/v1/orgs/"+orgA.ID, map[string]any{
		"name": "Acme Hub 2",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("update org name only = %d %s", resp.StatusCode, data)
	}
	if err := json.Unmarshal(data, &updatedOrg); err != nil || updatedOrg.TopologyMode != "hub-spoke" || updatedOrg.Name != "Acme Hub 2" {
		t.Fatalf("name-only org update = %+v, err = %v", updatedOrg, err)
	}
	resp, data = env.do(adminClient, http.MethodPatch, "/api/v1/orgs/"+orgA.ID, map[string]any{
		"topology_mode": "star",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid topology_mode = %d %s, want 400", resp.StatusCode, data)
	}

	// Org-member (non-admin) cannot update the organization.
	memberClient := env.createUserAndLogin("topologymember", "topologymember@example.com", "topology member strong password")
	var memberID string
	if err := env.st.DB().QueryRow(`SELECT id FROM users WHERE username = 'topologymember'`).Scan(&memberID); err != nil {
		t.Fatalf("query member: %v", err)
	}
	if _, err := env.st.AddMember(env.ctx, orgA.ID, memberID, "member"); err != nil {
		t.Fatalf("AddMember member: %v", err)
	}
	resp, data = env.do(memberClient, http.MethodPatch, "/api/v1/orgs/"+orgA.ID, map[string]any{
		"topology_mode": "mesh",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("member update org = %d %s, want 403", resp.StatusCode, data)
	}

	_, rawKeyA := env.createKey(adminClient, orgA.ID, true)
	_, rawKeyB := env.createKey(adminClient, orgB.ID, true)
	register := func(key, hostname string, seed byte) vpnRegisterResponse {
		t.Helper()
		resp, data := env.do(adminClient, http.MethodPost, "/api/v1/vpn/register", map[string]any{
			"auth_key":    key,
			"public_key":  wgPublicKey(seed),
			"hostname":    hostname,
			"listen_port": 51820,
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("register %s = %d %s", hostname, resp.StatusCode, data)
		}
		var out vpnRegisterResponse
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatalf("decode register %s: %v", hostname, err)
		}
		return out
	}
	hub1 := register(rawKeyA, "hub-1", 31)
	if hub1.TopologyMode != "hub-spoke" || hub1.IsHub {
		t.Fatalf("register response topology = %+v, want hub-spoke and is_hub false", hub1)
	}
	hub2 := register(rawKeyA, "hub-2", 32)
	pinned := register(rawKeyA, "pinned-spoke", 33)
	unpinned := register(rawKeyA, "unpinned-spoke", 34)
	orgBHub := register(rawKeyB, "org-b-hub", 35)

	patchNode := func(nodeID string, body map[string]any) (int, []byte, store.Node) {
		t.Helper()
		resp, data := env.do(adminClient, http.MethodPatch, "/api/v1/orgs/"+orgA.ID+"/nodes/"+nodeID, body)
		var n store.Node
		if resp.StatusCode == http.StatusOK {
			if err := json.Unmarshal(data, &n); err != nil {
				t.Fatalf("decode node patch: %v (%s)", err, data)
			}
		}
		return resp.StatusCode, data, n
	}
	// Promote nodes to hubs.
	status, data, gotHub1 := patchNode(hub1.NodeID, map[string]any{"is_hub": true})
	if status != http.StatusOK || !gotHub1.IsHub || gotHub1.HubNodeID != "" {
		t.Fatalf("promote hub1 = %d %s (%+v)", status, data, gotHub1)
	}
	status, data, gotHub2 := patchNode(hub2.NodeID, map[string]any{"is_hub": true})
	if status != http.StatusOK || !gotHub2.IsHub {
		t.Fatalf("promote hub2 = %d %s", status, data)
	}
	// Promote the org B node in its own organization.
	resp, data = env.do(adminClient, http.MethodPatch, "/api/v1/orgs/"+orgB.ID+"/nodes/"+orgBHub.NodeID, map[string]any{"is_hub": true})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("promote org B hub = %d %s", resp.StatusCode, data)
	}

	// Pin spoke to hub and validate invalid hub_node_id cases.
	status, data, gotPinned := patchNode(pinned.NodeID, map[string]any{"hub_node_id": hub1.NodeID})
	if status != http.StatusOK || gotPinned.HubNodeID != hub1.NodeID {
		t.Fatalf("pin spoke = %d %s (%+v)", status, data, gotPinned)
	}
	for _, tc := range []struct {
		name string
		node string
		body map[string]any
	}{
		{"self pin", pinned.NodeID, map[string]any{"hub_node_id": pinned.NodeID}},
		{"non-hub pin", pinned.NodeID, map[string]any{"hub_node_id": unpinned.NodeID}},
		{"cross-org pin", pinned.NodeID, map[string]any{"hub_node_id": orgBHub.NodeID}},
		{"hub pinned to hub", hub1.NodeID, map[string]any{"hub_node_id": hub2.NodeID}},
		{"hub with pin on promote", hub1.NodeID, map[string]any{"is_hub": true, "hub_node_id": hub2.NodeID}},
	} {
		status, data, _ := patchNode(tc.node, tc.body)
		if status != http.StatusBadRequest {
			t.Fatalf("%s = %d %s, want 400", tc.name, status, data)
		}
	}

	// Promoting a pinned spoke to hub automatically clears its hub_node_id.
	status, data, _ = patchNode(unpinned.NodeID, map[string]any{"hub_node_id": hub1.NodeID})
	if status != http.StatusOK {
		t.Fatalf("pin unpinned node = %d %s", status, data)
	}
	status, data, promoted := patchNode(unpinned.NodeID, map[string]any{"is_hub": true})
	if status != http.StatusOK || !promoted.IsHub || promoted.HubNodeID != "" {
		t.Fatalf("promote pinned node = %d %s (%+v)", status, data, promoted)
	}
	status, data, demoted := patchNode(unpinned.NodeID, map[string]any{"is_hub": false})
	if status != http.StatusOK || demoted.IsHub || demoted.HubNodeID != "" {
		t.Fatalf("demote promoted node = %d %s (%+v)", status, data, demoted)
	}

	// Set extra AllowedIPs (with an overlapping CIDR) and deterministic hub order.
	for _, patch := range []struct {
		nodeID  string
		allowed []string
	}{
		{hub1.NodeID, []string{"10.1.0.0/24", "10.99.0.0/24"}},
		{hub2.NodeID, []string{"10.2.0.0/24", "10.99.0.0/24"}},
		{pinned.NodeID, []string{"10.10.0.0/24"}},
		{unpinned.NodeID, []string{"10.30.0.0/24"}},
	} {
		status, data, _ := patchNode(patch.nodeID, map[string]any{"allowed_ips": patch.allowed})
		if status != http.StatusOK {
			t.Fatalf("set allowed_ips for %s = %d %s", patch.nodeID, status, data)
		}
	}
	if _, err := env.st.DB().Exec(`UPDATE nodes SET created_at = 100 WHERE id = ?`, hub1.NodeID); err != nil {
		t.Fatalf("set hub1 created_at: %v", err)
	}
	if _, err := env.st.DB().Exec(`UPDATE nodes SET created_at = 200 WHERE id = ?`, hub2.NodeID); err != nil {
		t.Fatalf("set hub2 created_at: %v", err)
	}

	syncNode := func(token string) vpnSyncResponse {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"listen_port": 51820})
		req, err := http.NewRequest(http.MethodPost, env.ts.URL+"/api/v1/vpn/sync", bytes.NewReader(body))
		if err != nil {
			t.Fatalf("new sync request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("sync request: %v", err)
		}
		data, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("sync status = %d, body = %s", resp.StatusCode, data)
		}
		var out vpnSyncResponse
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatalf("decode sync: %v", err)
		}
		return out
	}
	peerByID := func(peers []peerConfig) map[string]peerConfig {
		t.Helper()
		out := make(map[string]peerConfig, len(peers))
		for _, p := range peers {
			out[p.NodeID] = p
		}
		return out
	}
	contains := func(values []string, want string) bool {
		for _, v := range values {
			if v == want {
				return true
			}
		}
		return false
	}

	// Hub sync: topology info, other hubs, spokes pinned to it, unpinned spokes.
	hub1Sync := syncNode(hub1.NodeToken)
	if hub1Sync.TopologyMode != "hub-spoke" || !hub1Sync.IsHub {
		t.Fatalf("hub1 sync topology = %+v, want hub-spoke/is_hub", hub1Sync)
	}
	if len(hub1Sync.Peers) != 3 {
		t.Fatalf("hub1 sync peers = %+v, want hub2, pinned, unpinned", hub1Sync.Peers)
	}
	hub1Peers := peerByID(hub1Sync.Peers)
	if _, ok := hub1Peers[hub2.NodeID]; !ok {
		t.Error("hub1 sync missing hub2")
	}
	if p, ok := hub1Peers[pinned.NodeID]; !ok || !contains(p.AllowedIPs, "10.10.0.0/24") {
		t.Errorf("hub1 sync pinned peer = %+v, ok=%v", p, ok)
	}
	if p, ok := hub1Peers[unpinned.NodeID]; !ok || !contains(p.AllowedIPs, "10.30.0.0/24") {
		t.Errorf("hub1 sync unpinned peer = %+v, ok=%v", p, ok)
	}
	if _, ok := hub1Peers[hub1.NodeID]; ok {
		t.Error("hub1 sync must exclude self")
	}

	// Pinned spoke sync: only its hub, with org CIDR and all other extras.
	pinnedSync := syncNode(pinned.NodeToken)
	if pinnedSync.TopologyMode != "hub-spoke" || pinnedSync.IsHub {
		t.Fatalf("pinned sync topology = %+v, want hub-spoke/spoke", pinnedSync)
	}
	if len(pinnedSync.Peers) != 1 || pinnedSync.Peers[0].NodeID != hub1.NodeID {
		t.Fatalf("pinned sync peers = %+v, want only hub1", pinnedSync.Peers)
	}
	pinnedAllowed := pinnedSync.Peers[0].AllowedIPs
	if !contains(pinnedAllowed, orgA.CIDR) {
		t.Errorf("pinned sync hub AllowedIPs missing org CIDR %q: %v", orgA.CIDR, pinnedAllowed)
	}
	for _, want := range []string{"10.1.0.0/24", "10.2.0.0/24", "10.99.0.0/24", "10.30.0.0/24"} {
		if !contains(pinnedAllowed, want) {
			t.Errorf("pinned sync hub AllowedIPs missing %q: %v", want, pinnedAllowed)
		}
	}
	if contains(pinnedAllowed, "10.10.0.0/24") {
		t.Errorf("pinned sync must exclude self extra CIDR: %v", pinnedAllowed)
	}
	seenPinned := map[string]int{}
	for _, cidr := range pinnedAllowed {
		seenPinned[cidr]++
	}
	for cidr, count := range seenPinned {
		if count != 1 {
			t.Errorf("pinned sync AllowedIPs duplicate %q (%d)", cidr, count)
		}
	}

	// Unpinned spoke sync: all hubs with no duplicate exact CIDR across peers.
	unpinnedSync := syncNode(unpinned.NodeToken)
	if unpinnedSync.TopologyMode != "hub-spoke" || unpinnedSync.IsHub {
		t.Fatalf("unpinned sync topology = %+v, want hub-spoke/spoke", unpinnedSync)
	}
	if len(unpinnedSync.Peers) != 2 {
		t.Fatalf("unpinned sync peers = %+v, want two hubs", unpinnedSync.Peers)
	}
	if unpinnedSync.Peers[0].NodeID != hub1.NodeID || unpinnedSync.Peers[1].NodeID != hub2.NodeID {
		t.Fatalf("unpinned sync hub order = [%s,%s], want hub1 then hub2",
			unpinnedSync.Peers[0].NodeID, unpinnedSync.Peers[1].NodeID)
	}
	primaryAllowed := unpinnedSync.Peers[0].AllowedIPs
	secondaryAllowed := unpinnedSync.Peers[1].AllowedIPs
	if !contains(primaryAllowed, orgA.CIDR) {
		t.Errorf("primary hub AllowedIPs missing org CIDR: %v", primaryAllowed)
	}
	if contains(secondaryAllowed, orgA.CIDR) {
		t.Errorf("secondary hub must not receive org CIDR: %v", secondaryAllowed)
	}
	if !contains(primaryAllowed, "10.1.0.0/24") || !contains(primaryAllowed, "10.10.0.0/24") {
		t.Errorf("primary hub AllowedIPs missing unassigned extras: %v", primaryAllowed)
	}
	for _, want := range []string{"10.2.0.0/24", "10.99.0.0/24"} {
		if !contains(secondaryAllowed, want) {
			t.Errorf("secondary hub AllowedIPs missing %q: %v", want, secondaryAllowed)
		}
	}
	acrossPeers := map[string]int{}
	for _, peer := range unpinnedSync.Peers {
		for _, cidr := range peer.AllowedIPs {
			acrossPeers[cidr]++
		}
	}
	for cidr, count := range acrossPeers {
		if count != 1 {
			t.Errorf("CIDR %q duplicated across unpinned sync peers (%d)", cidr, count)
		}
	}
	_ = adminClient
}

func TestStartProbeServer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	addr, err := StartProbeServer(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("StartProbeServer: %v", err)
	}
	if addr == nil || addr.Network() != "udp" {
		t.Fatalf("bound addr = %v, want udp addr", addr)
	}

	conn, err := net.Dial("udp", addr.String())
	if err != nil {
		t.Fatalf("dial probe server: %v", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("set deadline: %v", err)
	}

	nonce := []byte{0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80}
	req := append([]byte("MVPN"), 0x01)
	req = append(req, nonce...)
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("write probe request: %v", err)
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read probe response: %v", err)
	}
	resp := buf[:n]
	if len(resp) < 5+8+1 {
		t.Fatalf("probe response too short: %x", resp)
	}
	if string(resp[:4]) != "MVPN" || resp[4] != 0x02 {
		t.Fatalf("probe response header = %x, want MVPN/0x02", resp[:5])
	}
	if !bytes.Equal(resp[5:13], nonce) {
		t.Errorf("probe response nonce = %x, want %x", resp[5:13], nonce)
	}
	addrLen := int(resp[13])
	if len(resp) != 14+addrLen {
		t.Fatalf("probe response length = %d, addrLen = %d", len(resp), addrLen)
	}
	observed := string(resp[14:])
	if observed != conn.LocalAddr().String() {
		t.Errorf("observed addr = %q, want %q", observed, conn.LocalAddr().String())
	}

	cancel()
}

func TestVPNNATTraversalAndLatencyHubAPI(t *testing.T) {
	env := newTestEnv(t)
	env.cfg.PublicSTUNEndpoint = "stun.example.com:3478"
	adminClient := newClient(t)
	_, orgA := env.setupAdmin(adminClient)
	orgB := env.createOrg(adminClient, "Beta NAT", "beta-nat")

	resp, data := env.do(adminClient, http.MethodPatch, "/api/v1/orgs/"+orgA.ID, map[string]any{
		"topology_mode": "hub-spoke",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("set hub-spoke = %d %s", resp.StatusCode, data)
	}
	_, rawKeyA := env.createKey(adminClient, orgA.ID, true)
	_, rawKeyB := env.createKey(adminClient, orgB.ID, true)

	register := func(key, hostname string, seed byte, extra map[string]any) vpnRegisterResponse {
		t.Helper()
		body := map[string]any{
			"auth_key":    key,
			"public_key":  wgPublicKey(seed),
			"hostname":    hostname,
			"listen_port": 51820,
		}
		for k, v := range extra {
			body[k] = v
		}
		resp, data := env.do(adminClient, http.MethodPost, "/api/v1/vpn/register", body)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("register %s = %d %s", hostname, resp.StatusCode, data)
		}
		var out vpnRegisterResponse
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatalf("decode register %s: %v", hostname, err)
		}
		return out
	}
	hub1 := register(rawKeyA, "nat-hub-1", 41, map[string]any{
		"endpoint":        "198.51.100.1:51820",
		"local_endpoints": []string{"10.0.0.1:51820"},
		"relay_port":      51820,
		"connection_mode": "hub",
	})
	hub2 := register(rawKeyA, "nat-hub-2", 42, map[string]any{
		"endpoint":        "198.51.100.2:51820",
		"local_endpoints": []string{"10.0.0.2:51820"},
		"relay_port":      51821,
		"connection_mode": "hub",
	})
	spoke := register(rawKeyA, "nat-spoke", 43, nil)
	orgBHub := register(rawKeyB, "nat-org-b-hub", 44, nil)

	if len(spoke.STUNServers) != 1 || spoke.STUNServers[0] != "stun.example.com:3478" {
		t.Fatalf("register stun_servers = %v, want [stun.example.com:3478]", spoke.STUNServers)
	}
	if spoke.Hubs == nil || len(spoke.Hubs) != 0 {
		t.Fatalf("register hubs = %#v, want empty non-nil slice", spoke.Hubs)
	}

	// Registration persists NAT traversal fields.
	persistedHub2, err := env.st.GetNodeByID(env.ctx, hub2.NodeID)
	if err != nil {
		t.Fatalf("GetNodeByID(hub2): %v", err)
	}
	if persistedHub2.RelayPort != 51821 || persistedHub2.ConnectionMode != "hub" ||
		len(persistedHub2.LocalEndpoints) != 1 || persistedHub2.LocalEndpoints[0] != "10.0.0.2:51820" {
		t.Fatalf("registered NAT fields not persisted: %+v", persistedHub2)
	}

	patchNode := func(orgID, nodeID string) {
		t.Helper()
		resp, data := env.do(adminClient, http.MethodPatch, "/api/v1/orgs/"+orgID+"/nodes/"+nodeID, map[string]any{
			"is_hub": true,
		})
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("promote %s = %d %s", nodeID, resp.StatusCode, data)
		}
	}
	patchNode(orgA.ID, hub1.NodeID)
	patchNode(orgA.ID, hub2.NodeID)
	patchNode(orgB.ID, orgBHub.NodeID)

	if _, err := env.st.DB().Exec(`UPDATE nodes SET created_at = 100 WHERE id = ?`, hub1.NodeID); err != nil {
		t.Fatalf("set hub1 created_at: %v", err)
	}
	if _, err := env.st.DB().Exec(`UPDATE nodes SET created_at = 200 WHERE id = ?`, hub2.NodeID); err != nil {
		t.Fatalf("set hub2 created_at: %v", err)
	}

	syncNode := func(token string, body map[string]any) (int, []byte, vpnSyncResponse) {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal sync body: %v", err)
		}
		req, err := http.NewRequest(http.MethodPost, env.ts.URL+"/api/v1/vpn/sync", bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("new sync request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("sync request: %v", err)
		}
		data, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		var out vpnSyncResponse
		if resp.StatusCode == http.StatusOK {
			if err := json.Unmarshal(data, &out); err != nil {
				t.Fatalf("decode sync: %v (%s)", err, data)
			}
		}
		return resp.StatusCode, data, out
	}
	contains := func(values []string, want string) bool {
		for _, v := range values {
			if v == want {
				return true
			}
		}
		return false
	}

	// Sync reports stun_servers/hubs and persists all NAT traversal fields.
	status, data, syncOut := syncNode(spoke.NodeToken, map[string]any{
		"endpoint":        "203.0.113.3:51820",
		"listen_port":     51820,
		"local_endpoints": []string{"192.168.50.3:51820"},
		"relay_port":      51830,
		"hub_latencies": map[string]int64{
			hub1.NodeID: 45,
			hub2.NodeID: 8,
		},
		"connection_mode": "relayed",
		"relay_hub_id":    hub2.NodeID,
		"rx_bytes":        111,
		"tx_bytes":        222,
	})
	if status != http.StatusOK {
		t.Fatalf("sync spoke = %d %s", status, data)
	}
	if len(syncOut.STUNServers) != 1 || syncOut.STUNServers[0] != "stun.example.com:3478" {
		t.Errorf("sync stun_servers = %v, want [stun.example.com:3478]", syncOut.STUNServers)
	}
	if len(syncOut.Hubs) != 2 {
		t.Fatalf("sync hubs = %+v, want hub1 and hub2 only", syncOut.Hubs)
	}
	hubsByID := map[string]HubInfo{}
	for _, h := range syncOut.Hubs {
		hubsByID[h.NodeID] = h
	}
	gotHub2, ok := hubsByID[hub2.NodeID]
	if !ok {
		t.Fatalf("sync hubs missing hub2: %+v", syncOut.Hubs)
	}
	if gotHub2.Name != "nat-hub-2" || gotHub2.PublicKey != wgPublicKey(42) ||
		gotHub2.Endpoint != "198.51.100.2:51820" || gotHub2.RelayPort != 51821 {
		t.Errorf("hub2 info = %+v", gotHub2)
	}
	if _, ok := hubsByID[hub1.NodeID]; !ok {
		t.Errorf("sync hubs missing hub1: %+v", syncOut.Hubs)
	}
	if _, ok := hubsByID[spoke.NodeID]; ok {
		t.Errorf("sync hubs must exclude self")
	}
	if _, ok := hubsByID[orgBHub.NodeID]; ok {
		t.Errorf("sync hubs leaked cross-org hub")
	}

	// New hub_latencies take effect on this very sync response: hub2 (8ms)
	// becomes primary and receives org.CIDR despite being created later.
	if len(syncOut.Peers) != 2 {
		t.Fatalf("sync peers = %+v, want two hubs", syncOut.Peers)
	}
	if syncOut.Peers[0].NodeID != hub2.NodeID || syncOut.Peers[1].NodeID != hub1.NodeID {
		t.Fatalf("sync peer order = [%s,%s], want [hub2,hub1] by latency",
			syncOut.Peers[0].NodeID, syncOut.Peers[1].NodeID)
	}
	if !contains(syncOut.Peers[0].AllowedIPs, orgA.CIDR) {
		t.Errorf("latency primary hub2 AllowedIPs missing org CIDR %q: %v", orgA.CIDR, syncOut.Peers[0].AllowedIPs)
	}
	if contains(syncOut.Peers[1].AllowedIPs, orgA.CIDR) {
		t.Errorf("secondary hub1 must not receive org CIDR: %v", syncOut.Peers[1].AllowedIPs)
	}
	if !syncOut.Peers[0].IsHub || syncOut.Peers[0].RelayPort != 51821 ||
		len(syncOut.Peers[0].LocalEndpoints) != 1 || syncOut.Peers[0].LocalEndpoints[0] != "10.0.0.2:51820" {
		t.Errorf("peerConfig NAT fields = %+v", syncOut.Peers[0])
	}

	persistedSpoke, err := env.st.GetNodeByID(env.ctx, spoke.NodeID)
	if err != nil {
		t.Fatalf("GetNodeByID(spoke): %v", err)
	}
	if persistedSpoke.LocalEndpoints == nil || len(persistedSpoke.LocalEndpoints) != 1 ||
		persistedSpoke.LocalEndpoints[0] != "192.168.50.3:51820" {
		t.Errorf("spoke local_endpoints = %#v", persistedSpoke.LocalEndpoints)
	}
	if persistedSpoke.RelayPort != 51830 || persistedSpoke.ConnectionMode != "relayed" ||
		persistedSpoke.RelayHubID != hub2.NodeID {
		t.Errorf("spoke NAT fields = relay_port %d mode %q hub %q",
			persistedSpoke.RelayPort, persistedSpoke.ConnectionMode, persistedSpoke.RelayHubID)
	}
	if persistedSpoke.HubLatencies[hub1.NodeID] != 45 || persistedSpoke.HubLatencies[hub2.NodeID] != 8 {
		t.Errorf("spoke hub_latencies = %#v", persistedSpoke.HubLatencies)
	}
	if persistedSpoke.RxBytes != 111 || persistedSpoke.TxBytes != 222 || persistedSpoke.LastSeenAt == 0 {
		t.Errorf("spoke sync stats not persisted: %+v", persistedSpoke)
	}

	// Reversing measured latencies immediately flips the primary hub.
	status, data, syncOut = syncNode(spoke.NodeToken, map[string]any{
		"listen_port": 51820,
		"hub_latencies": map[string]int64{
			hub1.NodeID: 5,
			hub2.NodeID: 60,
		},
		"connection_mode": "direct",
		"relay_hub_id":    "",
	})
	if status != http.StatusOK {
		t.Fatalf("sync spoke reversed = %d %s", status, data)
	}
	if len(syncOut.Peers) != 2 || syncOut.Peers[0].NodeID != hub1.NodeID || syncOut.Peers[1].NodeID != hub2.NodeID {
		t.Fatalf("reversed peer order = %+v, want [hub1,hub2]", syncOut.Peers)
	}
	if !contains(syncOut.Peers[0].AllowedIPs, orgA.CIDR) {
		t.Errorf("new primary hub1 AllowedIPs missing org CIDR %q: %v", orgA.CIDR, syncOut.Peers[0].AllowedIPs)
	}
	persistedSpoke, err = env.st.GetNodeByID(env.ctx, spoke.NodeID)
	if err != nil {
		t.Fatalf("GetNodeByID(spoke after reverse): %v", err)
	}
	if persistedSpoke.ConnectionMode != "direct" || persistedSpoke.RelayHubID != "" ||
		persistedSpoke.HubLatencies[hub1.NodeID] != 5 || persistedSpoke.HubLatencies[hub2.NodeID] != 60 {
		t.Errorf("reversed sync fields not persisted: %+v", persistedSpoke)
	}

	// Invalid connection_mode is rejected on both sync and register.
	status, data, _ = syncNode(spoke.NodeToken, map[string]any{"connection_mode": "bogus"})
	if status != http.StatusBadRequest {
		t.Errorf("sync invalid connection_mode = %d %s, want 400", status, data)
	}
	resp, data = env.do(adminClient, http.MethodPost, "/api/v1/vpn/register", map[string]any{
		"auth_key":        rawKeyA,
		"public_key":      wgPublicKey(45),
		"hostname":        "bad-mode",
		"connection_mode": "bogus",
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("register invalid connection_mode = %d %s, want 400", resp.StatusCode, data)
	}

	// Without PublicSTUNEndpoint, STUNAddr is advertised; hub sync excludes self.
	env.cfg.PublicSTUNEndpoint = ""
	env.cfg.STUNAddr = "127.0.0.1:3478"
	status, data, hubSync := syncNode(hub1.NodeToken, map[string]any{"listen_port": 51820})
	if status != http.StatusOK {
		t.Fatalf("sync hub1 = %d %s", status, data)
	}
	if len(hubSync.STUNServers) != 1 || hubSync.STUNServers[0] != "127.0.0.1:3478" {
		t.Errorf("hub sync stun_servers = %v, want [127.0.0.1:3478]", hubSync.STUNServers)
	}
	if len(hubSync.Hubs) != 1 || hubSync.Hubs[0].NodeID != hub2.NodeID {
		t.Errorf("hub1 sync hubs = %+v, want [hub2]", hubSync.Hubs)
	}
}

func TestReviewSecurityFixes(t *testing.T) {
	env := newTestEnv(t)
	sysAdmin := newClient(t)
	_, orgA := env.setupAdmin(sysAdmin)

	// 1. Deauthorized node must receive an empty peer list on sync.
	_, rawKey := env.createKey(sysAdmin, orgA.ID, true)
	reg := func(hostname string, seed byte) vpnRegisterResponse {
		t.Helper()
		resp, data := env.do(sysAdmin, http.MethodPost, "/api/v1/vpn/register", map[string]any{
			"auth_key":    rawKey,
			"public_key":  wgPublicKey(seed),
			"hostname":    hostname,
			"listen_port": 51820,
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("register %s = %d %s", hostname, resp.StatusCode, data)
		}
		var out vpnRegisterResponse
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatalf("decode register: %v", err)
		}
		return out
	}
	node1 := reg("n1", 21)
	node2 := reg("n2", 22)

	// Deauthorize node1; node1 syncing must NOT receive node2's info.
	resp, data := env.do(sysAdmin, http.MethodPatch, "/api/v1/orgs/"+orgA.ID+"/nodes/"+node1.NodeID, map[string]any{"authorized": false})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("deauthorize node1 = %d %s", resp.StatusCode, data)
	}
	req, _ := http.NewRequest(http.MethodPost, env.ts.URL+"/api/v1/vpn/sync", bytes.NewReader([]byte(`{"listen_port":51820}`)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+node1.NodeToken)
	syncResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("sync deauthorized node: %v", err)
	}
	syncData, _ := io.ReadAll(syncResp.Body)
	syncResp.Body.Close()
	if syncResp.StatusCode != http.StatusOK {
		t.Fatalf("sync deauthorized status = %d %s", syncResp.StatusCode, syncData)
	}
	var syncOut vpnSyncResponse
	if err := json.Unmarshal(syncData, &syncOut); err != nil {
		t.Fatalf("decode sync: %v", err)
	}
	if syncOut.Authorized || len(syncOut.Peers) != 0 {
		t.Fatalf("deauthorized node received authorized=%v peers=%+v, want false and empty", syncOut.Authorized, syncOut.Peers)
	}

	// 2. Single-use pre-auth key is NOT consumed when registration fails (duplicate public key).
	_, singleKey := env.createKey(sysAdmin, orgA.ID, false)
	resp, data = env.do(sysAdmin, http.MethodPost, "/api/v1/vpn/register", map[string]any{
		"auth_key":   singleKey,
		"public_key": wgPublicKey(22), // duplicate of node2
		"hostname":   "dup-node",
	})
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("duplicate pubkey register = %d %s, want 409", resp.StatusCode, data)
	}
	// Key must still work for a valid fresh public key.
	resp, data = env.do(sysAdmin, http.MethodPost, "/api/v1/vpn/register", map[string]any{
		"auth_key":   singleKey,
		"public_key": wgPublicKey(23),
		"hostname":   "fresh-node",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("single-use key after rolled-back failure = %d %s, want 201", resp.StatusCode, data)
	}

	// 3. Invalid allowed_ips CIDR rejected with 400.
	resp, data = env.do(sysAdmin, http.MethodPatch, "/api/v1/orgs/"+orgA.ID+"/nodes/"+node2.NodeID, map[string]any{
		"allowed_ips": []string{"not-a-cidr"},
	})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid allowed_ips status = %d %s, want 400", resp.StatusCode, data)
	}

	// 4. Org admin cannot escalate a user to owner or remove an owner.
	orgAdminClient := env.createUserAndLogin("orgadmin", "orgadmin@example.com", "org admin strong passphrase")
	otherClient := env.createUserAndLogin("otheruser", "other@example.com", "other user strong passphrase")
	_ = otherClient
	var orgAdminID, ownerID string
	_ = env.st.DB().QueryRow(`SELECT id FROM users WHERE username = 'orgadmin'`).Scan(&orgAdminID)
	_ = env.st.DB().QueryRow(`SELECT id FROM users WHERE username = 'admin'`).Scan(&ownerID)
	if _, err := env.st.AddMember(env.ctx, orgA.ID, orgAdminID, "admin"); err != nil {
		t.Fatalf("AddMember orgadmin: %v", err)
	}
	resp, data = env.do(orgAdminClient, http.MethodPost, "/api/v1/orgs/"+orgA.ID+"/members", map[string]string{
		"identifier": "otheruser",
		"role":       "owner",
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("org admin adding owner = %d %s, want 403", resp.StatusCode, data)
	}
	resp, data = env.do(orgAdminClient, http.MethodDelete, "/api/v1/orgs/"+orgA.ID+"/members/"+ownerID, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("org admin removing owner = %d %s, want 403", resp.StatusCode, data)
	}
}

func TestDNSResolverAndInterfaceIPsAPI(t *testing.T) {
	env := newTestEnv(t)
	adminClient := newClient(t)
	_, orgA := env.setupAdmin(adminClient)
	orgB := env.createOrg(adminClient, "Beta DNS", "beta-dns")
	_, rawKeyA := env.createKey(adminClient, orgA.ID, true)
	_, rawKeyB := env.createKey(adminClient, orgB.ID, true)

	register := func(key, hostname string, seed byte, interfaceIPs map[string]any) vpnRegisterResponse {
		t.Helper()
		body := map[string]any{
			"auth_key":    key,
			"public_key":  wgPublicKey(seed),
			"hostname":    hostname,
			"listen_port": 51820,
		}
		if interfaceIPs != nil {
			body["interface_ips"] = interfaceIPs
		}
		resp, data := env.do(adminClient, http.MethodPost, "/api/v1/vpn/register", body)
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("register %s = %d %s", hostname, resp.StatusCode, data)
		}
		var out vpnRegisterResponse
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatalf("decode register %s: %v (%s)", hostname, err, data)
		}
		return out
	}

	node1 := register(rawKeyA, "dns-one", 71, map[string]any{
		"eth0": []string{"192.168.7.10", "fe80::10"},
		"wg0":  []string{"100.64.1.1"},
	})
	node2 := register(rawKeyA, "dns-two", 72, map[string]any{
		"eth0": []string{"192.168.7.20"},
	})
	nodeB := register(rawKeyB, "dns-b", 73, nil)

	if node1.DNSEnabled || len(node1.DNSResolvers) != 0 {
		t.Fatalf("node1 default DNS fields = enabled:%v resolvers:%v", node1.DNSEnabled, node1.DNSResolvers)
	}
	if node1.DNSDomain != orgA.DNSDomain || node1.DNSResolvers == nil {
		t.Fatalf("node1 register DNS response = %+v", node1)
	}

	// PATCH normalizes bare IPs to port 53, keeps explicit ports, and dedupes.
	resp, data := env.do(adminClient, http.MethodPatch, "/api/v1/orgs/"+orgA.ID+"/nodes/"+node1.NodeID, map[string]any{
		"dns_enabled":   true,
		"dns_resolvers": []string{"1.1.1.1", "8.8.8.8:5353", " 1.1.1.1:53 ", "", "8.8.8.8:5353"},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("patch DNS fields = %d %s", resp.StatusCode, data)
	}
	var patched store.Node
	if err := json.Unmarshal(data, &patched); err != nil {
		t.Fatalf("decode patched node: %v (%s)", err, data)
	}
	if !patched.DNSEnabled {
		t.Error("patched node dns_enabled = false, want true")
	}
	if len(patched.DNSResolvers) != 2 ||
		patched.DNSResolvers[0] != "1.1.1.1:53" ||
		patched.DNSResolvers[1] != "8.8.8.8:5353" {
		t.Errorf("patched dns_resolvers = %#v, want [1.1.1.1:53 8.8.8.8:5353]", patched.DNSResolvers)
	}
	storedNode1, err := env.st.GetNodeByID(env.ctx, node1.NodeID)
	if err != nil {
		t.Fatalf("GetNodeByID(node1): %v", err)
	}
	if !storedNode1.DNSEnabled || len(storedNode1.DNSResolvers) != 2 {
		t.Errorf("stored DNS fields not persisted: %+v", storedNode1)
	}

	// Invalid resolver entries are rejected with 400.
	for _, invalid := range []string{
		"not-an-ip",
		"1.1.1.1:0",
		"1.1.1.1:65536",
		"1.1.1.1:abc",
		"256.1.1.1",
		"http://1.1.1.1",
		"[2001:db8::1]",
		"2001:db8:::1:53",
	} {
		resp, data := env.do(adminClient, http.MethodPatch, "/api/v1/orgs/"+orgA.ID+"/nodes/"+node1.NodeID, map[string]any{
			"dns_resolvers": []string{invalid},
		})
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("invalid resolver %q status = %d %s, want 400", invalid, resp.StatusCode, data)
		}
	}

	syncNode := func(token string, body map[string]any) (int, []byte, vpnSyncResponse) {
		t.Helper()
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal sync body: %v", err)
		}
		req, err := http.NewRequest(http.MethodPost, env.ts.URL+"/api/v1/vpn/sync", bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("new sync request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("sync request: %v", err)
		}
		data, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		var out vpnSyncResponse
		if resp.StatusCode == http.StatusOK {
			if err := json.Unmarshal(data, &out); err != nil {
				t.Fatalf("decode sync: %v (%s)", err, data)
			}
		}
		return resp.StatusCode, data, out
	}

	// Sync reports interface_ips and receives DNS config plus same-org records.
	status, data, syncOut := syncNode(node1.NodeToken, map[string]any{
		"listen_port": 51820,
		"interface_ips": map[string][]string{
			"eth0":      {"192.168.20.10", "fe80::20", "not-an-ip"},
			"wg0":       {"100.64.1.1"},
			"bad/iface": {"10.0.0.1"},
			"":          {"10.0.0.2"},
		},
	})
	if status != http.StatusOK {
		t.Fatalf("sync node1 = %d %s", status, data)
	}
	if syncOut.DNSDomain != orgA.DNSDomain {
		t.Errorf("sync dns_domain = %q, want %q", syncOut.DNSDomain, orgA.DNSDomain)
	}
	if !syncOut.DNSEnabled {
		t.Error("sync dns_enabled = false, want true")
	}
	if len(syncOut.DNSResolvers) != 2 ||
		syncOut.DNSResolvers[0] != "1.1.1.1:53" ||
		syncOut.DNSResolvers[1] != "8.8.8.8:5353" {
		t.Errorf("sync dns_resolvers = %#v", syncOut.DNSResolvers)
	}
	if len(syncOut.DNSRecords) != 2 {
		t.Fatalf("sync dns_records = %+v, want node1 and node2 only", syncOut.DNSRecords)
	}
	recordsByID := map[string]dnsNodeRecord{}
	for _, r := range syncOut.DNSRecords {
		recordsByID[r.NodeID] = r
	}
	rec1, ok := recordsByID[node1.NodeID]
	if !ok {
		t.Fatalf("sync dns_records missing self: %+v", syncOut.DNSRecords)
	}
	if rec1.Name != "dns-one" || rec1.MeshIP != node1.MeshIP {
		t.Errorf("self dns record = %+v", rec1)
	}
	if len(rec1.InterfaceIPs["eth0"]) != 2 ||
		rec1.InterfaceIPs["eth0"][0] != "192.168.20.10" ||
		rec1.InterfaceIPs["eth0"][1] != "fe80::20" ||
		len(rec1.InterfaceIPs["wg0"]) != 1 || rec1.InterfaceIPs["wg0"][0] != "100.64.1.1" {
		t.Errorf("self interface_ips = %#v", rec1.InterfaceIPs)
	}
	if _, ok := rec1.InterfaceIPs["bad/iface"]; ok {
		t.Error("invalid interface name was not sanitized")
	}
	if _, ok := rec1.InterfaceIPs[""]; ok {
		t.Error("empty interface name was not sanitized")
	}
	rec2, ok := recordsByID[node2.NodeID]
	if !ok {
		t.Fatalf("sync dns_records missing node2: %+v", syncOut.DNSRecords)
	}
	if len(rec2.InterfaceIPs["eth0"]) != 1 || rec2.InterfaceIPs["eth0"][0] != "192.168.7.20" {
		t.Errorf("node2 interface_ips = %#v", rec2.InterfaceIPs)
	}
	if _, ok := recordsByID[nodeB.NodeID]; ok {
		t.Error("sync dns_records leaked node from another organization")
	}

	persistedNode1, err := env.st.GetNodeByID(env.ctx, node1.NodeID)
	if err != nil {
		t.Fatalf("GetNodeByID(node1 after sync): %v", err)
	}
	if len(persistedNode1.InterfaceIPs["eth0"]) != 2 ||
		persistedNode1.InterfaceIPs["eth0"][0] != "192.168.20.10" {
		t.Errorf("reported interface_ips not persisted: %#v", persistedNode1.InterfaceIPs)
	}

	// Unauthorized node receives an empty dns_records slice.
	resp, data = env.do(adminClient, http.MethodPatch, "/api/v1/orgs/"+orgA.ID+"/nodes/"+node1.NodeID, map[string]any{
		"authorized": false,
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("deauthorize node1 = %d %s", resp.StatusCode, data)
	}
	status, data, syncOut = syncNode(node1.NodeToken, map[string]any{"listen_port": 51820})
	if status != http.StatusOK {
		t.Fatalf("sync unauthorized node1 = %d %s", status, data)
	}
	if syncOut.Authorized {
		t.Error("sync authorized = true after deauthorization")
	}
	if len(syncOut.DNSRecords) != 0 {
		t.Errorf("unauthorized sync dns_records = %+v, want empty", syncOut.DNSRecords)
	}
	if !strings.Contains(string(data), `"dns_records":[]`) {
		t.Errorf("unauthorized sync dns_records should encode as [], got %s", data)
	}
}

func TestExitNodeSupportAPI(t *testing.T) {
	env := newTestEnv(t)
	adminClient := newClient(t)
	_, orgA := env.setupAdmin(adminClient)
	orgB := env.createOrg(adminClient, "Exit Beta", "exit-beta")

	_, rawKeyA := env.createKey(adminClient, orgA.ID, true)
	_, rawKeyB := env.createKey(adminClient, orgB.ID, true)

	register := func(key, hostname string, seed byte) vpnRegisterResponse {
		t.Helper()
		resp, data := env.do(adminClient, http.MethodPost, "/api/v1/vpn/register", map[string]any{
			"auth_key":    key,
			"public_key":  wgPublicKey(seed),
			"hostname":    hostname,
			"listen_port": 51820,
		})
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("register %s = %d %s", hostname, resp.StatusCode, data)
		}
		var out vpnRegisterResponse
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatalf("decode register %s: %v", hostname, err)
		}
		return out
	}
	exitNode := register(rawKeyA, "exit-node", 61)
	client := register(rawKeyA, "exit-client", 62)
	other := register(rawKeyA, "exit-other", 63)
	otherExit := register(rawKeyA, "exit-other-target", 64)
	unauthExit := register(rawKeyA, "exit-unauth-target", 65)
	orgBExit := register(rawKeyB, "exit-org-b", 66)

	if exitNode.IsExitNode || exitNode.ExitNodeID != "" {
		t.Fatalf("initial register exit fields = %+v, want false/empty", exitNode)
	}

	patchNode := func(orgID, nodeID string, body map[string]any) (int, []byte, store.Node) {
		t.Helper()
		resp, data := env.do(adminClient, http.MethodPatch, "/api/v1/orgs/"+orgID+"/nodes/"+nodeID, body)
		var n store.Node
		if resp.StatusCode == http.StatusOK {
			if err := json.Unmarshal(data, &n); err != nil {
				t.Fatalf("decode node patch: %v (%s)", err, data)
			}
		}
		return resp.StatusCode, data, n
	}

	// Designate exit nodes in both organizations.
	status, data, gotExit := patchNode(orgA.ID, exitNode.NodeID, map[string]any{"is_exit_node": true})
	if status != http.StatusOK || !gotExit.IsExitNode || gotExit.ExitNodeID != "" {
		t.Fatalf("promote exit node = %d %s (%+v)", status, data, gotExit)
	}
	for _, nodeID := range []string{otherExit.NodeID, unauthExit.NodeID} {
		status, data, _ = patchNode(orgA.ID, nodeID, map[string]any{"is_exit_node": true})
		if status != http.StatusOK {
			t.Fatalf("promote %s = %d %s", nodeID, status, data)
		}
	}
	status, data, _ = patchNode(orgB.ID, orgBExit.NodeID, map[string]any{"is_exit_node": true})
	if status != http.StatusOK {
		t.Fatalf("promote org B exit node = %d %s", status, data)
	}

	// Assign a client to an exit node.
	status, data, gotClient := patchNode(orgA.ID, client.NodeID, map[string]any{"exit_node_id": exitNode.NodeID})
	if status != http.StatusOK || gotClient.ExitNodeID != exitNode.NodeID || gotClient.IsExitNode {
		t.Fatalf("assign exit node = %d %s (%+v)", status, data, gotClient)
	}

	// Mark one exit-node target unauthorized for the validation check.
	status, data, _ = patchNode(orgA.ID, unauthExit.NodeID, map[string]any{"authorized": false})
	if status != http.StatusOK {
		t.Fatalf("unauthorize target = %d %s", status, data)
	}

	// Reject invalid exit_node_id selections with 400.
	for _, tc := range []struct {
		name   string
		nodeID string
		body   map[string]any
	}{
		{"self", client.NodeID, map[string]any{"exit_node_id": client.NodeID}},
		{"non-exit target", client.NodeID, map[string]any{"exit_node_id": other.NodeID}},
		{"unauthorized target", client.NodeID, map[string]any{"exit_node_id": unauthExit.NodeID}},
		{"cross-org target", client.NodeID, map[string]any{"exit_node_id": orgBExit.NodeID}},
		{"missing target", client.NodeID, map[string]any{"exit_node_id": "does-not-exist"}},
		{"exit using exit", exitNode.NodeID, map[string]any{"exit_node_id": otherExit.NodeID}},
		{"exit using self", exitNode.NodeID, map[string]any{"exit_node_id": exitNode.NodeID}},
	} {
		status, data, _ := patchNode(orgA.ID, tc.nodeID, tc.body)
		if status != http.StatusBadRequest {
			t.Fatalf("%s = %d %s, want 400", tc.name, status, data)
		}
	}

	// Promoting a node to exit node clears its previously selected exit node.
	status, data, promotedClient := patchNode(orgA.ID, client.NodeID, map[string]any{"is_exit_node": true})
	if status != http.StatusOK || !promotedClient.IsExitNode || promotedClient.ExitNodeID != "" {
		t.Fatalf("promote client = %d %s (%+v), want cleared exit_node_id", status, data, promotedClient)
	}
	status, data, restoredClient := patchNode(orgA.ID, client.NodeID, map[string]any{
		"is_exit_node": false,
		"exit_node_id": exitNode.NodeID,
	})
	if status != http.StatusOK || restoredClient.IsExitNode || restoredClient.ExitNodeID != exitNode.NodeID {
		t.Fatalf("restore client = %d %s (%+v)", status, data, restoredClient)
	}

	syncNode := func(token string) vpnSyncResponse {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"listen_port": 51820})
		req, err := http.NewRequest(http.MethodPost, env.ts.URL+"/api/v1/vpn/sync", bytes.NewReader(body))
		if err != nil {
			t.Fatalf("new sync request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("sync request: %v", err)
		}
		data, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("sync status = %d, body = %s", resp.StatusCode, data)
		}
		var out vpnSyncResponse
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatalf("decode sync: %v", err)
		}
		return out
	}
	contains := func(values []string, want string) bool {
		for _, v := range values {
			if v == want {
				return true
			}
		}
		return false
	}

	clientSync := syncNode(client.NodeToken)
	if clientSync.IsExitNode {
		t.Error("client sync is_exit_node = true, want false")
	}
	if clientSync.ExitNodeID != exitNode.NodeID {
		t.Errorf("client sync exit_node_id = %q, want %q", clientSync.ExitNodeID, exitNode.NodeID)
	}
	var exitPeer *peerConfig
	for i := range clientSync.Peers {
		if clientSync.Peers[i].NodeID == exitNode.NodeID {
			exitPeer = &clientSync.Peers[i]
		}
	}
	if exitPeer == nil {
		t.Fatalf("client sync peers missing exit node: %+v", clientSync.Peers)
	}
	if !exitPeer.IsExitNode {
		t.Error("exit node peer is_exit_node = false, want true")
	}
	if !contains(exitPeer.AllowedIPs, "0.0.0.0/0") {
		t.Errorf("exit node peer allowed_ips = %v, want 0.0.0.0/0", exitPeer.AllowedIPs)
	}

	exitSync := syncNode(exitNode.NodeToken)
	if !exitSync.IsExitNode || exitSync.ExitNodeID != "" {
		t.Errorf("exit node sync = is_exit_node %v exit_node_id %q, want true/empty", exitSync.IsExitNode, exitSync.ExitNodeID)
	}
	clientSeen := false
	for _, p := range exitSync.Peers {
		if p.NodeID == client.NodeID {
			clientSeen = true
		}
	}
	if !clientSeen {
		t.Errorf("exit node sync peers missing client: %+v", exitSync.Peers)
	}

	// Demoting the exit node clears the client's selection in the sync response.
	status, data, demotedExit := patchNode(orgA.ID, exitNode.NodeID, map[string]any{"is_exit_node": false})
	if status != http.StatusOK || demotedExit.IsExitNode {
		t.Fatalf("demote exit node = %d %s (%+v)", status, data, demotedExit)
	}
	clientSync = syncNode(client.NodeToken)
	if clientSync.ExitNodeID != "" {
		t.Errorf("client sync exit_node_id after demotion = %q, want empty", clientSync.ExitNodeID)
	}
	for _, p := range clientSync.Peers {
		if contains(p.AllowedIPs, "0.0.0.0/0") {
			t.Errorf("peer %s still carries 0.0.0.0/0 after exit node demotion", p.NodeID)
		}
	}
}
