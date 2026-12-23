package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/tuna2134-workspace/managed-vpn/internal/store"
)

func newAuthTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "auth-test.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func TestValidatePasswordPolicy(t *testing.T) {
	tests := []struct {
		name    string
		pw      string
		wantErr bool
	}{
		{"14 ascii chars fail", strings.Repeat("a", 14), true},
		{"15 ascii chars pass", strings.Repeat("a", 15), false},
		{"15 spaces pass", strings.Repeat(" ", 15), false},
		{"15 unicode runes pass", strings.Repeat("密", 15), false},
		{"15 unicode mixed pass", "päss wörd 密码 15!", false},
		{"128 chars pass", strings.Repeat("a", 128), false},
		{"129 chars fail", strings.Repeat("a", 129), true},
		{"129 unicode runes fail", strings.Repeat("密", 129), true},
		{"empty fails", "", true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidatePassword(tc.pw)
			if tc.wantErr && err == nil {
				t.Fatalf("ValidatePassword(%q) = nil, want error", tc.pw)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("ValidatePassword(%q) = %v, want nil", tc.pw, err)
			}
		})
	}
}

func TestArgon2idHashAndVerify(t *testing.T) {
	pw := "correct horse battery staple!"
	hash, err := HashPassword(pw)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	const prefix = "$argon2id$v=19$m=65536,t=3,p=2$"
	if !strings.HasPrefix(hash, prefix) {
		t.Fatalf("hash %q does not start with %q", hash, prefix)
	}
	parts := strings.Split(hash, "$")
	if len(parts) != 6 {
		t.Fatalf("hash has %d parts, want 6", len(parts))
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) != 16 {
		t.Fatalf("salt decoded length = %d, err = %v, want 16", len(salt), err)
	}
	digest, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(digest) != 32 {
		t.Fatalf("hash decoded length = %d, err = %v, want 32", len(digest), err)
	}

	ok, err := VerifyPassword(pw, hash)
	if err != nil || !ok {
		t.Fatalf("VerifyPassword correct = %v, %v; want true, nil", ok, err)
	}
	ok, err = VerifyPassword(pw+"x", hash)
	if err != nil || ok {
		t.Fatalf("VerifyPassword wrong = %v, %v; want false, nil", ok, err)
	}
	if ok, _ := VerifyPassword(strings.Repeat("a", 129), hash); ok {
		t.Fatalf("VerifyPassword accepted >128 char password")
	}
	if _, err := VerifyPassword(pw, "not-a-hash"); err == nil {
		t.Fatalf("VerifyPassword malformed hash succeeded")
	}
	if !strings.HasPrefix(DummyHash, prefix) {
		t.Fatalf("DummyHash is not a valid argon2id PHC string: %q", DummyHash)
	}
	if VerifyWithTimingProtection(pw, "") {
		t.Fatalf("VerifyWithTimingProtection with empty stored hash returned true")
	}
	if VerifyWithTimingProtection(pw, "malformed") {
		t.Fatalf("VerifyWithTimingProtection with malformed hash returned true")
	}
	if !VerifyWithTimingProtection(pw, hash) {
		t.Fatalf("VerifyWithTimingProtection with correct hash returned false")
	}
}

func newTestSessionManager(t *testing.T, st *store.Store, now *time.Time) *SessionManager {
	t.Helper()
	m := NewSessionManager(st, false, 30*time.Minute, 8*time.Hour)
	m.Now = func() time.Time { return *now }
	return m
}

func findCookie(cookies []*http.Cookie, name string) *http.Cookie {
	for _, c := range cookies {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestSplitTokenSessionVerification(t *testing.T) {
	st := newAuthTestStore(t)
	ctx := context.Background()
	user, err := st.CreateUser(ctx, "alice", "alice@example.com", "hash", false)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	now := time.Unix(1_700_000_000, 0)
	m := newTestSessionManager(t, st, &now)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "http://localhost/login", nil)
	sess, err := m.CreateSession(ctx, rec, req, user.ID)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	cookies := rec.Result().Cookies()
	c := findCookie(cookies, SessionCookieName)
	if c == nil {
		t.Fatalf("session cookie %q not set", SessionCookieName)
	}
	if !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Secure || c.Domain != "" {
		t.Fatalf("unexpected cookie attributes: %+v", c)
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 2 {
		t.Fatalf("cookie value %q is not split token", c.Value)
	}
	sessionID, verifier := parts[0], parts[1]
	if sessionID != sess.ID {
		t.Fatalf("cookie session id %q != session %q", sessionID, sess.ID)
	}
	idBytes, err := base64.RawURLEncoding.DecodeString(sessionID)
	if err != nil || len(idBytes) != 16 {
		t.Fatalf("session id is not 16 random bytes: len=%d err=%v", len(idBytes), err)
	}
	verBytes, err := base64.RawURLEncoding.DecodeString(verifier)
	if err != nil || len(verBytes) != 32 {
		t.Fatalf("verifier is not 32 random bytes: len=%d err=%v", len(verBytes), err)
	}
	sum := sha256.Sum256([]byte(verifier))
	wantHash := hex.EncodeToString(sum[:])
	stored, err := st.GetSessionByID(ctx, sess.ID)
	if err != nil {
		t.Fatalf("GetSessionByID: %v", err)
	}
	if stored.VerifierHash != wantHash {
		t.Fatalf("stored verifier hash = %q, want %q", stored.VerifierHash, wantHash)
	}
	if strings.Contains(stored.VerifierHash, verifier) {
		t.Fatalf("stored verifier contains raw verifier")
	}

	// Valid cookie works.
	validReq := httptest.NewRequest(http.MethodGet, "http://localhost/me", nil)
	validReq.AddCookie(c)
	gotSess, gotUser, err := m.ValidateSession(ctx, validReq)
	if err != nil || gotSess.ID != sess.ID || gotUser.ID != user.ID {
		t.Fatalf("ValidateSession valid = %v, %v, %v", gotSess, gotUser, err)
	}
	if gotSess.LastSeenAt != now.Unix() {
		t.Fatalf("last_seen_at = %d, want %d", gotSess.LastSeenAt, now.Unix())
	}

	// Raw token in query param must be ignored.
	now = now.Add(time.Minute)
	queryReq := httptest.NewRequest(http.MethodGet, "http://localhost/me?sid="+url.QueryEscape(c.Value)+"&session_id="+url.QueryEscape(sessionID), nil)
	if _, _, err := m.ValidateSession(ctx, queryReq); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("ValidateSession with query token err = %v, want ErrInvalidSession", err)
	}
	// Raw token in Authorization header must be ignored.
	headerReq := httptest.NewRequest(http.MethodGet, "http://localhost/me", nil)
	headerReq.Header.Set("Authorization", "Bearer "+c.Value)
	if _, _, err := m.ValidateSession(ctx, headerReq); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("ValidateSession with Authorization token err = %v, want ErrInvalidSession", err)
	}
	// Tampered verifier must fail.
	tampered := &http.Cookie{Name: SessionCookieName, Value: sessionID + "." + verifier + "x"}
	tamperReq := httptest.NewRequest(http.MethodGet, "http://localhost/me", nil)
	tamperReq.AddCookie(tampered)
	if _, _, err := m.ValidateSession(ctx, tamperReq); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("ValidateSession tampered err = %v, want ErrInvalidSession", err)
	}
}

func TestSessionIdleAndAbsoluteTimeout(t *testing.T) {
	st := newAuthTestStore(t)
	ctx := context.Background()
	user, err := st.CreateUser(ctx, "bob", "bob@example.com", "hash", false)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	now := time.Unix(1_700_000_000, 0)

	// Idle timeout: 30 minutes.
	m := NewSessionManager(st, false, 30*time.Minute, 8*time.Hour)
	m.Now = func() time.Time { return now }
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "http://localhost/login", nil)
	sess, err := m.CreateSession(ctx, rec, req, user.ID)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	cookie := findCookie(rec.Result().Cookies(), SessionCookieName)
	now = now.Add(29 * time.Minute)
	checkReq := httptest.NewRequest(http.MethodGet, "http://localhost/me", nil)
	checkReq.AddCookie(cookie)
	if _, _, err := m.ValidateSession(ctx, checkReq); err != nil {
		t.Fatalf("ValidateSession within idle timeout: %v", err)
	}
	now = now.Add(31 * time.Minute) // 31 minutes since last touch
	checkReq = httptest.NewRequest(http.MethodGet, "http://localhost/me", nil)
	checkReq.AddCookie(cookie)
	if _, _, err := m.ValidateSession(ctx, checkReq); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("ValidateSession past idle timeout err = %v, want ErrInvalidSession", err)
	}
	stored, _ := st.GetSessionByID(ctx, sess.ID)
	if !stored.Revoked {
		t.Fatalf("idle-expired session was not revoked in DB")
	}

	// Absolute timeout: 8h with a very long idle timeout.
	absNow := time.Unix(1_700_100_000, 0)
	m2 := NewSessionManager(st, false, 24*time.Hour, 8*time.Hour)
	m2.Now = func() time.Time { return absNow }
	rec2 := httptest.NewRecorder()
	sess2, err := m2.CreateSession(ctx, rec2, httptest.NewRequest(http.MethodPost, "http://localhost/login", nil), user.ID)
	if err != nil {
		t.Fatalf("CreateSession abs: %v", err)
	}
	cookie2 := findCookie(rec2.Result().Cookies(), SessionCookieName)
	absNow = absNow.Add(8 * time.Hour)
	checkReq2 := httptest.NewRequest(http.MethodGet, "http://localhost/me", nil)
	checkReq2.AddCookie(cookie2)
	if _, _, err := m2.ValidateSession(ctx, checkReq2); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("ValidateSession past absolute timeout err = %v, want ErrInvalidSession", err)
	}
	stored2, _ := st.GetSessionByID(ctx, sess2.ID)
	if !stored2.Revoked {
		t.Fatalf("absolute-expired session was not revoked in DB")
	}
}

func TestSessionRotation(t *testing.T) {
	st := newAuthTestStore(t)
	ctx := context.Background()
	user, err := st.CreateUser(ctx, "carol", "carol@example.com", "hash", false)
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	now := time.Unix(1_700_000_000, 0)
	m := newTestSessionManager(t, st, &now)

	rec := httptest.NewRecorder()
	oldSess, err := m.CreateSession(ctx, rec, httptest.NewRequest(http.MethodPost, "http://localhost/login", nil), user.ID)
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	oldCookie := findCookie(rec.Result().Cookies(), SessionCookieName)

	rec2 := httptest.NewRecorder()
	newSess, err := m.RotateSession(ctx, rec2, httptest.NewRequest(http.MethodPost, "http://localhost/login", nil), oldSess.ID, user.ID)
	if err != nil {
		t.Fatalf("RotateSession: %v", err)
	}
	newCookie := findCookie(rec2.Result().Cookies(), SessionCookieName)
	if newCookie == nil || newCookie.Value == oldCookie.Value || newSess.ID == oldSess.ID {
		t.Fatalf("rotation did not issue a fresh token")
	}
	storedOld, _ := st.GetSessionByID(ctx, oldSess.ID)
	if !storedOld.Revoked {
		t.Fatalf("old session was not revoked")
	}
	oldReq := httptest.NewRequest(http.MethodGet, "http://localhost/me", nil)
	oldReq.AddCookie(oldCookie)
	if _, _, err := m.ValidateSession(ctx, oldReq); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("old session still valid: %v", err)
	}
	newReq := httptest.NewRequest(http.MethodGet, "http://localhost/me", nil)
	newReq.AddCookie(newCookie)
	if _, _, err := m.ValidateSession(ctx, newReq); err != nil {
		t.Fatalf("new session invalid: %v", err)
	}

	// Clearing the cookie emits Max-Age=-1 and an empty value.
	clearRec := httptest.NewRecorder()
	m.ClearSessionCookie(clearRec)
	cleared := findCookie(clearRec.Result().Cookies(), SessionCookieName)
	if cleared == nil || cleared.MaxAge >= 0 || cleared.Value != "" {
		t.Fatalf("ClearSessionCookie = %+v", cleared)
	}

	// Audit hash is a stable 16-hex-char digest and never the raw session ID.
	audit := AuditSessionHash("salt", newSess.ID)
	if len(audit) != 16 {
		t.Fatalf("AuditSessionHash length = %d, want 16", len(audit))
	}
	if strings.Contains(audit, newSess.ID) {
		t.Fatalf("AuditSessionHash leaked raw session id")
	}
	if audit != AuditSessionHash("salt", newSess.ID) {
		t.Fatalf("AuditSessionHash not deterministic")
	}
}

func TestCSRFCheck(t *testing.T) {
	const base = "https://vpn.example.com"
	mk := func(method, path string, headers map[string]string) *http.Request {
		r := httptest.NewRequest(method, "https://vpn.example.com"+path, nil)
		r.Host = "vpn.example.com"
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		return r
	}
	if err := CheckCSRF(mk(http.MethodPost, "/api/v1/auth/login", map[string]string{CSRFHeaderName: CSRFHeaderValue}), base); err != nil {
		t.Fatalf("valid CSRF rejected: %v", err)
	}
	if err := CheckCSRF(mk(http.MethodPost, "/api/v1/auth/login", nil), base); !errors.Is(err, ErrCSRFMissingHeader) {
		t.Fatalf("missing header err = %v, want ErrCSRFMissingHeader", err)
	}
	if err := CheckCSRF(mk(http.MethodPost, "/api/v1/auth/login", map[string]string{
		CSRFHeaderName: CSRFHeaderValue, "Origin": "https://evil.example",
	}), base); !errors.Is(err, ErrCSRFOriginMismatch) {
		t.Fatalf("mismatched origin err = %v, want ErrCSRFOriginMismatch", err)
	}
	if err := CheckCSRF(mk(http.MethodPost, "/api/v1/auth/login", map[string]string{
		CSRFHeaderName: CSRFHeaderValue, "Origin": base,
	}), base); err != nil {
		t.Fatalf("matching base origin rejected: %v", err)
	}
	// Matching request host is accepted even if BaseURL differs.
	if err := CheckCSRF(mk(http.MethodPost, "/api/v1/auth/login", map[string]string{
		CSRFHeaderName: CSRFHeaderValue, "Origin": "https://vpn.example.com",
	}), "https://other.example.com"); err != nil {
		t.Fatalf("matching request host rejected: %v", err)
	}
	// GET and VPN bearer routes are exempt.
	if err := CheckCSRF(mk(http.MethodGet, "/api/v1/auth/me", nil), base); err != nil {
		t.Fatalf("GET rejected by CSRF: %v", err)
	}
	if err := CheckCSRF(mk(http.MethodPost, "/api/v1/vpn/register", nil), base); err != nil {
		t.Fatalf("VPN route rejected by CSRF: %v", err)
	}
}

// fakeOIDCProvider is a minimal OIDC IdP for testing the callback flow.
type fakeOIDCProvider struct {
	server            *httptest.Server
	key               *rsa.PrivateKey
	mu                sync.Mutex
	nonce             string
	expectedChallenge string
}

func newFakeOIDCProvider(t *testing.T) *fakeOIDCProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	f := &fakeOIDCProvider{key: key}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                f.server.URL,
			"authorization_endpoint":                f.server.URL + "/authorize",
			"token_endpoint":                        f.server.URL + "/token",
			"jwks_uri":                              f.server.URL + "/jwks",
			"response_types_supported":              []string{"code"},
			"subject_types_supported":               []string{"public"},
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		n := base64.RawURLEncoding.EncodeToString(f.key.PublicKey.N.Bytes())
		e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(f.key.PublicKey.E)).Bytes())
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA", "kid": "test-key", "use": "sig", "alg": "RS256", "n": n, "e": e,
			}},
		})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		nonce := f.nonce
		challenge := f.expectedChallenge
		f.mu.Unlock()
		if challenge != "" && oauth2.S256ChallengeFromVerifier(r.Form.Get("code_verifier")) != challenge {
			http.Error(w, "invalid pkce verifier", http.StatusBadRequest)
			return
		}
		now := time.Now().Unix()
		claims := map[string]any{
			"iss":   f.server.URL,
			"sub":   "subject-123",
			"aud":   "client-1",
			"exp":   now + 3600,
			"iat":   now,
			"nonce": nonce,
			"email": "oidc-user@example.com",
			"name":  "OIDC User",
		}
		idToken := f.signJWT(t, claims)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "access-token",
			"token_type":   "Bearer",
			"expires_in":   3600,
			"id_token":     idToken,
		})
	})
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeOIDCProvider) signJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	header := map[string]string{"alg": "RS256", "kid": "test-key", "typ": "JWT"}
	hb, _ := json.Marshal(header)
	pb, _ := json.Marshal(claims)
	signingInput := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(pb)
	sum := sha256.Sum256([]byte(signingInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, f.key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatalf("SignPKCS1v15: %v", err)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestOIDCPKCECookieStateAndNonce(t *testing.T) {
	st := newAuthTestStore(t)
	sessions := NewSessionManager(st, false, 30*time.Minute, 8*time.Hour)
	idp := newFakeOIDCProvider(t)
	m := NewOIDCManager(st, sessions, "http://localhost:8080", false, []byte("oidc-test-signing-key"))
	m.HTTPClient = idp.server.Client()

	provider := &store.OIDCProvider{
		ID:           "prov-1",
		Name:         "Test IdP",
		IssuerURL:    idp.server.URL,
		ClientID:     "client-1",
		ClientSecret: "secret",
		Scopes:       "openid profile email",
		Enabled:      true,
	}

	startFlow := func(mode string) (*url.URL, *OIDCFlowCookie, *http.Cookie) {
		t.Helper()
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://localhost:8080/api/v1/auth/oidc/prov-1/"+mode, nil)
		authURL, err := m.BeginAuth(req.Context(), rec, req, provider, mode)
		if err != nil {
			t.Fatalf("BeginAuth: %v", err)
		}
		u, err := url.Parse(authURL)
		if err != nil {
			t.Fatalf("parse auth URL: %v", err)
		}
		cookie := findCookie(rec.Result().Cookies(), OIDCCookieName)
		if cookie == nil {
			t.Fatalf("OIDC flow cookie not set")
		}
		if !cookie.HttpOnly || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/" || cookie.MaxAge != OIDCCookieMaxAge {
			t.Fatalf("unexpected OIDC cookie attributes: %+v", cookie)
		}
		flow, err := m.verifyFlowValue(cookie.Value)
		if err != nil {
			t.Fatalf("verifyFlowValue: %v", err)
		}
		return u, flow, cookie
	}

	authURL, flow, cookie := startFlow("login")
	q := authURL.Query()
	if q.Get("state") == "" || q.Get("state") != flow.State {
		t.Fatalf("state mismatch: query=%q flow=%q", q.Get("state"), flow.State)
	}
	if q.Get("nonce") == "" || q.Get("nonce") != flow.Nonce {
		t.Fatalf("nonce mismatch: query=%q flow=%q", q.Get("nonce"), flow.Nonce)
	}
	if q.Get("code_challenge_method") != "S256" {
		t.Fatalf("code_challenge_method = %q, want S256", q.Get("code_challenge_method"))
	}
	if q.Get("code_challenge") == "" || q.Get("code_challenge") != oauth2.S256ChallengeFromVerifier(flow.CodeVerifier) {
		t.Fatalf("PKCE challenge does not match verifier")
	}
	if flow.Mode != "login" || flow.ProviderID != provider.ID || flow.CodeVerifier == "" {
		t.Fatalf("unexpected flow payload: %+v", flow)
	}

	// Linking mode is recorded in the signed cookie.
	_, linkFlow, _ := startFlow("link")
	if linkFlow.Mode != "link" {
		t.Fatalf("link flow mode = %q, want link", linkFlow.Mode)
	}

	// Successful callback: exchange with PKCE verifier and validate nonce.
	idp.mu.Lock()
	idp.expectedChallenge = q.Get("code_challenge")
	idp.nonce = flow.Nonce
	idp.mu.Unlock()

	cbReq := httptest.NewRequest(http.MethodGet,
		"http://localhost:8080/api/v1/auth/oidc/prov-1/callback?code=abc&state="+url.QueryEscape(flow.State), nil)
	cbReq.AddCookie(cookie)
	cbRec := httptest.NewRecorder()
	res, err := m.CompleteAuth(cbReq.Context(), cbRec, cbReq, provider)
	if err != nil {
		t.Fatalf("CompleteAuth: %v", err)
	}
	if res.Subject != "subject-123" || res.Email != "oidc-user@example.com" || res.Mode != "login" || res.Issuer != idp.server.URL {
		t.Fatalf("unexpected callback result: %+v", res)
	}
	cleared := false
	for _, c := range cbRec.Result().Cookies() {
		if c.Name == OIDCCookieName && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatalf("OIDC flow cookie was not cleared after callback")
	}

	// State mismatch is rejected.
	_, flow2, cookie2 := startFlow("login")
	badStateReq := httptest.NewRequest(http.MethodGet,
		"http://localhost:8080/api/v1/auth/oidc/prov-1/callback?code=abc&state=wrong", nil)
	badStateReq.AddCookie(cookie2)
	if _, err := m.CompleteAuth(badStateReq.Context(), httptest.NewRecorder(), badStateReq, provider); !errors.Is(err, ErrOIDCStateMismatch) {
		t.Fatalf("state mismatch err = %v, want ErrOIDCStateMismatch", err)
	}
	_ = flow2

	// Tampered cookie signature is rejected.
	tampered := &http.Cookie{Name: OIDCCookieName, Value: cookie.Value[:len(cookie.Value)-2] + "AA"}
	tamperReq := httptest.NewRequest(http.MethodGet,
		"http://localhost:8080/api/v1/auth/oidc/prov-1/callback?code=abc&state="+url.QueryEscape(flow.State), nil)
	tamperReq.AddCookie(tampered)
	if _, err := m.CompleteAuth(tamperReq.Context(), httptest.NewRecorder(), tamperReq, provider); !errors.Is(err, ErrInvalidOIDCCookie) {
		t.Fatalf("tampered cookie err = %v, want ErrInvalidOIDCCookie", err)
	}

	// Nonce mismatch in the ID token is rejected.
	_, flow3, cookie3 := startFlow("login")
	idp.mu.Lock()
	idp.expectedChallenge = oauth2.S256ChallengeFromVerifier(flow3.CodeVerifier)
	idp.nonce = "wrong-nonce"
	idp.mu.Unlock()
	nonceReq := httptest.NewRequest(http.MethodGet,
		"http://localhost:8080/api/v1/auth/oidc/prov-1/callback?code=abc&state="+url.QueryEscape(flow3.State), nil)
	nonceReq.AddCookie(cookie3)
	if _, err := m.CompleteAuth(nonceReq.Context(), httptest.NewRecorder(), nonceReq, provider); !errors.Is(err, ErrOIDCNonceMismatch) {
		t.Fatalf("nonce mismatch err = %v, want ErrOIDCNonceMismatch", err)
	}

	// Expired flow cookie is rejected.
	_, flow4, cookie4 := startFlow("login")
	m.Now = func() time.Time { return time.Now().Add(11 * time.Minute) }
	expiredReq := httptest.NewRequest(http.MethodGet,
		"http://localhost:8080/api/v1/auth/oidc/prov-1/callback?code=abc&state="+url.QueryEscape(flow4.State), nil)
	expiredReq.AddCookie(cookie4)
	if _, err := m.CompleteAuth(expiredReq.Context(), httptest.NewRecorder(), expiredReq, provider); !errors.Is(err, ErrInvalidOIDCCookie) {
		t.Fatalf("expired cookie err = %v, want ErrInvalidOIDCCookie", err)
	}
}
