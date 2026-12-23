package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/tuna2134-workspace/managed-vpn/internal/store"
)

const (
	// OIDCCookieName is the short-lived OIDC flow cookie name on HTTP.
	OIDCCookieName = "oidc"
	// SecureOIDCCookieName is the short-lived OIDC flow cookie name on HTTPS.
	SecureOIDCCookieName = "__Host-oidc"
	// OIDCCookieMaxAge is the lifetime of the OIDC state cookie (10 minutes).
	OIDCCookieMaxAge = 600
)

var (
	// ErrInvalidOIDCCookie is returned when the signed OIDC flow cookie is
	// missing, malformed, tampered with, or expired.
	ErrInvalidOIDCCookie = errors.New("auth: invalid oidc flow cookie")
	// ErrOIDCStateMismatch is returned when the callback state does not match.
	ErrOIDCStateMismatch = errors.New("auth: oidc state mismatch")
	// ErrOIDCNonceMismatch is returned when the ID token nonce does not match.
	ErrOIDCNonceMismatch = errors.New("auth: oidc nonce mismatch")
)

// OIDCFlowCookie is the signed payload stored in the short-lived OIDC cookie.
type OIDCFlowCookie struct {
	State        string `json:"state"`
	Nonce        string `json:"nonce"`
	CodeVerifier string `json:"code_verifier"`
	ProviderID   string `json:"provider_id"`
	Mode         string `json:"mode"`
	UserID       string `json:"user_id,omitempty"`
	ExpiresAt    int64  `json:"expires_at"`
}

// OIDCManager implements OIDC authorization-code login and linking with PKCE
// S256, state and nonce validation, and an HMAC-signed cookie.
type OIDCManager struct {
	Store         *store.Store
	Sessions      *SessionManager
	BaseURL       string
	SecureCookies bool
	SigningKey    []byte
	HTTPClient    *http.Client
	Now           func() time.Time
}

// NewOIDCManager constructs an OIDCManager. signingKey is used for HMAC-SHA256
// over the OIDC flow cookie.
func NewOIDCManager(st *store.Store, sessions *SessionManager, baseURL string, secureCookies bool, signingKey []byte) *OIDCManager {
	key := append([]byte(nil), signingKey...)
	if len(key) == 0 {
		key = make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			panic("auth: failed to generate random OIDC signing key: " + err.Error())
		}
	}
	return &OIDCManager{
		Store:         st,
		Sessions:      sessions,
		BaseURL:       strings.TrimRight(baseURL, "/"),
		SecureCookies: secureCookies,
		SigningKey:    key,
		Now:           time.Now,
	}
}

func (m *OIDCManager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// CookieName returns the OIDC flow cookie name for the current security mode.
func (m *OIDCManager) CookieName() string {
	if m.SecureCookies {
		return SecureOIDCCookieName
	}
	return OIDCCookieName
}

func randomURLToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func (m *OIDCManager) signFlow(flow *OIDCFlowCookie) (string, error) {
	payload, err := json.Marshal(flow)
	if err != nil {
		return "", fmt.Errorf("auth: encode oidc flow cookie: %w", err)
	}
	payloadEnc := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, m.SigningKey)
	mac.Write([]byte(payloadEnc))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return payloadEnc + "." + sig, nil
}

func (m *OIDCManager) verifyFlowValue(value string) (*OIDCFlowCookie, error) {
	parts := strings.Split(value, ".")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return nil, ErrInvalidOIDCCookie
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, ErrInvalidOIDCCookie
	}
	mac := hmac.New(sha256.New, m.SigningKey)
	mac.Write([]byte(parts[0]))
	expected := mac.Sum(nil)
	if subtle.ConstantTimeCompare(sig, expected) != 1 {
		return nil, ErrInvalidOIDCCookie
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, ErrInvalidOIDCCookie
	}
	var flow OIDCFlowCookie
	if err := json.Unmarshal(payload, &flow); err != nil {
		return nil, ErrInvalidOIDCCookie
	}
	if flow.State == "" || flow.Nonce == "" || flow.CodeVerifier == "" ||
		flow.ProviderID == "" || (flow.Mode != "login" && flow.Mode != "link") {
		return nil, ErrInvalidOIDCCookie
	}
	if m.now().Unix() > flow.ExpiresAt {
		return nil, ErrInvalidOIDCCookie
	}
	return &flow, nil
}

func (m *OIDCManager) setFlowCookie(w http.ResponseWriter, flow *OIDCFlowCookie) error {
	value, err := m.signFlow(flow)
	if err != nil {
		return err
	}
	http.SetCookie(w, &http.Cookie{
		Name:     m.CookieName(),
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   m.SecureCookies,
		SameSite: http.SameSiteLaxMode,
		Expires:  m.now().Add(OIDCCookieMaxAge * time.Second),
		MaxAge:   OIDCCookieMaxAge,
	})
	return nil
}

// ClearFlowCookie removes the short-lived OIDC process cookie.
func (m *OIDCManager) ClearFlowCookie(w http.ResponseWriter) {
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

func (m *OIDCManager) oauth2Config(provider *store.OIDCProvider, endpoint oauth2.Endpoint) *oauth2.Config {
	scopes := strings.Fields(provider.Scopes)
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile", "email"}
	}
	return &oauth2.Config{
		ClientID:     provider.ClientID,
		ClientSecret: provider.ClientSecret,
		Endpoint:     endpoint,
		RedirectURL:  m.BaseURL + "/api/v1/auth/oidc/" + url.PathEscape(provider.ID) + "/callback",
		Scopes:       scopes,
	}
}

// BeginAuth generates PKCE verifier/challenge, state and nonce, stores them in
// the signed HttpOnly cookie, and returns the provider authorization URL.
// For mode == "link", pass the authenticated user's ID in userID to bind the
// linking flow to that user's session.
func (m *OIDCManager) BeginAuth(ctx context.Context, w http.ResponseWriter, r *http.Request, provider *store.OIDCProvider, mode string, userID ...string) (string, error) {
	if provider == nil {
		return "", errors.New("auth: nil oidc provider")
	}
	if mode != "login" && mode != "link" {
		return "", fmt.Errorf("auth: invalid oidc mode %q", mode)
	}
	if !provider.Enabled {
		return "", errors.New("auth: oidc provider is disabled")
	}
	codeVerifier, err := randomURLToken(32)
	if err != nil {
		return "", fmt.Errorf("auth: generate pkce verifier: %w", err)
	}
	state, err := randomURLToken(32)
	if err != nil {
		return "", fmt.Errorf("auth: generate state: %w", err)
	}
	nonce, err := randomURLToken(32)
	if err != nil {
		return "", fmt.Errorf("auth: generate nonce: %w", err)
	}

	discoveryCtx := ctx
	if m.HTTPClient != nil {
		discoveryCtx = oidc.ClientContext(ctx, m.HTTPClient)
	}
	oidcProvider, err := oidc.NewProvider(discoveryCtx, provider.IssuerURL)
	if err != nil {
		return "", fmt.Errorf("auth: oidc discovery: %w", err)
	}
	conf := m.oauth2Config(provider, oidcProvider.Endpoint())

	var boundUserID string
	if len(userID) > 0 {
		boundUserID = userID[0]
	}
	flow := &OIDCFlowCookie{
		State:        state,
		Nonce:        nonce,
		CodeVerifier: codeVerifier,
		ProviderID:   provider.ID,
		Mode:         mode,
		UserID:       boundUserID,
		ExpiresAt:    m.now().Add(OIDCCookieMaxAge * time.Second).Unix(),
	}
	if err := m.setFlowCookie(w, flow); err != nil {
		return "", err
	}
	authURL := conf.AuthCodeURL(state,
		oidc.Nonce(nonce),
		oauth2.S256ChallengeOption(codeVerifier),
	)
	return authURL, nil
}

// OIDCAuthResult is the validated outcome of an OIDC callback.
type OIDCAuthResult struct {
	Mode              string
	ProviderID        string
	BoundUserID       string
	Issuer            string
	Subject           string
	Email             string
	Name              string
	PreferredUsername string
	Claims            map[string]any
}

// CompleteAuth validates the signed OIDC cookie, state, exchanges the code
// with the PKCE verifier, verifies the ID token (iss/aud/exp/signature via
// go-oidc), and verifies the nonce claim. The flow cookie is cleared.
func (m *OIDCManager) CompleteAuth(ctx context.Context, w http.ResponseWriter, r *http.Request, provider *store.OIDCProvider) (*OIDCAuthResult, error) {
	defer m.ClearFlowCookie(w)
	if provider == nil {
		return nil, errors.New("auth: nil oidc provider")
	}
	c, err := r.Cookie(m.CookieName())
	if err != nil || c == nil || c.Value == "" {
		return nil, ErrInvalidOIDCCookie
	}
	flow, err := m.verifyFlowValue(c.Value)
	if err != nil {
		return nil, err
	}
	if flow.ProviderID != provider.ID {
		return nil, ErrInvalidOIDCCookie
	}
	if errParam := r.URL.Query().Get("error"); errParam != "" {
		return nil, fmt.Errorf("auth: oidc provider error: %s", errParam)
	}
	state := r.URL.Query().Get("state")
	if state == "" || subtle.ConstantTimeCompare([]byte(state), []byte(flow.State)) != 1 {
		return nil, ErrOIDCStateMismatch
	}
	code := r.URL.Query().Get("code")
	if code == "" {
		return nil, errors.New("auth: missing authorization code")
	}

	discoveryCtx := ctx
	if m.HTTPClient != nil {
		discoveryCtx = oidc.ClientContext(ctx, m.HTTPClient)
	}
	oidcProvider, err := oidc.NewProvider(discoveryCtx, provider.IssuerURL)
	if err != nil {
		return nil, fmt.Errorf("auth: oidc discovery: %w", err)
	}
	conf := m.oauth2Config(provider, oidcProvider.Endpoint())

	exchangeCtx := ctx
	if m.HTTPClient != nil {
		exchangeCtx = context.WithValue(ctx, oauth2.HTTPClient, m.HTTPClient)
	}
	token, err := conf.Exchange(exchangeCtx, code, oauth2.VerifierOption(flow.CodeVerifier))
	if err != nil {
		return nil, fmt.Errorf("auth: exchange authorization code: %w", err)
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return nil, errors.New("auth: oidc response missing id_token")
	}
	verifier := oidcProvider.Verifier(&oidc.Config{ClientID: provider.ClientID})
	idToken, err := verifier.Verify(discoveryCtx, rawIDToken)
	if err != nil {
		return nil, fmt.Errorf("auth: verify id token: %w", err)
	}
	if idToken.Nonce == "" || subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(flow.Nonce)) != 1 {
		return nil, ErrOIDCNonceMismatch
	}
	if idToken.Subject == "" {
		return nil, errors.New("auth: id token missing subject")
	}

	var claims struct {
		Email             string `json:"email"`
		Name              string `json:"name"`
		PreferredUsername string `json:"preferred_username"`
	}
	_ = idToken.Claims(&claims)
	var allClaims map[string]any
	_ = idToken.Claims(&allClaims)

	return &OIDCAuthResult{
		Mode:              flow.Mode,
		ProviderID:        provider.ID,
		BoundUserID:       flow.UserID,
		Issuer:            idToken.Issuer,
		Subject:           idToken.Subject,
		Email:             claims.Email,
		Name:              claims.Name,
		PreferredUsername: claims.PreferredUsername,
		Claims:            allClaims,
	}, nil
}
