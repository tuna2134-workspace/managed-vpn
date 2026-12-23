package auth

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// CSRFHeaderName is the custom request header required on browser mutations.
const CSRFHeaderName = "X-Requested-With"

// CSRFHeaderValue is the required value of X-Requested-With.
const CSRFHeaderValue = "managed-vpn"

var (
	// ErrCSRFMissingHeader is returned when the custom header is absent/wrong.
	ErrCSRFMissingHeader = errors.New("csrf: missing or invalid X-Requested-With header")
	// ErrCSRFOriginMismatch is returned when Origin does not match the server.
	ErrCSRFOriginMismatch = errors.New("csrf: origin mismatch")
)

func csrfProtected(r *http.Request) bool {
	switch r.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		return false
	}
	path := r.URL.Path
	if !strings.HasPrefix(path, "/api/v1/") {
		return false
	}
	// VPN node APIs authenticate with Bearer node tokens, not browser cookies.
	if path == "/api/v1/vpn" || strings.HasPrefix(path, "/api/v1/vpn/") {
		return false
	}
	return true
}

// CheckCSRF validates CSRF requirements for a request. It requires the
// X-Requested-With header AND, when Origin is present, verifies it matches the
// configured BaseURL origin (or the request Host).
func CheckCSRF(r *http.Request, baseURL string) error {
	if !csrfProtected(r) {
		return nil
	}
	if r.Header.Get(CSRFHeaderName) != CSRFHeaderValue {
		return ErrCSRFMissingHeader
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return nil
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.Host == "null" {
		return ErrCSRFOriginMismatch
	}
	if baseURL != "" {
		if base, err := url.Parse(baseURL); err == nil && base.Host != "" {
			if strings.EqualFold(parsed.Scheme, base.Scheme) && strings.EqualFold(parsed.Host, base.Host) {
				return nil
			}
		}
	}
	if r.Host != "" && strings.EqualFold(parsed.Host, r.Host) {
		return nil
	}
	return ErrCSRFOriginMismatch
}

// CSRF wraps next with browser CSRF protection.
func CSRF(baseURL string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := CheckCSRF(r, baseURL); err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "csrf validation failed"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

// CSRFMiddleware returns CSRF protection as standard net/http middleware.
func CSRFMiddleware(baseURL string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler { return CSRF(baseURL, next) }
}
