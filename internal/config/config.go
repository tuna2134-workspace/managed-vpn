// Package config loads server configuration from environment variables.
package config

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Default configuration values.
const (
	DefaultListenAddr             = ":8080"
	DefaultDBPath                 = "managed-vpn.db"
	DefaultBaseURL                = "http://localhost:8080"
	DefaultSecureCookies          = false
	DefaultSessionIdleTimeout     = 30 * time.Minute
	DefaultSessionAbsoluteTimeout = 8 * time.Hour
	DefaultStaticDir              = "web/dist"
)

// Config is the runtime configuration for the control plane server.
type Config struct {
	ListenAddr             string        `json:"listen_addr"`
	DBPath                 string        `json:"db_path"`
	BaseURL                string        `json:"base_url"`
	SecureCookies          bool          `json:"secure_cookies"`
	SessionIdleTimeout     time.Duration `json:"session_idle_timeout"`
	SessionAbsoluteTimeout time.Duration `json:"session_absolute_timeout"`
	AuditSalt              string        `json:"-"`
	StaticDir              string        `json:"static_dir"`
	STUNAddr               string        `json:"stun_addr"`
	PublicSTUNEndpoint     string        `json:"public_stun_endpoint"`
}

// Load reads configuration from environment variables, applying sensible
// defaults for any unset or empty values. Both MANAGED_VPN_-prefixed and bare
// variable names are accepted; the prefixed name takes precedence.
func Load() (*Config, error) {
	cfg := &Config{
		ListenAddr:             envString("LISTEN_ADDR", DefaultListenAddr),
		DBPath:                 envString("DB_PATH", DefaultDBPath),
		BaseURL:                strings.TrimRight(envString("BASE_URL", DefaultBaseURL), "/"),
		SecureCookies:          DefaultSecureCookies,
		SessionIdleTimeout:     DefaultSessionIdleTimeout,
		SessionAbsoluteTimeout: DefaultSessionAbsoluteTimeout,
		StaticDir:              envString("STATIC_DIR", DefaultStaticDir),
		STUNAddr:               envString("STUN_ADDR", ""),
		PublicSTUNEndpoint:     envString("PUBLIC_STUN_ENDPOINT", ""),
	}

	if raw := envString("SECURE_COOKIES", ""); raw != "" {
		v, err := strconv.ParseBool(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("config: invalid SECURE_COOKIES %q: %w", raw, err)
		}
		cfg.SecureCookies = v
	}

	if raw := envString("SESSION_IDLE_TIMEOUT", ""); raw != "" {
		d, err := time.ParseDuration(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("config: invalid SESSION_IDLE_TIMEOUT %q: %w", raw, err)
		}
		if d <= 0 {
			return nil, fmt.Errorf("config: SESSION_IDLE_TIMEOUT must be positive")
		}
		cfg.SessionIdleTimeout = d
	}

	if raw := envString("SESSION_ABSOLUTE_TIMEOUT", ""); raw != "" {
		d, err := time.ParseDuration(strings.TrimSpace(raw))
		if err != nil {
			return nil, fmt.Errorf("config: invalid SESSION_ABSOLUTE_TIMEOUT %q: %w", raw, err)
		}
		if d <= 0 {
			return nil, fmt.Errorf("config: SESSION_ABSOLUTE_TIMEOUT must be positive")
		}
		cfg.SessionAbsoluteTimeout = d
	}

	if cfg.SessionIdleTimeout > cfg.SessionAbsoluteTimeout {
		return nil, fmt.Errorf("config: SESSION_IDLE_TIMEOUT (%s) must not exceed SESSION_ABSOLUTE_TIMEOUT (%s)",
			cfg.SessionIdleTimeout, cfg.SessionAbsoluteTimeout)
	}

	cfg.AuditSalt = envString("AUDIT_SALT", "")
	if cfg.AuditSalt == "" {
		salt, err := randomHex(32)
		if err != nil {
			return nil, fmt.Errorf("config: generate audit salt: %w", err)
		}
		cfg.AuditSalt = salt
	}

	if cfg.BaseURL == "" {
		cfg.BaseURL = DefaultBaseURL
	}

	return cfg, nil
}

// FromEnv is an alias for Load.
func FromEnv() (*Config, error) { return Load() }

func envString(name, def string) string {
	for _, key := range []string{"MANAGED_VPN_" + name, name} {
		if v, ok := os.LookupEnv(key); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return def
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
