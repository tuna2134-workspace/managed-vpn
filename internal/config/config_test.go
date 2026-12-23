package config

import (
	"testing"
	"time"
)

func clearConfigEnv(t *testing.T) {
	t.Helper()
	keys := []string{
		"LISTEN_ADDR", "DB_PATH", "BASE_URL", "SECURE_COOKIES",
		"SESSION_IDLE_TIMEOUT", "SESSION_ABSOLUTE_TIMEOUT", "AUDIT_SALT", "STATIC_DIR",
	}
	for _, key := range keys {
		t.Setenv(key, "")
		t.Setenv("MANAGED_VPN_"+key, "")
	}
}

func TestLoadDefaults(t *testing.T) {
	clearConfigEnv(t)
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ListenAddr != ":8080" {
		t.Errorf("ListenAddr = %q, want :8080", cfg.ListenAddr)
	}
	if cfg.DBPath != "managed-vpn.db" {
		t.Errorf("DBPath = %q, want managed-vpn.db", cfg.DBPath)
	}
	if cfg.BaseURL != "http://localhost:8080" {
		t.Errorf("BaseURL = %q, want http://localhost:8080", cfg.BaseURL)
	}
	if cfg.SecureCookies {
		t.Error("SecureCookies = true, want false")
	}
	if cfg.SessionIdleTimeout != 30*time.Minute {
		t.Errorf("SessionIdleTimeout = %s, want 30m", cfg.SessionIdleTimeout)
	}
	if cfg.SessionAbsoluteTimeout != 8*time.Hour {
		t.Errorf("SessionAbsoluteTimeout = %s, want 8h", cfg.SessionAbsoluteTimeout)
	}
	if cfg.StaticDir != "web/dist" {
		t.Errorf("StaticDir = %q, want web/dist", cfg.StaticDir)
	}
	if cfg.AuditSalt == "" {
		t.Error("AuditSalt is empty; expected generated salt")
	}

	cfg2, err := Load()
	if err != nil {
		t.Fatalf("second Load: %v", err)
	}
	if cfg2.AuditSalt == cfg.AuditSalt {
		t.Error("generated AuditSalt should be random per load")
	}
}

func TestLoadOverrides(t *testing.T) {
	clearConfigEnv(t)
	t.Setenv("LISTEN_ADDR", "127.0.0.1:9000")
	t.Setenv("DB_PATH", "/tmp/custom.db")
	t.Setenv("BASE_URL", "https://vpn.example.com/")
	t.Setenv("SECURE_COOKIES", "true")
	t.Setenv("SESSION_IDLE_TIMEOUT", "15m")
	t.Setenv("SESSION_ABSOLUTE_TIMEOUT", "4h")
	t.Setenv("AUDIT_SALT", "fixed-salt")
	t.Setenv("STATIC_DIR", "/srv/ui")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ListenAddr != "127.0.0.1:9000" {
		t.Errorf("ListenAddr = %q", cfg.ListenAddr)
	}
	if cfg.DBPath != "/tmp/custom.db" {
		t.Errorf("DBPath = %q", cfg.DBPath)
	}
	if cfg.BaseURL != "https://vpn.example.com" {
		t.Errorf("BaseURL = %q, want trailing slash trimmed", cfg.BaseURL)
	}
	if !cfg.SecureCookies {
		t.Error("SecureCookies = false, want true")
	}
	if cfg.SessionIdleTimeout != 15*time.Minute {
		t.Errorf("SessionIdleTimeout = %s", cfg.SessionIdleTimeout)
	}
	if cfg.SessionAbsoluteTimeout != 4*time.Hour {
		t.Errorf("SessionAbsoluteTimeout = %s", cfg.SessionAbsoluteTimeout)
	}
	if cfg.AuditSalt != "fixed-salt" {
		t.Errorf("AuditSalt = %q", cfg.AuditSalt)
	}
	if cfg.StaticDir != "/srv/ui" {
		t.Errorf("StaticDir = %q", cfg.StaticDir)
	}
}

func TestPrefixedEnvWins(t *testing.T) {
	clearConfigEnv(t)
	t.Setenv("DB_PATH", "bare.db")
	t.Setenv("MANAGED_VPN_DB_PATH", "prefixed.db")
	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.DBPath != "prefixed.db" {
		t.Errorf("DBPath = %q, want prefixed.db", cfg.DBPath)
	}
}

func TestLoadInvalidValues(t *testing.T) {
	t.Run("bool", func(t *testing.T) {
		clearConfigEnv(t)
		t.Setenv("SECURE_COOKIES", "maybe")
		if _, err := Load(); err == nil {
			t.Fatal("expected error for invalid SECURE_COOKIES")
		}
	})
	t.Run("idle duration", func(t *testing.T) {
		clearConfigEnv(t)
		t.Setenv("SESSION_IDLE_TIMEOUT", "nope")
		if _, err := Load(); err == nil {
			t.Fatal("expected error for invalid SESSION_IDLE_TIMEOUT")
		}
	})
	t.Run("non-positive absolute duration", func(t *testing.T) {
		clearConfigEnv(t)
		t.Setenv("SESSION_ABSOLUTE_TIMEOUT", "-1h")
		if _, err := Load(); err == nil {
			t.Fatal("expected error for negative SESSION_ABSOLUTE_TIMEOUT")
		}
	})
	t.Run("idle exceeds absolute", func(t *testing.T) {
		clearConfigEnv(t)
		t.Setenv("SESSION_IDLE_TIMEOUT", "9h")
		if _, err := Load(); err == nil {
			t.Fatal("expected error when idle timeout exceeds absolute timeout")
		}
	})
}
