// Package auth implements password hashing, session management, login
// throttling, OIDC flows and CSRF protection for the control plane.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Password policy limits (OWASP Authentication Cheat Sheet / NIST SP 800-63B).
const (
	MinPasswordLength = 15
	MaxPasswordLength = 128
)

// Argon2id parameters mandated by the specification.
const (
	argonTime    = uint32(3)
	argonMemory  = uint32(64 * 1024)
	argonThreads = uint8(2)
	argonKeyLen  = uint32(32)
	argonSaltLen = 16
)

var (
	// ErrPasswordTooShort is returned when a password has fewer than 15 runes.
	ErrPasswordTooShort = errors.New("password must be at least 15 characters")
	// ErrPasswordTooLong is returned when a password exceeds 128 bytes/characters.
	ErrPasswordTooLong = errors.New("password must be at most 128 characters")
	// ErrInvalidHash is returned when an encoded Argon2id hash is malformed.
	ErrInvalidHash = errors.New("auth: invalid argon2id hash")
	// ErrIncompatibleVersion is returned for unsupported Argon2 versions.
	ErrIncompatibleVersion = errors.New("auth: incompatible argon2 version")
)

// ValidatePassword enforces the OWASP/NIST password policy: at least 15
// characters, at most 128 bytes/characters, all unicode/whitespace/printable
// characters allowed, and no arbitrary composition rules. Passwords are never
// silently truncated.
func ValidatePassword(pw string) error {
	runes := utf8.RuneCountInString(pw)
	if runes < MinPasswordLength {
		return ErrPasswordTooShort
	}
	if len(pw) > MaxPasswordLength || runes > MaxPasswordLength {
		return ErrPasswordTooLong
	}
	return nil
}

// HashPassword hashes pw with Argon2id (time=3, memory=64MiB, threads=2,
// keyLen=32) using a fresh 16-byte crypto/rand salt. The result is encoded in
// PHC string format: $argon2id$v=19$m=65536,t=3,p=2$<salt>$<hash>.
func HashPassword(pw string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("auth: generate password salt: %w", err)
	}
	return hashWithSalt(pw, salt), nil
}

func hashWithSalt(pw string, salt []byte) string {
	hash := argon2.IDKey([]byte(pw), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argonMemory, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash))
}

// VerifyPassword verifies pw against a PHC-encoded Argon2id hash using a
// constant-time comparison. Passwords longer than 128 bytes/characters are
// rejected without truncation.
func VerifyPassword(pw, encodedHash string) (bool, error) {
	if len(pw) > MaxPasswordLength || utf8.RuneCountInString(pw) > MaxPasswordLength {
		return false, nil
	}
	params, salt, expected, err := decodeHash(encodedHash)
	if err != nil {
		return false, err
	}
	computed := argon2.IDKey([]byte(pw), salt, params.time, params.memory, params.threads, uint32(len(expected)))
	if subtle.ConstantTimeCompare(computed, expected) != 1 {
		return false, nil
	}
	return true, nil
}

type argonParams struct {
	memory  uint32
	time    uint32
	threads uint8
}

func decodeHash(encodedHash string) (argonParams, []byte, []byte, error) {
	var p argonParams
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return p, nil, nil, ErrInvalidHash
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil {
		return p, nil, nil, ErrInvalidHash
	}
	if version != argon2.Version {
		return p, nil, nil, ErrIncompatibleVersion
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &p.memory, &p.time, &p.threads); err != nil {
		return p, nil, nil, ErrInvalidHash
	}
	if p.memory == 0 || p.time == 0 || p.threads == 0 {
		return p, nil, nil, ErrInvalidHash
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) == 0 {
		return p, nil, nil, ErrInvalidHash
	}
	hash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(hash) == 0 {
		return p, nil, nil, ErrInvalidHash
	}
	return p, salt, hash, nil
}

// DummyHash is a precomputed, valid Argon2id hash used to equalize timing when
// a user account does not exist (or has no password). It is generated once at
// package initialization with a fixed salt; the plaintext is irrelevant.
var DummyHash = func() string {
	salt := []byte{0x6d, 0x61, 0x6e, 0x61, 0x67, 0x65, 0x64, 0x2d,
		0x76, 0x70, 0x6e, 0x2d, 0x64, 0x75, 0x6d, 0x6d}
	return hashWithSalt("managed-vpn-dummy-password-for-timing", salt)
}()

// VerifyWithTimingProtection verifies pw against storedHash. When storedHash is
// empty (unknown user or OIDC-only account) it still performs a full Argon2id
// computation against DummyHash so callers cannot be used as a timing oracle
// for user enumeration.
func VerifyWithTimingProtection(pw string, storedHash string) bool {
	if storedHash == "" {
		storedHash = DummyHash
	}
	ok, err := VerifyPassword(pw, storedHash)
	if err != nil {
		// Always spend Argon2id work even for malformed stored hashes.
		_, _ = VerifyPassword(pw, DummyHash)
		return false
	}
	return ok
}
