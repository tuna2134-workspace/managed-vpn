package auth

import "time"

// Account lockout constants.
const (
	LockoutThreshold = 5
	lockoutBase      = 30 * time.Second
	lockoutMax       = 15 * time.Minute
)

// IsLocked reports whether an account with lockedUntil (Unix seconds) is
// currently locked at time now.
func IsLocked(lockedUntil int64, now time.Time) bool {
	return lockedUntil > now.Unix()
}

// LockoutDuration returns the exponential backoff duration for the given total
// failed login count. No lockout before 5 failures; then 30s, 60s, 120s, 300s,
// 600s, capped at 15m.
func LockoutDuration(failedCount int) time.Duration {
	switch {
	case failedCount < LockoutThreshold:
		return 0
	case failedCount == 5:
		return 30 * time.Second
	case failedCount == 6:
		return 60 * time.Second
	case failedCount == 7:
		return 120 * time.Second
	case failedCount == 8:
		return 300 * time.Second
	case failedCount == 9:
		return 600 * time.Second
	default:
		return lockoutMax
	}
}

// NextLockedUntil computes the locked_until Unix timestamp for an account whose
// failed login count has just reached failedCount.
func NextLockedUntil(failedCount int, now time.Time) int64 {
	d := LockoutDuration(failedCount)
	if d <= 0 {
		return 0
	}
	return now.Add(d).Unix()
}

// LockedRemaining returns how long the account remains locked.
func LockedRemaining(lockedUntil int64, now time.Time) time.Duration {
	if lockedUntil <= now.Unix() {
		return 0
	}
	return time.Duration(lockedUntil-now.Unix()) * time.Second
}
