package adminguard

import (
	"crypto/sha256"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"tukuyomi/internal/requeststate"
)

const (
	// PasswordMaxFailedAttempts limits consecutive failed passwords for one
	// user name from one client address. Reaching it refuses that pair for
	// PasswordLockDuration, as failed authenticator codes do. The address is
	// part of the key so that nobody can lock a user out from elsewhere.
	PasswordMaxFailedAttempts = 10
	PasswordLockDuration      = 15 * time.Minute
)

type passwordAttempt struct {
	failed      int
	lockedUntil time.Time
}

type passwordAttemptTable struct {
	mu       sync.Mutex
	attempts map[string]passwordAttempt
	index    requeststate.Index
}

func passwordAttempts() *passwordAttemptTable {
	guardMu.RLock()
	defer guardMu.RUnlock()
	return currentAttempts
}

func newPasswordAttemptTable() *passwordAttemptTable {
	return &passwordAttemptTable{
		attempts: map[string]passwordAttempt{},
		index:    requeststate.Index{Limit: requeststate.MaxCounters},
	}
}

// PasswordLockedUntil returns the end of the lock for identifier and the
// client of r, or the zero time.
func PasswordLockedUntil(r *http.Request, identifier string, now time.Time) time.Time {
	return passwordAttempts().lockedUntil(passwordAttemptKey(r, identifier), now)
}

// ReservePasswordAttempt counts an attempt before the password is checked,
// so parallel requests cannot pass the limit. It returns the end of the lock
// when the attempt is refused, and whether this attempt is the last one.
func ReservePasswordAttempt(r *http.Request, identifier string, now time.Time) (lockedUntil time.Time, last bool) {
	return passwordAttempts().reserve(passwordAttemptKey(r, identifier), now)
}

// ClearPasswordAttempts forgets the failed attempts after a correct password.
func ClearPasswordAttempts(r *http.Request, identifier string) {
	passwordAttempts().clear(passwordAttemptKey(r, identifier))
}

func (t *passwordAttemptTable) lockedUntil(key string, now time.Time) time.Time {
	t.mu.Lock()
	defer t.mu.Unlock()
	if attempt := t.attempts[key]; attempt.lockedUntil.After(now) {
		return attempt.lockedUntil
	}
	return time.Time{}
}

func (t *passwordAttemptTable) reserve(key string, now time.Time) (time.Time, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	attempt := t.attempts[key]
	if attempt.lockedUntil.After(now) {
		return attempt.lockedUntil, false
	}
	if !attempt.lockedUntil.IsZero() {
		attempt = passwordAttempt{}
	}
	attempt.failed++
	last := attempt.failed >= PasswordMaxFailedAttempts
	if last {
		attempt.lockedUntil = now.Add(PasswordLockDuration)
	}
	requeststate.Store(&t.index, t.attempts, key, attempt, now, now.Add(PasswordLockDuration))
	return time.Time{}, last
}

func (t *passwordAttemptTable) clear(key string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	requeststate.Delete(&t.index, t.attempts, key)
}

// passwordAttemptKey joins the client address and a hash of the user name,
// which the client chooses and which may be long. An IPv6 client owns a /64,
// so the prefix stands for its address.
func passwordAttemptKey(r *http.Request, identifier string) string {
	client := ClientIP(r)
	if ip, err := netip.ParseAddr(client); err == nil && ip.Is6() && !ip.Is4In6() {
		if prefix, err := ip.WithZone("").Prefix(64); err == nil {
			client = prefix.String()
		}
	}
	sum := sha256.Sum256([]byte(identifier))
	return client + "\x00" + string(sum[:])
}
