package adminguard

import (
	"net/http/httptest"
	"testing"
	"time"
)

func TestPasswordAttemptsLockOneNameFromOneAddress(t *testing.T) {
	table := newPasswordAttemptTable()
	now := time.Unix(1_800_000_000, 0)
	key := func(remoteAddr, name string) string {
		r := httptest.NewRequest("POST", "/", nil)
		r.RemoteAddr = remoteAddr
		return passwordAttemptKey(r, name)
	}
	attacker := key("192.0.2.10:1", "admin")
	for i := 1; i <= PasswordMaxFailedAttempts; i++ {
		until, last := table.reserve(attacker, now)
		if !until.IsZero() || last != (i == PasswordMaxFailedAttempts) {
			t.Fatalf("attempt %d: until=%v last=%v", i, until, last)
		}
	}
	lockEnd := now.Add(PasswordLockDuration)
	if until, _ := table.reserve(attacker, now.Add(time.Minute)); !until.Equal(lockEnd) {
		t.Fatalf("attempt after the limit: until=%v want %v", until, lockEnd)
	}
	if until := table.lockedUntil(key("192.0.2.10:2", "admin"), now); !until.Equal(lockEnd) {
		t.Fatalf("another port of the same client is not locked: %v", until)
	}
	for _, other := range []string{key("192.0.2.11:1", "admin"), key("192.0.2.10:1", "other")} {
		if until := table.lockedUntil(other, now); !until.IsZero() {
			t.Fatalf("another client or name is locked until %v", until)
		}
	}
	// The count starts again after the lock, and after a correct password.
	if until, last := table.reserve(attacker, lockEnd); !until.IsZero() || last {
		t.Fatalf("after the lock: until=%v last=%v", until, last)
	}
	table.clear(attacker)
	for i := 1; i < PasswordMaxFailedAttempts; i++ {
		if _, last := table.reserve(attacker, lockEnd); last {
			t.Fatalf("attempt %d after a correct password is the last one", i)
		}
	}

	if key("[2001:db8:0:1::1]:1", "admin") != key("[2001:db8:0:1:ffff::2]:1", "admin") {
		t.Fatal("addresses of one IPv6 /64 have different keys")
	}
	if key("[2001:db8:0:1::1]:1", "admin") == key("[2001:db8:0:2::1]:1", "admin") {
		t.Fatal("two IPv6 /64 share a key")
	}
}
