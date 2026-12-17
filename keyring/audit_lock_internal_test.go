//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package keyring

import (
	"errors"
	"syscall"
	"testing"
)

// TestFlockExclusiveSurfacesNonBlockingError proves flockExclusive returns
// a non-EWOULDBLOCK error immediately, without retrying.
func TestFlockExclusiveSurfacesNonBlockingError(t *testing.T) {
	orig := flockTry
	t.Cleanup(func() { flockTry = orig })
	sentinel := errors.New("forced flock failure")
	calls := 0
	flockTry = func(int) error { calls++; return sentinel }
	if err := flockExclusive(0); !errors.Is(err, sentinel) {
		t.Fatalf("flockExclusive err = %v, want the forced error", err)
	}
	if calls != 1 {
		t.Fatalf("flockExclusive retried a non-EWOULDBLOCK error %d times", calls)
	}
}

// TestFlockExclusiveGivesUpWhenBusy proves flockExclusive stops retrying
// after the budget and reports errAuditLockBusy when the lock stays
// contended.
func TestFlockExclusiveGivesUpWhenBusy(t *testing.T) {
	orig := flockTry
	t.Cleanup(func() { flockTry = orig })
	calls := 0
	flockTry = func(int) error { calls++; return syscall.EWOULDBLOCK }
	if err := flockExclusive(0); !errors.Is(err, errAuditLockBusy) {
		t.Fatalf("flockExclusive err = %v, want errAuditLockBusy", err)
	}
	if calls != auditLockAttempts {
		t.Fatalf("flockExclusive made %d attempts, want %d", calls, auditLockAttempts)
	}
}
