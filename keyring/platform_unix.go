//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package keyring

import (
	"errors"
	"io/fs"
	"syscall"
	"time"
)

// openNoFollow is the open(2) flag that makes the kernel refuse a final
// path component that is a symbolic link. On Unix it is the real flag; on
// other platforms (platform_other.go) it is 0 so the package still builds.
const openNoFollow = syscall.O_NOFOLLOW

// Audit-lock retry budget. flockExclusive tries the non-blocking lock up
// to auditLockAttempts times, auditLockDelay apart, so a stuck holder
// delays a completed operation by at most about one second instead of
// forever.
const (
	auditLockAttempts = 50
	auditLockDelay    = 20 * time.Millisecond
)

// platformSupported reports whether the keyring can keep its on-disk
// promises on this operating system. On the Unix systems named in the
// build constraint it can: directory and file modes are enforced by the
// kernel, and flock(2) serializes audit-log appends.
func platformSupported() error { return nil }

// ownedBy reports whether uid owns the file info describes. It answers
// false when the owner is unknown, so a caller fails closed.
func ownedBy(info fs.FileInfo, uid int) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int64(st.Uid) == int64(uid)
}

// flockTry takes the exclusive advisory lock on fd without blocking,
// returning syscall.EWOULDBLOCK when another holder has it. It is a seam
// so a test can force the contended path deterministically.
var flockTry = func(fd int) error { return syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB) }

// flockExclusive takes an exclusive advisory lock on fd. It retries the
// non-blocking lock a bounded number of times rather than blocking
// forever: the audit write runs after the operation already succeeded,
// so a holder that never releases must not hang a completed store. After
// the budget is spent it returns errAuditLockBusy and appendAudit drops
// the record, as the best-effort audit policy already allows.
func flockExclusive(fd int) error {
	for i := 0; i < auditLockAttempts; i++ {
		err := flockTry(fd)
		if err == nil {
			return nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			return err
		}
		time.Sleep(auditLockDelay)
	}
	return errAuditLockBusy
}

// flockUnlock releases the advisory lock on fd.
func flockUnlock(fd int) error { return syscall.Flock(fd, syscall.LOCK_UN) }
