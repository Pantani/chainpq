//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package keyring

import "syscall"

// platformSupported reports whether the keyring can keep its on-disk
// promises on this operating system. On the Unix systems named in the
// build constraint it can: directory and file modes are enforced by the
// kernel, and flock(2) serializes audit-log appends.
func platformSupported() error { return nil }

// flockExclusive takes an exclusive advisory lock on fd, blocking until
// it is granted.
func flockExclusive(fd int) error { return syscall.Flock(fd, syscall.LOCK_EX) }

// flockUnlock releases the advisory lock on fd.
func flockUnlock(fd int) error { return syscall.Flock(fd, syscall.LOCK_UN) }
