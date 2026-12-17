//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package keyring_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/Pantani/chainpq/keyring"
)

// TestReadRefusesSymlinkedEntry proves that an entry name backed by a
// symlink is refused, not followed. The symlinked file is a byte-perfect,
// correctly-named entry, so only the symlink refusal (O_NOFOLLOW / the
// os.Root escape guard) stands between Load and returning its wallet.
func TestReadRefusesSymlinkedEntry(t *testing.T) {
	t.Parallel()
	kek := []byte("pw")

	// A real, valid "victim" entry, written in a separate keyring and
	// copied to a file OUTSIDE the target keyring directory.
	src := newKeyring(t)
	if _, err := src.Store("victim", defaultParams(), testMnemonic, "", kek); err != nil {
		t.Fatalf("seed Store: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(src.Dir, "victim.json"))
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	outside := filepath.Join(t.TempDir(), "victim.json")
	if err := os.WriteFile(outside, raw, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	k := newKeyring(t)
	if err := os.Symlink(outside, filepath.Join(k.Dir, "victim.json")); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if _, err := k.Get("victim"); err == nil {
		t.Fatal("Get on symlinked entry: want error, got nil")
	}
	if _, _, err := k.Load("victim", kek); err == nil {
		t.Fatal("Load on symlinked entry: want error, got nil")
	}
}

// TestAuditRefusesSymlinkedLog proves a symlinked audit.log is not
// followed: the store still succeeds (audit is best-effort) and the file
// the symlink points at outside the keyring is left untouched.
func TestAuditRefusesSymlinkedLog(t *testing.T) {
	t.Parallel()
	k := newKeyring(t) // audit enabled by default
	outside := filepath.Join(t.TempDir(), "evil.log")
	const original = "original contents\n"
	if err := os.WriteFile(outside, []byte(original), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(k.Dir, keyring.AuditFileName)); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if _, err := k.Store("e", defaultParams(), testMnemonic, "", []byte("pw")); err != nil {
		t.Fatalf("Store should succeed even when the audit write is dropped: %v", err)
	}
	after, err := os.ReadFile(outside)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if string(after) != original {
		t.Fatalf("audit write followed the symlink and changed the outside file: %q", after)
	}
}

// TestStoreRefusesSymlinkTarget proves Store never publishes over a name
// already occupied by a symlink: it returns ErrExists and leaves the
// symlink exactly as it found it.
func TestStoreRefusesSymlinkTarget(t *testing.T) {
	t.Parallel()
	k := newKeyring(t)
	link := filepath.Join(k.Dir, "name.json")
	dangling := filepath.Join(t.TempDir(), "nonexistent-target")
	if err := os.Symlink(dangling, link); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	_, err := k.Store("name", defaultParams(), testMnemonic, "", []byte("pw"))
	if !errors.Is(err, keyring.ErrExists) {
		t.Fatalf("Store over a symlinked name: err = %v, want ErrExists", err)
	}
	fi, err := os.Lstat(link)
	if err != nil {
		t.Fatalf("Lstat: %v", err)
	}
	if fi.Mode()&os.ModeSymlink == 0 {
		t.Fatal("Store replaced the symlink with a regular file")
	}
	if target, _ := os.Readlink(link); target != dangling {
		t.Fatalf("symlink target changed to %q", target)
	}
}

// TestOpenRefusesSymlinkedDir proves Open refuses a keyring directory
// that is itself a symlink, rather than following it.
func TestOpenRefusesSymlinkedDir(t *testing.T) {
	t.Parallel()
	realDir := privateDir(t)
	link := filepath.Join(t.TempDir(), "kr-link")
	if err := os.Symlink(realDir, link); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if _, err := keyring.Open(link); !errors.Is(err, keyring.ErrInsecureDir) {
		t.Fatalf("Open on symlinked dir: err = %v, want ErrInsecureDir", err)
	}
	// A trailing slash must not slip the symlink past the check: Lstat
	// follows a directory symlink when the path ends in a separator.
	if _, err := keyring.Open(link + string(os.PathSeparator)); !errors.Is(err, keyring.ErrInsecureDir) {
		t.Fatalf("Open on symlinked dir with trailing slash: err = %v, want ErrInsecureDir", err)
	}
}

// TestReadRefusesInRootSymlinkedEntry proves an entry name that is a symlink
// to another file INSIDE the keyring directory is refused. os.Root confines
// but still follows an in-root symlink even under O_NOFOLLOW, so only the
// explicit leaf-symlink refusal stops Get/Load from reading the link's target.
func TestReadRefusesInRootSymlinkedEntry(t *testing.T) {
	t.Parallel()
	k := newKeyring(t)
	kek := []byte("pw")
	if _, err := k.Store("real", defaultParams(), testMnemonic, "", kek); err != nil {
		t.Fatalf("seed Store: %v", err)
	}
	if err := os.Symlink("real.json", filepath.Join(k.Dir, "victim.json")); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if _, err := k.Get("victim"); !errors.Is(err, keyring.ErrInsecureDir) {
		t.Fatalf("Get on in-root symlinked entry: err = %v, want ErrInsecureDir", err)
	}
	if _, _, err := k.Load("victim", kek); !errors.Is(err, keyring.ErrInsecureDir) {
		t.Fatalf("Load on in-root symlinked entry: err = %v, want ErrInsecureDir", err)
	}
}

// TestAuditRefusesInRootSymlinkedLog proves a symlinked audit.log pointing at
// another file inside the keyring is not followed: the store still succeeds
// (audit is best-effort) and the in-keyring entry the link targets is left
// byte-for-byte unchanged, rather than having an audit line appended to it.
func TestAuditRefusesInRootSymlinkedLog(t *testing.T) {
	t.Parallel()
	k := newKeyring(t) // audit enabled by default
	kek := []byte("pw")
	if _, err := k.Store("keep", defaultParams(), testMnemonic, "", kek); err != nil {
		t.Fatalf("seed Store: %v", err)
	}
	entryPath := filepath.Join(k.Dir, "keep.json")
	before, err := os.ReadFile(entryPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	// Seeding "keep" created a real audit.log; remove it so the symlink can
	// take its place.
	if err := os.Remove(filepath.Join(k.Dir, keyring.AuditFileName)); err != nil {
		t.Fatalf("remove audit.log: %v", err)
	}
	if err := os.Symlink("keep.json", filepath.Join(k.Dir, keyring.AuditFileName)); err != nil {
		t.Fatalf("Symlink: %v", err)
	}
	if _, err := k.Store("e", defaultParams(), testMnemonic, "", kek); err != nil {
		t.Fatalf("Store should succeed even when the audit write is dropped: %v", err)
	}
	after, err := os.ReadFile(entryPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !bytes.Equal(after, before) {
		t.Fatalf("audit write followed an in-root symlink and corrupted the entry")
	}
}

// TestFileCloseIsIdempotent proves Close may be called more than once and
// that a closed File fails closed (ErrNotOpen) instead of panicking.
func TestFileCloseIsIdempotent(t *testing.T) {
	t.Parallel()
	k := newKeyring(t)
	if err := k.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if err := k.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := k.Get("anything"); !errors.Is(err, keyring.ErrNotOpen) {
		t.Fatalf("Get after Close: err = %v, want ErrNotOpen", err)
	}
}

// TestAuditLockBusyDropsRecord proves a stuck audit-log holder cannot hang
// a completed Store: the write succeeds within the bounded retry window
// and the record is dropped (audit.log gains no line).
func TestAuditLockBusyDropsRecord(t *testing.T) {
	// Not parallel: it holds a file lock the keyring contends for.
	k := newKeyring(t)
	logPath := filepath.Join(k.Dir, keyring.AuditFileName)

	// An uncontended Store first. It pays the Argon2id + I/O cost — the
	// dominant, variable part of Store on a loaded runner — and leaves one
	// audit line. We measure it so the busy-lock assertion below is about the
	// bounded retry window alone, not about how fast this machine runs
	// Argon2id (an absolute ceiling here is the classic source of CI flakes).
	baseStart := time.Now()
	if _, err := k.Store("baseline", defaultParams(), testMnemonic, "", []byte("pw")); err != nil {
		t.Fatalf("baseline Store: %v", err)
	}
	baseline := time.Since(baseStart)
	before, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read audit.log after baseline: %v", err)
	}

	holder, err := os.OpenFile(logPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatalf("open audit.log: %v", err)
	}
	t.Cleanup(func() { _ = holder.Close() })
	if err := syscall.Flock(int(holder.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatalf("flock: %v", err)
	}
	skipIfFlockIneffective(t, logPath)

	start := time.Now()
	_, err = k.Store("e", defaultParams(), testMnemonic, "", []byte("pw"))
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Store should succeed even when the audit lock is busy: %v", err)
	}
	// The busy-lock Store pays the same Argon2id cost as the baseline plus, at
	// most, the bounded retry window (auditLockAttempts*auditLockDelay ≈ 1s). A
	// 3s margin over the baseline is far above that 1s yet still catches a
	// regression to an unbounded, blocking lock.
	if elapsed > baseline+3*time.Second {
		t.Fatalf("Store took %s with a busy audit lock vs %s uncontended; the ~1s bounded retry was exceeded", elapsed, baseline)
	}
	_ = syscall.Flock(int(holder.Fd()), syscall.LOCK_UN)

	after, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	// The busy-lock Store must have dropped its line: audit.log is unchanged
	// from the baseline.
	if !bytes.Equal(after, before) {
		t.Fatalf("an audit line was written despite the busy lock: before=%q after=%q", before, after)
	}
}

// skipIfFlockIneffective skips when a second open file description can
// still take LOCK_EX|LOCK_NB while the caller holds the lock — some
// filesystems do not honor flock, and there the keyring could not be
// blocked either, so the busy-lock behavior is untestable.
func skipIfFlockIneffective(t *testing.T, path string) {
	t.Helper()
	probe, err := os.OpenFile(path, os.O_RDWR, 0o600)
	if err != nil {
		t.Fatalf("probe open: %v", err)
	}
	defer probe.Close() //nolint:errcheck // probe handle.
	if err := syscall.Flock(int(probe.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err == nil {
		_ = syscall.Flock(int(probe.Fd()), syscall.LOCK_UN)
		t.Skip("flock is ineffective on this filesystem; cannot test the busy-lock path")
	}
}
