package keyring_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Pantani/chainpq/keyring"
)

// skipIfRoot opts out of permission-trick tests when the test binary
// runs as root (euid 0). On a privileged account, the file-mode bits
// these tests flip (0o000 / 0o500) do not actually deny access, so the
// expected error never materialises and the test would misreport a
// successful call as a failure. CI runs unprivileged; local runs as
// root (containers, CAP_DAC_OVERRIDE) would otherwise fail here.
func skipIfRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("running as root/privileged: permission bits do not deny access")
	}
}

// TestOpenMkdirFails proves Open wraps os.MkdirAll's error when it
// cannot create the directory. A path whose parent is a regular file
// rather than a directory forces MkdirAll to ENOTDIR on Unix.
func TestOpenMkdirFails(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	blocker := filepath.Join(root, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := keyring.Open(filepath.Join(blocker, "nested")); err == nil {
		t.Fatal("Open on path through a file: want error, got nil")
	}
}

// TestStoreCreateTempFails proves writeTempFile reports an error when
// os.CreateTemp cannot write into the keyring directory. Stripping the
// write bit on the directory makes CreateTemp return EACCES. A root
// run would bypass that denial, so the test skips there.
func TestStoreCreateTempFails(t *testing.T) {
	// Not parallel: the test flips directory permissions.
	skipIfRoot(t)
	k := newKeyring(t)
	kek := []byte("pw")
	if _, err := k.Store("one", defaultParams(), testMnemonic, "", kek); err != nil {
		t.Fatalf("seed Store: %v", err)
	}
	if err := os.Chmod(k.Dir, 0o500); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(k.Dir, 0o700) })
	_, err := k.Store("two", defaultParams(), testMnemonic, "", kek)
	if err == nil {
		t.Fatal("Store with read-only dir: want error, got nil")
	}
}

// TestGetFileIsDirectory proves readEntry wraps the non-ENOENT error
// returned by os.ReadFile when the entry file is actually a directory.
func TestGetFileIsDirectory(t *testing.T) {
	t.Parallel()
	k := newKeyring(t)
	if err := os.Mkdir(filepath.Join(k.Dir, "faux.json"), 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	_, err := k.Get("faux")
	if err == nil {
		t.Fatal("Get on dir-entry: want error, got nil")
	}
}

// TestDeleteNonEmptyDir proves Delete wraps the non-ENOENT error from
// os.Remove when the entry path is actually a non-empty directory.
func TestDeleteNonEmptyDir(t *testing.T) {
	t.Parallel()
	k := newKeyring(t)
	dir := filepath.Join(k.Dir, "faux.json")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "child"), []byte("x"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := k.Delete("faux"); err == nil {
		t.Fatal("Delete on non-empty dir: want error, got nil")
	}
}

// TestListUnreadableDir proves List wraps the readdir error when the
// keyring directory has been rendered unreadable. Running as root
// would bypass the permission bit, so the test skips there.
func TestListUnreadableDir(t *testing.T) {
	// Not parallel: mutates directory permissions.
	skipIfRoot(t)
	k := newKeyring(t)
	if err := os.Chmod(k.Dir, 0o000); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(k.Dir, 0o700) })
	if _, err := k.List(); err == nil {
		t.Fatal("List on unreadable dir: want error, got nil")
	}
}

// TestOpenTightensDirPerms proves Open narrows an existing directory
// whose mode leaks group/other bits to 0700.
func TestOpenTightensDirPerms(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	if err := os.Chmod(root, 0o755); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	if _, err := keyring.Open(root); err != nil {
		t.Fatalf("Open: %v", err)
	}
	info, err := os.Stat(root)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Fatalf("Open left mode %#o, want 0700", perm)
	}
}

// TestOpenRejectsNonDirectory proves Open refuses a path that already
// exists but is a regular file: a loud error beats silently writing
// entry files next to an unrelated file.
func TestOpenRejectsNonDirectory(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	path := filepath.Join(root, "f")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := keyring.Open(path); err == nil {
		t.Fatal("Open on regular file: want error, got nil")
	}
}

// TestLoadRejectsTamperedMetadata proves swapping one metadata field
// on disk (here, the index) makes Load fail at the AEAD tag check with
// ErrBadPassphrase. Before the AAD binding, a change like this would
// have decrypted cleanly and loaded a wallet derived under the
// swapped parameters.
func TestLoadRejectsTamperedMetadata(t *testing.T) {
	t.Parallel()
	k := newKeyring(t)
	kek := []byte("pw")
	if _, err := k.Store("t", defaultParams(), testMnemonic, "", kek); err != nil {
		t.Fatalf("Store: %v", err)
	}
	path := filepath.Join(k.Dir, "t.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	// Flip the stored index from 0 to 1 so the AAD at Load time no
	// longer matches the AAD seal was invoked under.
	tampered := bytesReplace(raw, []byte(`"index": 0`), []byte(`"index": 1`))
	if err := os.WriteFile(path, tampered, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, _, err := k.Load("t", kek); err == nil {
		t.Fatal("Load after metadata tamper: want error, got nil")
	}
}

// bytesReplace replaces the first occurrence of oldPat with newPat in
// src. It is a tiny local wrapper so the tamper test reads in terms of
// the field it edits rather than slice math; naming the parameters
// oldPat / newPat avoids shadowing the "new" and "old" builtins.
func bytesReplace(src, oldPat, newPat []byte) []byte {
	out := make([]byte, 0, len(src))
	idx := indexOf(src, oldPat)
	if idx < 0 {
		return src
	}
	out = append(out, src[:idx]...)
	out = append(out, newPat...)
	out = append(out, src[idx+len(oldPat):]...)
	return out
}

// indexOf finds the first occurrence of pat in src, or -1 if absent.
// It is kept local so the tamper test stays independent of the
// bytes package.
func indexOf(src, pat []byte) int {
	outer := len(src) - len(pat)
	for i := 0; i <= outer; i++ {
		match := true
		for j := range pat {
			if src[i+j] != pat[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}
