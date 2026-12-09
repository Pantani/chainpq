package keyring_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Pantani/chainpq/keyring"
)

// skipIfPermsIneffective opts out of a permission-trick test when the
// current process can access `dir` despite mode `mask`. Euid 0 is the
// usual culprit, but a non-root process with CAP_DAC_OVERRIDE (Linux
// containers with elevated caps, some unit-test runners) also bypasses
// the bits. Rather than guessing from the uid, the helper flips `dir`
// to `mask`, attempts a probe operation that mode `mask` ordinarily
// denies, restores the original mode, and skips the test if the probe
// succeeded. CI runs unprivileged, so these tests still execute there.
func skipIfPermsIneffective(t *testing.T, dir string, mask os.FileMode, probe func(dir string) error) {
	t.Helper()
	orig, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("Stat %s: %v", dir, err)
	}
	if err := os.Chmod(dir, mask); err != nil {
		t.Fatalf("Chmod probe: %v", err)
	}
	probeErr := probe(dir)
	// Restore before assertion so t.Skip does not leave an unreadable
	// directory behind for t.TempDir's cleanup to trip over.
	if err := os.Chmod(dir, orig.Mode().Perm()); err != nil {
		t.Fatalf("Chmod restore: %v", err)
	}
	if probeErr == nil {
		t.Skipf("permission bits ineffective here: %s at mode %#o still allowed the probe operation", dir, mask)
	}
}

// TestOpenMkdirFails proves Open wraps os.MkdirAll's error when it
// cannot create the directory. A path whose parent is a regular file
// rather than a directory forces MkdirAll to ENOTDIR on Unix.
func TestOpenMkdirFails(t *testing.T) {
	t.Parallel()
	root := privateDir(t)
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
// or CAP_DAC_OVERRIDE run would bypass that denial; the probe skip
// catches both.
func TestStoreCreateTempFails(t *testing.T) {
	// Not parallel: the test flips directory permissions.
	k := newKeyring(t)
	kek := []byte("pw")
	if _, err := k.Store("one", defaultParams(), testMnemonic, "", kek); err != nil {
		t.Fatalf("seed Store: %v", err)
	}
	// Runtime probe: if a 0500 directory still accepts a tempfile
	// create, the permission bits are ineffective here (root or
	// CAP_DAC_OVERRIDE) and the assertion below would misreport a
	// successful call as a failure.
	skipIfPermsIneffective(t, k.Dir, 0o500, func(dir string) error {
		f, err := os.CreateTemp(dir, ".probe.*")
		if err != nil {
			return err
		}
		_ = f.Close()
		_ = os.Remove(f.Name())
		return nil
	})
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
// keyring directory has been rendered unreadable. A privileged
// runner would bypass the permission bit; the probe skip catches
// root and CAP_DAC_OVERRIDE alike.
func TestListUnreadableDir(t *testing.T) {
	// Not parallel: mutates directory permissions.
	k := newKeyring(t)
	skipIfPermsIneffective(t, k.Dir, 0o000, func(dir string) error {
		_, err := os.ReadDir(dir)
		return err
	})
	if err := os.Chmod(k.Dir, 0o000); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(k.Dir, 0o700) })
	if _, err := k.List(); err == nil {
		t.Fatal("List on unreadable dir: want error, got nil")
	}
}

// TestOpenRefusesPermissiveDir proves Open refuses an existing
// directory whose mode grants group/other access, with ErrInsecureDir,
// and leaves that mode exactly as it found it: Open must not chmod a
// directory it did not create.
func TestOpenRefusesPermissiveDir(t *testing.T) {
	t.Parallel()
	for _, mode := range []os.FileMode{0o755, 0o750, 0o701} {
		root := privateDir(t)
		if err := os.Chmod(root, mode); err != nil {
			t.Fatalf("Chmod: %v", err)
		}
		if _, err := keyring.Open(root); !errors.Is(err, keyring.ErrInsecureDir) {
			t.Fatalf("Open on mode %#o: err = %v, want ErrInsecureDir", mode, err)
		}
		info, err := os.Stat(root)
		if err != nil {
			t.Fatalf("Stat: %v", err)
		}
		if perm := info.Mode().Perm(); perm != mode {
			t.Fatalf("Open changed mode %#o to %#o; it must not chmod", mode, perm)
		}
	}
}

// TestOpenAcceptsOwnerOnlyDir proves a pre-existing 0700 directory, and
// one Open creates itself, are both accepted.
func TestOpenAcceptsOwnerOnlyDir(t *testing.T) {
	t.Parallel()
	root := privateDir(t)
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	if _, err := keyring.Open(root); err != nil {
		t.Fatalf("Open on 0700 dir: %v", err)
	}
	fresh := filepath.Join(root, "new", "nested")
	if _, err := keyring.Open(fresh); err != nil {
		t.Fatalf("Open creating dir: %v", err)
	}
	info, err := os.Stat(fresh)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o700 {
		t.Fatalf("Open created dir with mode %#o, want 0700", perm)
	}
}

// TestOpenRejectsNonDirectory proves Open refuses a path that already
// exists but is a regular file: a loud error beats silently writing
// entry files next to an unrelated file.
func TestOpenRejectsNonDirectory(t *testing.T) {
	t.Parallel()
	root := privateDir(t)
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
