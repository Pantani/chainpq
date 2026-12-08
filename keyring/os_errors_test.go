package keyring_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Pantani/chainpq/keyring"
)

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
// write bit on the directory makes CreateTemp return EACCES.
func TestStoreCreateTempFails(t *testing.T) {
	// Not parallel: the test flips directory permissions.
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
// would bypass the permission bit; CI runs unprivileged.
func TestListUnreadableDir(t *testing.T) {
	// Not parallel: mutates directory permissions.
	k := newKeyring(t)
	if err := os.Chmod(k.Dir, 0o000); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(k.Dir, 0o700) })
	if _, err := k.List(); err == nil {
		t.Fatal("List on unreadable dir: want error, got nil")
	}
}
