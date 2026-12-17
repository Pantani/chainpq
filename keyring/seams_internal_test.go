package keyring

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/Pantani/chainpq/derivation"
)

// TestWriteEntryLinkFails exercises the generic failure branch of
// publish by rebinding osLink to always return an error. It confirms
// the error is surfaced (and is not mistaken for ErrExists), that no
// entry is left under the final name, and that the tempfile is removed.
func TestWriteEntryLinkFails(t *testing.T) {
	orig := osLink
	t.Cleanup(func() { osLink = orig })
	osLink = func(*os.Root, string, string) error { return errors.New("link: forced failure") }
	k := newInternalKeyring(t)
	_, err := k.Store("rn", derivation.Params{CoinType: 1, Scheme: derivation.MLDSA65},
		testMnemonicValid, "", []byte("pw"))
	if err == nil {
		t.Fatal("Store with link seam failing: want error, got nil")
	}
	if errors.Is(err, ErrExists) {
		t.Fatalf("Store err = %v, must not be ErrExists for a generic link failure", err)
	}
	assertDirHasOnlyAudit(t, k.Dir)
}

// TestWriteEntryLinkExists drives the branch that closes the
// check-then-publish race: the early Stat saw no entry, but by the time
// the tempfile is linked the name is taken. The seam stands in for the
// competing writer by reporting EEXIST exactly as link(2) does. Store
// must report ErrExists and leave no tempfile behind.
func TestWriteEntryLinkExists(t *testing.T) {
	orig := osLink
	t.Cleanup(func() { osLink = orig })
	osLink = func(_ *os.Root, oldname, newname string) error {
		return &os.LinkError{Op: "link", Old: oldname, New: newname, Err: syscall.EEXIST}
	}
	k := newInternalKeyring(t)
	_, err := k.Store("race", derivation.Params{CoinType: 1, Scheme: derivation.MLDSA65},
		testMnemonicValid, "", []byte("pw"))
	if !errors.Is(err, ErrExists) {
		t.Fatalf("Store err = %v, want ErrExists when the name is taken at publish time", err)
	}
	assertDirHasOnlyAudit(t, k.Dir)
}

// TestOpenUnsupportedPlatform drives the refusal Open issues on an
// operating system where the keyring cannot keep its permission and
// locking guarantees, by rebinding the platform seam (the real
// non-Unix implementation is excluded from this build). Open must
// return ErrUnsupportedPlatform and must not create the directory.
func TestOpenUnsupportedPlatform(t *testing.T) {
	orig := checkPlatform
	t.Cleanup(func() { checkPlatform = orig })
	checkPlatform = func() error { return ErrUnsupportedPlatform }

	dir := filepath.Join(privateDir(t), "kr")
	if _, err := Open(dir); !errors.Is(err, ErrUnsupportedPlatform) {
		t.Fatalf("Open err = %v, want ErrUnsupportedPlatform", err)
	}
	if _, err := os.Stat(dir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Open created the directory before refusing (stat err = %v)", err)
	}
}

// assertDirHasOnlyAudit fails if dir holds anything besides the audit
// log: no published entry and no leftover tempfile.
func assertDirHasOnlyAudit(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range entries {
		if e.Name() != AuditFileName {
			t.Fatalf("unexpected file left in keyring dir: %q", e.Name())
		}
	}
}

// TestWriteEntrySyncDirFails exercises the fsync-dir branch of
// writeEntry by rebinding osSyncDir to always return an error. A
// successful rename followed by a failing dir sync must surface the
// failure with ErrPublishedNotDurable and leave the entry visible on
// disk — the file already exists under its final name by the time
// the dir fsync runs.
func TestWriteEntrySyncDirFails(t *testing.T) {
	orig := osSyncDir
	t.Cleanup(func() { osSyncDir = orig })
	osSyncDir = func(*os.Root) error { return errors.New("syncdir: forced failure") }
	k := newInternalKeyring(t)
	_, err := k.Store("sd", derivation.Params{CoinType: 1, Scheme: derivation.MLDSA65},
		testMnemonicValid, "", []byte("pw"))
	if err == nil {
		t.Fatal("Store with syncDir seam failing: want error, got nil")
	}
	if !errors.Is(err, ErrPublishedNotDurable) {
		t.Fatalf("Store err = %v, want ErrPublishedNotDurable in chain", err)
	}
	// The entry file itself must already exist under its final name:
	// the dir-sync failure is a durability problem, not a publication
	// one. A subsequent Get should find the metadata.
	if _, err := k.Get("sd"); err != nil {
		t.Fatalf("Get after published-but-not-durable Store: %v", err)
	}
}

// TestSyncDirReal exercises the real syncDir helper against a fresh
// directory handle so the production path (open "." + Sync + close) has a
// direct test in addition to the rebindable seam. A closed root drives
// the open-"." failure branch.
func TestSyncDirReal(t *testing.T) {
	t.Parallel()
	root, err := os.OpenRoot(privateDir(t))
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	if err := syncDir(root); err != nil {
		t.Fatalf("syncDir: %v", err)
	}
	_ = root.Close()
	if err := syncDir(root); err == nil {
		t.Fatal("syncDir on closed root: want error, got nil")
	}
}

// fakeTempFile is a tempFile whose Write, Sync, or Close returns a
// forced error at the stage named by failStage. It is the vehicle for
// exercising writeTempFile's three cleanup branches without a
// filesystem disaster.
type fakeTempFile struct {
	failStage string // "write", "sync", or "close"
}

func (f *fakeTempFile) Write(p []byte) (int, error) {
	if f.failStage == "write" {
		return 0, errors.New("forced write failure")
	}
	return len(p), nil
}
func (f *fakeTempFile) Sync() error {
	if f.failStage == "sync" {
		return errors.New("forced sync failure")
	}
	return nil
}
func (f *fakeTempFile) Close() error {
	if f.failStage == "close" {
		return errors.New("forced close failure")
	}
	return nil
}

// TestWriteTempFileFailures exercises every cleanup branch in
// writeTempFile: the create-temp failure (rebound factory returns
// error), the write failure, the sync failure, and the close failure.
// The fake never creates a real file, so the deferred root.Remove is a
// no-op — the test only cares that writeTempFile reports the correct
// wrapped error.
func TestWriteTempFileFailures(t *testing.T) {
	orig := osCreateTempFile
	t.Cleanup(func() { osCreateTempFile = orig })
	k := newInternalKeyring(t)

	// create-temp failure.
	osCreateTempFile = func(*os.Root, string) (tempFile, error) {
		return nil, errors.New("forced create-temp failure")
	}
	if _, err := k.writeTempFile("n", []byte("x")); err == nil {
		t.Fatal("writeTempFile create-temp: want error, got nil")
	}

	for _, stage := range []string{"write", "sync", "close"} {
		stage := stage
		t.Run(stage, func(t *testing.T) {
			osCreateTempFile = func(*os.Root, string) (tempFile, error) {
				return &fakeTempFile{failStage: stage}, nil
			}
			if _, err := k.writeTempFile("n", []byte("x")); err == nil {
				t.Fatalf("writeTempFile %s: want error, got nil", stage)
			}
		})
	}
}
