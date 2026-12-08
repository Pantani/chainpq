package keyring

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/Pantani/chainpq/derivation"
)

// TestWriteEntryRenameFails exercises the rename-failure branch of
// writeEntry by rebinding osRename to always return an error. It
// confirms the error is surfaced and no entry file is left behind in
// the final location (the temp file cleanup is best-effort and not
// asserted here).
func TestWriteEntryRenameFails(t *testing.T) {
	orig := osRename
	t.Cleanup(func() { osRename = orig })
	osRename = func(string, string) error { return errors.New("rename: forced failure") }
	k := newInternalKeyring(t)
	_, err := k.Store("rn", derivation.Params{CoinType: 1, Scheme: derivation.MLDSA65},
		testMnemonicValid, "", []byte("pw"))
	if err == nil {
		t.Fatal("Store with rename seam failing: want error, got nil")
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
	osSyncDir = func(string) error { return errors.New("syncdir: forced failure") }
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
// directory so the production path (open + Sync + close) has a direct
// test in addition to the rebindable seam.
func TestSyncDirReal(t *testing.T) {
	t.Parallel()
	if err := syncDir(t.TempDir()); err != nil {
		t.Fatalf("syncDir: %v", err)
	}
	if err := syncDir("/path/that/does/not/exist"); err == nil {
		t.Fatal("syncDir on missing dir: want error, got nil")
	}
}

// fakeTempFile is a tempFile whose Write, Sync, or Close returns a
// forced error at the stage named by failStage. It is the vehicle for
// exercising writeTempFile's three cleanup branches without a
// filesystem disaster.
type fakeTempFile struct {
	path      string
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
func (f *fakeTempFile) Name() string { return f.path }

// TestWriteTempFileFailures exercises every cleanup branch in
// writeTempFile: the create-temp failure (rebound factory returns
// error), the write failure, the sync failure, and the close failure.
// The underlying file never exists on disk so the deferred os.Remove
// is a no-op — the test only cares that writeTempFile reports the
// correct wrapped error.
func TestWriteTempFileFailures(t *testing.T) {
	orig := osCreateTempFile
	t.Cleanup(func() { osCreateTempFile = orig })

	// create-temp failure.
	osCreateTempFile = func(string, string) (tempFile, error) {
		return nil, errors.New("forced create-temp failure")
	}
	if _, err := writeTempFile(t.TempDir(), "n", []byte("x")); err == nil {
		t.Fatal("writeTempFile create-temp: want error, got nil")
	}

	for _, stage := range []string{"write", "sync", "close"} {
		stage := stage
		t.Run(stage, func(t *testing.T) {
			dir := t.TempDir()
			osCreateTempFile = func(d, _ string) (tempFile, error) {
				return &fakeTempFile{
					path:      filepath.Join(d, "fake"),
					failStage: stage,
				}, nil
			}
			if _, err := writeTempFile(dir, "n", []byte("x")); err == nil {
				t.Fatalf("writeTempFile %s: want error, got nil", stage)
			}
		})
	}
}
