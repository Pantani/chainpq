package sui_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// pinnedDir is the adapter's Sui vector directory, named after the pinned
// upstream release. pinnedFileCount is its one vector file.
const (
	pinnedDir       = "testdata/sui-mainnet-v1.85.3"
	pinnedFileCount = 1
	pinProvenance   = "PROVENANCE.json"
)

var (
	errPinDigest   = errors.New("pinned file digest differs from its PROVENANCE record")
	errPinUnlisted = errors.New("file is not listed in PROVENANCE")
	errPinMissing  = errors.New("PROVENANCE lists a file that is not present")
	errPinRecord   = errors.New("PROVENANCE record is unusable")
)

type pinRecord struct {
	Files map[string]struct {
		SHA256 string `json:"sha256"`
	} `json:"files"`
}

// verifyPinnedDir checks dir against its PROVENANCE.json in both directions:
// every file present (other than the record) must be listed with a matching
// SHA-256, and every listed file must be present.
func verifyPinnedDir(dir string) error {
	rec, err := loadPinRecord(dir)
	if err != nil {
		return err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("%w: %v", errPinRecord, err)
	}
	present := make(map[string]bool, len(entries))
	for _, e := range entries {
		if e.Name() == pinProvenance {
			continue
		}
		want, ok := rec.Files[e.Name()]
		if !ok {
			return fmt.Errorf("%w: %s", errPinUnlisted, e.Name())
		}
		if err := verifyFileDigest(filepath.Join(dir, e.Name()), want.SHA256); err != nil {
			return err
		}
		present[e.Name()] = true
	}
	for name := range rec.Files {
		if !present[name] {
			return fmt.Errorf("%w: %s", errPinMissing, name)
		}
	}
	return nil
}

func loadPinRecord(dir string) (pinRecord, error) {
	var rec pinRecord
	raw, err := os.ReadFile(filepath.Join(dir, pinProvenance))
	if err != nil {
		return rec, fmt.Errorf("%w: %v", errPinRecord, err)
	}
	if err := json.Unmarshal(raw, &rec); err != nil {
		return rec, fmt.Errorf("%w: %v", errPinRecord, err)
	}
	if len(rec.Files) == 0 {
		return rec, fmt.Errorf("%w: no files listed", errPinRecord)
	}
	return rec, nil
}

func verifyFileDigest(path, want string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("%w: %v", errPinRecord, err)
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != want {
		return fmt.Errorf("%w: %s: got %s, record has %q", errPinDigest, filepath.Base(path), got, want)
	}
	return nil
}

func copyPinnedDir(t *testing.T) string {
	t.Helper()
	dst := t.TempDir()
	entries, err := os.ReadDir(pinnedDir)
	if err != nil {
		t.Fatalf("read %s: %v", pinnedDir, err)
	}
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(pinnedDir, e.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		if err := os.WriteFile(filepath.Join(dst, e.Name()), raw, 0o600); err != nil {
			t.Fatalf("write %s: %v", e.Name(), err)
		}
	}
	return dst
}

func flipOneByte(t *testing.T, path string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	raw[len(raw)/2] ^= 0x01
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// TestPinnedFileDigests enforces the pin record: every file in the pinned
// directory hashes to its PROVENANCE entry, nothing is unlisted, nothing listed
// is missing. The pin moves as a unit (see CLAUDE.md).
func TestPinnedFileDigests(t *testing.T) {
	if err := verifyPinnedDir(pinnedDir); err != nil {
		t.Fatalf("pin record does not match %s: %v", pinnedDir, err)
	}
	rec, err := loadPinRecord(pinnedDir)
	if err != nil {
		t.Fatalf("load record: %v", err)
	}
	if got := len(rec.Files); got != pinnedFileCount {
		t.Fatalf("record lists %d files, want %d", got, pinnedFileCount)
	}
}

// TestPinnedFileDigestsDetectTampering proves the check has teeth on scratch
// copies: a one-byte change, a missing file, an extra file, and a broken record
// each fail for the right reason.
func TestPinnedFileDigestsDetectTampering(t *testing.T) {
	rec, err := loadPinRecord(pinnedDir)
	if err != nil {
		t.Fatalf("load record: %v", err)
	}
	for name := range rec.Files {
		t.Run("one-byte-change/"+name, func(t *testing.T) {
			dir := copyPinnedDir(t)
			if err := verifyPinnedDir(dir); err != nil {
				t.Fatalf("untouched copy must pass: %v", err)
			}
			flipOneByte(t, filepath.Join(dir, name))
			if err := verifyPinnedDir(dir); !errors.Is(err, errPinDigest) {
				t.Fatalf("err = %v, want errPinDigest", err)
			}
		})
		t.Run("missing-file/"+name, func(t *testing.T) {
			dir := copyPinnedDir(t)
			if err := os.Remove(filepath.Join(dir, name)); err != nil {
				t.Fatalf("remove: %v", err)
			}
			if err := verifyPinnedDir(dir); !errors.Is(err, errPinMissing) {
				t.Fatalf("err = %v, want errPinMissing", err)
			}
		})
	}
	t.Run("unlisted-file", func(t *testing.T) {
		dir := copyPinnedDir(t)
		if err := os.WriteFile(filepath.Join(dir, "extra.json"), []byte("{}"), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if err := verifyPinnedDir(dir); !errors.Is(err, errPinUnlisted) {
			t.Fatalf("err = %v, want errPinUnlisted", err)
		}
	})
	t.Run("unreadable-record", func(t *testing.T) {
		dir := copyPinnedDir(t)
		if err := os.WriteFile(filepath.Join(dir, pinProvenance), []byte("{"), 0o600); err != nil {
			t.Fatalf("write: %v", err)
		}
		if err := verifyPinnedDir(dir); !errors.Is(err, errPinRecord) {
			t.Fatalf("err = %v, want errPinRecord", err)
		}
	})
}
