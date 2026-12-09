package pqhdv010_test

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

// pinnedDir is the pinned PQHD v0.1.0 vector directory, relative to this
// package (the same location vectors_test.go loads from). pinnedFileCount is
// the three official vector files plus the three registry extracts.
const (
	pinnedDir       = "../../testdata/pqhd-v0.1.0"
	pinnedFileCount = 6
)

// pinProvenanceName is the pin record that sits beside the pinned files.
const pinProvenanceName = "PROVENANCE.json"

// Failure classes of verifyPinnedDir, distinct so each negative test proves the
// check failed for the reason it was meant to.
var (
	errPinDigest   = errors.New("pinned file digest differs from its PROVENANCE record")
	errPinUnlisted = errors.New("file is not listed in PROVENANCE")
	errPinMissing  = errors.New("PROVENANCE lists a file that is not present")
	errPinRecord   = errors.New("PROVENANCE record is unusable")
)

// pinRecord is the part of PROVENANCE.json the digest check consumes.
type pinRecord struct {
	Files map[string]struct {
		SHA256 string `json:"sha256"`
	} `json:"files"`
}

// verifyPinnedDir checks dir against its PROVENANCE.json in both directions:
// every file present (other than the record itself) must be listed with a
// matching SHA-256, and every listed file must be present.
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
		if e.Name() == pinProvenanceName {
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
	return verifyAllListedPresent(rec, present)
}

func verifyAllListedPresent(rec pinRecord, present map[string]bool) error {
	for name := range rec.Files {
		if !present[name] {
			return fmt.Errorf("%w: %s", errPinMissing, name)
		}
	}
	return nil
}

func loadPinRecord(dir string) (pinRecord, error) {
	var rec pinRecord
	raw, err := os.ReadFile(filepath.Join(dir, pinProvenanceName))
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

// copyPinnedDir copies the pinned directory into a scratch directory so the
// negative tests can tamper with a copy; the repository files are never written.
func copyPinnedDir(t *testing.T) string {
	t.Helper()
	const src = pinnedDir
	dst := t.TempDir()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatalf("read %s: %v", src, err)
	}
	for _, e := range entries {
		raw, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		if err := os.WriteFile(filepath.Join(dst, e.Name()), raw, 0o600); err != nil {
			t.Fatalf("write %s: %v", e.Name(), err)
		}
	}
	return dst
}

// flipOneByte XORs a single bit of one byte in the middle of path.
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
// is missing. A failure here means a vector or the record moved without the
// other; they move only together (see CLAUDE.md, "the pin moves as a unit").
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

// TestPinnedFileDigestsDetectTampering proves the check has teeth, on scratch
// copies of the pinned directory: a one-byte change in any single file, an
// extra file, a removed file, and a broken record each fail for the right
// reason.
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
		for _, body := range []string{"{", "{}"} {
			if err := os.WriteFile(filepath.Join(dir, pinProvenanceName), []byte(body), 0o600); err != nil {
				t.Fatalf("write: %v", err)
			}
			if err := verifyPinnedDir(dir); !errors.Is(err, errPinRecord) {
				t.Fatalf("record %q: err = %v, want errPinRecord", body, err)
			}
		}
		if err := verifyPinnedDir(filepath.Join(dir, "absent")); !errors.Is(err, errPinRecord) {
			t.Fatalf("absent dir: err = %v, want errPinRecord", err)
		}
	})
}

// TestRegistryExtractsCarryPinnedCommit ties the registry extracts to the pin:
// each registry-<index>.json must name the same commit as PROVENANCE.json, so
// the commit cannot move in one place only.
func TestRegistryExtractsCarryPinnedCommit(t *testing.T) {
	var pin struct {
		PinnedCommit string `json:"pinned_commit"`
	}
	readJSON(t, filepath.Join(pinnedDir, pinProvenanceName), &pin)
	if len(pin.PinnedCommit) != 40 {
		t.Fatalf("pinned_commit = %q, want a 40-hex commit", pin.PinnedCommit)
	}
	for _, sv := range schemeVectors {
		var reg struct {
			SourceCommit string `json:"source_commit"`
			Entry        struct {
				Index int    `json:"index"`
				Name  string `json:"name"`
			} `json:"entry"`
		}
		readJSON(t, filepath.Join(pinnedDir, fmt.Sprintf("registry-%d.json", sv.index)), &reg)
		if reg.SourceCommit != pin.PinnedCommit {
			t.Errorf("registry-%d.json source_commit = %s, want pinned %s", sv.index, reg.SourceCommit, pin.PinnedCommit)
		}
		if reg.Entry.Index != sv.index || reg.Entry.Name != sv.name {
			t.Errorf("registry-%d.json entry = %d %q, want %d %q", sv.index, reg.Entry.Index, reg.Entry.Name, sv.index, sv.name)
		}
	}
}

func readJSON(t *testing.T, path string, into any) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
}
