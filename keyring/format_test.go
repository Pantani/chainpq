package keyring_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/keyring"
)

// placeFixture copies a committed fixture entry into a fresh keyring under
// name.json and returns the opened keyring.
func placeFixture(t *testing.T, fixture, name string) *keyring.File {
	t.Helper()
	raw, err := os.ReadFile(fixture)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	k := newKeyring(t)
	if err := os.WriteFile(filepath.Join(k.Dir, name+".json"), raw, 0o600); err != nil {
		t.Fatalf("place fixture: %v", err)
	}
	return k
}

// TestLegacyEntryStillLoads proves an entry written before versioning was
// added (no format_version / derivation keys) still opens, and reports
// FormatVersion 0 with an empty Derivation.
func TestLegacyEntryStillLoads(t *testing.T) {
	t.Parallel()
	k := placeFixture(t, "testdata/legacy-v0/entry.json", "legacy")
	w, md, err := k.Load("legacy", []byte("pw"))
	if err != nil {
		t.Fatalf("Load legacy entry: %v", err)
	}
	defer w.Destroy()
	if md.FormatVersion != 0 {
		t.Fatalf("legacy FormatVersion = %d, want 0", md.FormatVersion)
	}
	if md.Derivation != "" {
		t.Fatalf("legacy Derivation = %q, want empty", md.Derivation)
	}
}

// TestLegacyAADUnchanged pins the exact JSON a legacy (zero-version)
// Metadata marshals to, so the AAD of entries sealed before versioning
// is byte-for-byte unchanged and they keep decrypting.
func TestLegacyAADUnchanged(t *testing.T) {
	t.Parallel()
	md := keyring.Metadata{
		Name:        "legacy",
		Scheme:      derivation.MLDSA65,
		CoinType:    1,
		Fingerprint: "79bd455eba8a02f6d7609c0fc4dfa30f",
		CreatedAt:   time.Date(2026, 12, 17, 1, 33, 5, 0, time.UTC),
	}
	const want = `{"name":"legacy","scheme":"ML-DSA-65","coin_type":1,"account":0,` +
		`"index":0,"fingerprint":"79bd455eba8a02f6d7609c0fc4dfa30f",` +
		`"created_at":"2026-12-17T01:33:05Z"}`
	got, err := json.Marshal(md)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if string(got) != want {
		t.Fatalf("legacy AAD changed:\n got %s\nwant %s", got, want)
	}
}

// TestNewEntryCarriesVersion proves a freshly stored entry records the
// current format version and derivation, both on the returned Metadata
// and in the raw file.
func TestNewEntryCarriesVersion(t *testing.T) {
	t.Parallel()
	k := newKeyring(t)
	if _, err := k.Store("fresh", defaultParams(), testMnemonic, "", []byte("pw")); err != nil {
		t.Fatalf("Store: %v", err)
	}
	md, err := k.Get("fresh")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if md.FormatVersion != keyring.FormatVersion {
		t.Fatalf("FormatVersion = %d, want %d", md.FormatVersion, keyring.FormatVersion)
	}
	if md.Derivation != keyring.DerivationPQHDv010 {
		t.Fatalf("Derivation = %q, want %q", md.Derivation, keyring.DerivationPQHDv010)
	}
	raw, err := os.ReadFile(filepath.Join(k.Dir, "fresh.json"))
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	for _, key := range []string{`"format_version"`, `"derivation"`} {
		if !strings.Contains(string(raw), key) {
			t.Fatalf("raw entry missing %s:\n%s", key, raw)
		}
	}
}

// TestLoadRejectsNewerFormat proves an entry claiming a format version
// newer than this build is refused as ErrCorrupt, before the tag check.
func TestLoadRejectsNewerFormat(t *testing.T) {
	t.Parallel()
	k := newKeyring(t)
	if _, err := k.Store("f", defaultParams(), testMnemonic, "", []byte("pw")); err != nil {
		t.Fatalf("Store: %v", err)
	}
	path := filepath.Join(k.Dir, "f.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	tampered := strings.Replace(string(raw), `"format_version": 1`, `"format_version": 99`, 1)
	if tampered == string(raw) {
		t.Fatal("test setup: format_version not found in entry")
	}
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, _, err := k.Load("f", []byte("pw")); !errors.Is(err, keyring.ErrCorrupt) {
		t.Fatalf("Load newer format: err = %v, want ErrCorrupt", err)
	}
}

// TestTamperedVersionFailsTag proves flipping format_version within the
// accepted range still fails the AEAD tag, because the field is AAD-bound.
func TestTamperedVersionFailsTag(t *testing.T) {
	t.Parallel()
	k := newKeyring(t)
	if _, err := k.Store("f", defaultParams(), testMnemonic, "", []byte("pw")); err != nil {
		t.Fatalf("Store: %v", err)
	}
	path := filepath.Join(k.Dir, "f.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	// 0 is a valid (legacy) version, so checkEntryCompat accepts it; the
	// mismatch between the sealed AAD (version 1) and the parsed AAD
	// (version 0) must surface as a tag failure instead.
	tampered := strings.Replace(string(raw), `"format_version": 1`, `"format_version": 0`, 1)
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, _, err := k.Load("f", []byte("pw")); !errors.Is(err, keyring.ErrBadPassphrase) {
		t.Fatalf("Load tampered version: err = %v, want ErrBadPassphrase", err)
	}
}

// TestUnmarshalRejectsUnknownField proves an unknown key — at the top
// level or inside metadata — is refused as ErrCorrupt rather than
// silently ignored, so a future field cannot slip past today's build.
func TestUnmarshalRejectsUnknownField(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, old, new string
	}{
		{"top-level", "{\n  \"metadata\"", "{\n  \"bogus\": 1,\n  \"metadata\""},
		{"in-metadata", "\"metadata\": {\n    \"name\"", "\"metadata\": {\n    \"bogus\": 1,\n    \"name\""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			k := newKeyring(t)
			if _, err := k.Store("e", defaultParams(), testMnemonic, "", []byte("pw")); err != nil {
				t.Fatalf("Store: %v", err)
			}
			path := filepath.Join(k.Dir, "e.json")
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("ReadFile: %v", err)
			}
			tampered := strings.Replace(string(raw), tc.old, tc.new, 1)
			if tampered == string(raw) {
				t.Fatalf("test setup: anchor %q not found", tc.old)
			}
			if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
				t.Fatalf("WriteFile: %v", err)
			}
			if _, err := k.Get("e"); !errors.Is(err, keyring.ErrCorrupt) {
				t.Fatalf("Get with unknown field: err = %v, want ErrCorrupt", err)
			}
		})
	}
}

// TestUnmarshalRejectsTrailingValue proves a second JSON value after the
// entry is refused as ErrCorrupt.
func TestUnmarshalRejectsTrailingValue(t *testing.T) {
	t.Parallel()
	k := newKeyring(t)
	if _, err := k.Store("e", defaultParams(), testMnemonic, "", []byte("pw")); err != nil {
		t.Fatalf("Store: %v", err)
	}
	path := filepath.Join(k.Dir, "e.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	trailing := append(append([]byte{}, raw...), []byte("{\"x\":1}\n")...)
	if err := os.WriteFile(path, trailing, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := k.Get("e"); !errors.Is(err, keyring.ErrCorrupt) {
		t.Fatalf("Get with trailing value: err = %v, want ErrCorrupt", err)
	}
}
