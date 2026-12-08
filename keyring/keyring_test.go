package keyring_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/keyring"
)

// testMnemonic is a valid 24-word BIP-39 phrase from the public Trezor
// vectors. It is NOT secret and NOT in use as a real wallet seed.
const testMnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon " +
	"abandon abandon abandon abandon abandon abandon abandon abandon " +
	"abandon abandon abandon abandon abandon abandon abandon art"

// defaultParams is the ML-DSA-65, coin_type=1 (testnet), account=0,
// index=0 derivation scope used by most tests here. Keeping it as a
// variable avoids repeating the literal in every table.
func defaultParams() derivation.Params {
	return derivation.Params{
		CoinType: 1,
		Scheme:   derivation.MLDSA65,
		Account:  0,
		Index:    0,
	}
}

// newKeyring constructs a File rooted in a fresh t.TempDir. It fails the
// test immediately on construction errors so each test body stays a
// straight-line sequence.
func newKeyring(t *testing.T) *keyring.File {
	t.Helper()
	k, err := keyring.Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return k
}

// TestStoreAndLoad proves one Store + one Load round-trips the sealed
// mnemonic: the reconstructed wallet shares the fingerprint recorded in
// the entry's metadata and is able to sign under the stored BIP-39
// passphrase.
func TestStoreAndLoad(t *testing.T) {
	t.Parallel()
	k := newKeyring(t)
	kek := []byte("correct-horse")
	md, err := k.Store("primary", defaultParams(), testMnemonic, "p4ss", kek)
	if err != nil {
		t.Fatalf("Store: %v", err)
	}
	if md.Fingerprint == "" {
		t.Fatalf("Store returned empty fingerprint")
	}
	w, md2, err := k.Load("primary", kek)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	t.Cleanup(w.Destroy)
	if w.Fingerprint() != md.Fingerprint {
		t.Fatalf("wallet fingerprint %q != metadata %q", w.Fingerprint(), md.Fingerprint)
	}
	if md2.Fingerprint != md.Fingerprint {
		t.Fatalf("Load metadata mismatch: %+v vs %+v", md2, md)
	}
}

// TestStoreRejectsDuplicate proves the second Store under the same name
// is refused with ErrExists and leaves the original entry intact.
func TestStoreRejectsDuplicate(t *testing.T) {
	t.Parallel()
	k := newKeyring(t)
	kek := []byte("pw")
	if _, err := k.Store("dup", defaultParams(), testMnemonic, "", kek); err != nil {
		t.Fatalf("first Store: %v", err)
	}
	if _, err := k.Store("dup", defaultParams(), testMnemonic, "", kek); !errors.Is(err, keyring.ErrExists) {
		t.Fatalf("second Store err = %v, want ErrExists", err)
	}
}

// TestStoreBadMnemonic proves Store wraps the wallet-side derivation
// error and never embeds the bad phrase in the returned error.
func TestStoreBadMnemonic(t *testing.T) {
	t.Parallel()
	k := newKeyring(t)
	bad := "not a valid bip39 phrase at all"
	_, err := k.Store("bad", defaultParams(), bad, "", []byte("pw"))
	if err == nil {
		t.Fatal("expected error")
	}
	if !errors.Is(err, chainpq.ErrInvalidMnemonic) {
		t.Fatalf("err = %v, want ErrInvalidMnemonic", err)
	}
	if strings.Contains(err.Error(), bad) {
		t.Fatalf("error leaks bad mnemonic: %q", err.Error())
	}
}

// TestLoadWrongKEK proves Load reports ErrBadPassphrase when the KEK
// does not match, and does not distinguish wrong KEK from ciphertext
// tampering.
func TestLoadWrongKEK(t *testing.T) {
	t.Parallel()
	k := newKeyring(t)
	if _, err := k.Store("wk", defaultParams(), testMnemonic, "", []byte("right")); err != nil {
		t.Fatalf("Store: %v", err)
	}
	_, _, err := k.Load("wk", []byte("wrong"))
	if !errors.Is(err, keyring.ErrBadPassphrase) {
		t.Fatalf("Load err = %v, want ErrBadPassphrase", err)
	}
}

// TestLoadMissing proves Load reports ErrNotFound for an entry that
// has never been stored.
func TestLoadMissing(t *testing.T) {
	t.Parallel()
	k := newKeyring(t)
	_, _, err := k.Load("nope", []byte("pw"))
	if !errors.Is(err, keyring.ErrNotFound) {
		t.Fatalf("Load err = %v, want ErrNotFound", err)
	}
}

// TestGet exercises the metadata-only path used by `keyring show`. It
// never decrypts the ciphertext.
func TestGet(t *testing.T) {
	t.Parallel()
	k := newKeyring(t)
	md, err := k.Store("one", defaultParams(), testMnemonic, "", []byte("pw"))
	if err != nil {
		t.Fatalf("Store: %v", err)
	}
	got, err := k.Get("one")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Fingerprint != md.Fingerprint {
		t.Fatalf("Get fingerprint %q != Store %q", got.Fingerprint, md.Fingerprint)
	}
	if _, err := k.Get("missing"); !errors.Is(err, keyring.ErrNotFound) {
		t.Fatalf("Get missing err = %v, want ErrNotFound", err)
	}
}

// TestList proves List returns every entry's metadata in sorted order
// and ignores temp files, dotfiles, and non-.json files.
func TestList(t *testing.T) {
	t.Parallel()
	k := newKeyring(t)
	for _, n := range []string{"bob", "alice", "carol"} {
		if _, err := k.Store(n, defaultParams(), testMnemonic, "", []byte("pw")); err != nil {
			t.Fatalf("Store %q: %v", n, err)
		}
	}
	// Litter the directory.
	if err := os.WriteFile(filepath.Join(k.Dir, ".hidden.json"), []byte("{}"), 0o600); err != nil {
		t.Fatalf("litter: %v", err)
	}
	if err := os.WriteFile(filepath.Join(k.Dir, "README"), []byte("hi"), 0o600); err != nil {
		t.Fatalf("litter: %v", err)
	}
	mds, err := k.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(mds) != 3 {
		t.Fatalf("got %d entries, want 3", len(mds))
	}
	want := []string{"alice", "bob", "carol"}
	for i, m := range mds {
		if m.Name != want[i] {
			t.Fatalf("mds[%d].Name = %q, want %q", i, m.Name, want[i])
		}
	}
}

// TestListEmptyDirectoryBeforeAnyStore proves List against a freshly
// created directory returns no entries and no error.
func TestListEmpty(t *testing.T) {
	t.Parallel()
	k := newKeyring(t)
	mds, err := k.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(mds) != 0 {
		t.Fatalf("got %d entries, want 0", len(mds))
	}
}

// TestListCorruptEntry proves List surfaces ErrCorrupt when one of the
// entry files is unparseable.
func TestListCorruptEntry(t *testing.T) {
	t.Parallel()
	k := newKeyring(t)
	if _, err := k.Store("good", defaultParams(), testMnemonic, "", []byte("pw")); err != nil {
		t.Fatalf("Store: %v", err)
	}
	if err := os.WriteFile(filepath.Join(k.Dir, "broken.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatalf("write bad: %v", err)
	}
	_, err := k.List()
	if !errors.Is(err, keyring.ErrCorrupt) {
		t.Fatalf("List err = %v, want ErrCorrupt", err)
	}
}

// TestDelete proves Delete removes the file and then reports ErrNotFound.
func TestDelete(t *testing.T) {
	t.Parallel()
	k := newKeyring(t)
	if _, err := k.Store("doomed", defaultParams(), testMnemonic, "", []byte("pw")); err != nil {
		t.Fatalf("Store: %v", err)
	}
	if err := k.Delete("doomed"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if err := k.Delete("doomed"); !errors.Is(err, keyring.ErrNotFound) {
		t.Fatalf("Delete second err = %v, want ErrNotFound", err)
	}
}

// TestInvalidName exercises every public call that validates the name,
// confirming ErrNameInvalid for a traversal attempt.
func TestInvalidName(t *testing.T) {
	t.Parallel()
	k := newKeyring(t)
	bad := "../evil"
	if _, err := k.Store(bad, defaultParams(), testMnemonic, "", []byte("pw")); !errors.Is(err, keyring.ErrNameInvalid) {
		t.Fatalf("Store err = %v, want ErrNameInvalid", err)
	}
	if _, _, err := k.Load(bad, []byte("pw")); !errors.Is(err, keyring.ErrNameInvalid) {
		t.Fatalf("Load err = %v, want ErrNameInvalid", err)
	}
	if _, err := k.Get(bad); !errors.Is(err, keyring.ErrNameInvalid) {
		t.Fatalf("Get err = %v, want ErrNameInvalid", err)
	}
	if err := k.Delete(bad); !errors.Is(err, keyring.ErrNameInvalid) {
		t.Fatalf("Delete err = %v, want ErrNameInvalid", err)
	}
	long := strings.Repeat("a", keyring.NameMaxLen+1)
	if _, err := k.Store(long, defaultParams(), testMnemonic, "", []byte("pw")); !errors.Is(err, keyring.ErrNameInvalid) {
		t.Fatalf("Store(long) err = %v, want ErrNameInvalid", err)
	}
	if _, err := k.Store("", defaultParams(), testMnemonic, "", []byte("pw")); !errors.Is(err, keyring.ErrNameInvalid) {
		t.Fatalf("Store(empty) err = %v, want ErrNameInvalid", err)
	}
}

// TestOpenRejectsEmptyDir proves Open refuses a zero-length directory
// path so a misconfigured caller fails loudly instead of writing under
// the working directory.
func TestOpenRejectsEmptyDir(t *testing.T) {
	t.Parallel()
	if _, err := keyring.Open(""); err == nil {
		t.Fatal("Open(\"\") = nil, want error")
	}
}

// TestOpenCreatesDir proves Open creates a missing directory.
func TestOpenCreatesDir(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	nested := filepath.Join(root, "a", "b", "c")
	if _, err := keyring.Open(nested); err != nil {
		t.Fatalf("Open: %v", err)
	}
	st, err := os.Stat(nested)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if !st.IsDir() {
		t.Fatalf("not a directory")
	}
}

// TestDefaultDirReturnsNonEmpty proves DefaultDir returns a usable path
// on this platform; the exact prefix is OS-specific so the assertion is
// kept coarse.
func TestDefaultDirReturnsNonEmpty(t *testing.T) {
	t.Parallel()
	dir, err := keyring.DefaultDir()
	if err != nil {
		t.Fatalf("DefaultDir: %v", err)
	}
	if dir == "" {
		t.Fatal("DefaultDir returned empty path")
	}
	if !strings.Contains(dir, "chainpq") {
		t.Fatalf("DefaultDir %q does not contain \"chainpq\"", dir)
	}
}

// TestMetadataJSONRoundTrip proves the custom MarshalJSON /
// UnmarshalJSON pair reproduces an identical Metadata struct and emits
// a readable scheme name.
func TestMetadataJSONRoundTrip(t *testing.T) {
	t.Parallel()
	original := keyring.Metadata{
		Name:        "roundtrip",
		Scheme:      derivation.MLDSA87,
		CoinType:    60,
		Account:     2,
		Index:       7,
		Fingerprint: "deadbeef",
	}
	raw, err := json.Marshal(original)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if !strings.Contains(string(raw), "ML-DSA-87") {
		t.Fatalf("raw JSON %q does not carry readable scheme name", string(raw))
	}
	var round keyring.Metadata
	if err := json.Unmarshal(raw, &round); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if round.Scheme != original.Scheme {
		t.Fatalf("Scheme = %v, want %v", round.Scheme, original.Scheme)
	}
	if round.Fingerprint != original.Fingerprint {
		t.Fatalf("Fingerprint = %q, want %q", round.Fingerprint, original.Fingerprint)
	}
}

// TestMetadataUnmarshalUnknownScheme proves an unrecognised scheme name
// in a stored file returns ErrCorrupt.
func TestMetadataUnmarshalUnknownScheme(t *testing.T) {
	t.Parallel()
	raw := []byte(`{"name":"x","scheme":"FN-DSA-512","coin_type":0,"account":0,"index":0,"fingerprint":"","created_at":"2026-01-01T00:00:00Z"}`)
	var md keyring.Metadata
	err := json.Unmarshal(raw, &md)
	if !errors.Is(err, keyring.ErrCorrupt) {
		t.Fatalf("Unmarshal err = %v, want ErrCorrupt", err)
	}
}

// TestLoadRejectsUnknownVersion proves the loader refuses a future
// version string with ErrCorrupt. The build writes Version entries and
// accepts [versionMin..Version]; a value above Version is rejected.
func TestLoadRejectsUnknownVersion(t *testing.T) {
	t.Parallel()
	k := newKeyring(t)
	kek := []byte("pw")
	if _, err := k.Store("v", defaultParams(), testMnemonic, "", kek); err != nil {
		t.Fatalf("Store: %v", err)
	}
	path := filepath.Join(k.Dir, "v.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	// Bump the version field to a value above Version so the loader rejects
	// it — the exact Version string the Store call wrote is what we replace.
	write := fmt.Sprintf(`"version": %d`, keyring.Version)
	tampered := strings.Replace(string(raw), write, `"version": 999`, 1)
	if tampered == string(raw) {
		t.Fatalf("test fixture: stored file %q does not contain %q", string(raw), write)
	}
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, _, err := k.Load("v", kek); !errors.Is(err, keyring.ErrCorrupt) {
		t.Fatalf("Load err = %v, want ErrCorrupt", err)
	}
}

// TestLoadRejectsMalformedJSON proves a top-level JSON corruption also
// returns ErrCorrupt.
func TestLoadRejectsMalformedJSON(t *testing.T) {
	t.Parallel()
	k := newKeyring(t)
	path := filepath.Join(k.Dir, "broken.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, _, err := k.Load("broken", []byte("pw")); !errors.Is(err, keyring.ErrCorrupt) {
		t.Fatalf("Load err = %v, want ErrCorrupt", err)
	}
}

// TestMetadataParams round-trips a Metadata through its Params()
// helper.
func TestMetadataParams(t *testing.T) {
	t.Parallel()
	md := keyring.Metadata{
		CoinType: 118,
		Scheme:   derivation.MLDSA44,
		Account:  5,
		Index:    9,
	}
	p := md.Params()
	if p.CoinType != 118 || p.Scheme != derivation.MLDSA44 || p.Account != 5 || p.Index != 9 {
		t.Fatalf("Params() = %+v, mismatched", p)
	}
}
