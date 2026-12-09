package keyring

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Pantani/chainpq/derivation"
)

// testMnemonicValid is a valid 24-word BIP-39 phrase from the public
// Trezor vectors. Repeated here (rather than sharing with keyring_test.go)
// so this internal file stays independent of the external test package.
const testMnemonicValid = "abandon abandon abandon abandon abandon abandon abandon abandon " +
	"abandon abandon abandon abandon abandon abandon abandon abandon " +
	"abandon abandon abandon abandon abandon abandon abandon art"

// TestLoadBadPayloadJSON exercises unsealAndRestore's inner
// json.Unmarshal error branch by sealing non-JSON bytes under a known
// KEK and writing the resulting entry to disk.
func TestLoadBadPayloadJSON(t *testing.T) {
	t.Parallel()
	kek := []byte("pw")
	md := Metadata{Name: "x", Scheme: derivation.MLDSA65}
	aad, err := canonicalMetadata(md)
	if err != nil {
		t.Fatalf("canonicalMetadata: %v", err)
	}
	blob, err := seal([]byte("not json"), kek, aad)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	k := newInternalKeyring(t)
	writeHandcraftedEntry(t, k.Dir, "x", blob)
	_, _, err = k.Load("x", kek)
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("Load err = %v, want ErrCorrupt", err)
	}
}

// TestLoadBadMnemonicInPayload exercises unsealAndRestore's
// wallet.Restore error branch by sealing a valid JSON payload whose
// mnemonic is not a BIP-39 phrase.
func TestLoadBadMnemonicInPayload(t *testing.T) {
	t.Parallel()
	kek := []byte("pw")
	md := Metadata{Name: "y", Scheme: derivation.MLDSA65}
	aad, err := canonicalMetadata(md)
	if err != nil {
		t.Fatalf("canonicalMetadata: %v", err)
	}
	pt, _ := json.Marshal(sealedPayload{Mnemonic: "nope", Passphrase: ""})
	blob, err := seal(pt, kek, aad)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	k := newInternalKeyring(t)
	writeHandcraftedEntry(t, k.Dir, "y", blob)
	_, _, err = k.Load("y", kek)
	if err == nil || errors.Is(err, ErrCorrupt) || errors.Is(err, ErrBadPassphrase) {
		t.Fatalf("Load err = %v, want a wallet-restore error", err)
	}
}

// TestEntryNameFromInvalidChar proves entryNameFrom rejects a name
// whose stem fails validateName. The file is left in place; List must
// silently skip it.
func TestEntryNameFromInvalidChar(t *testing.T) {
	t.Parallel()
	k := newInternalKeyring(t)
	if err := os.WriteFile(filepath.Join(k.Dir, "a..b.json"), []byte("{}"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	mds, err := k.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	for _, m := range mds {
		if m.Name == "a..b" {
			t.Fatalf("List surfaced invalid-name entry: %q", m.Name)
		}
	}
}

// TestMetadataUnmarshalBadOuterJSON exercises the first branch of
// UnmarshalJSON (the outer json.Unmarshal into metadataWire).
func TestMetadataUnmarshalBadOuterJSON(t *testing.T) {
	t.Parallel()
	var md Metadata
	if err := md.UnmarshalJSON([]byte("[")); err == nil {
		t.Fatal("UnmarshalJSON bad outer: want error")
	}
}

// newInternalKeyring opens a File rooted in a fresh t.TempDir for
// tests inside the keyring package.
func newInternalKeyring(t *testing.T) *File {
	t.Helper()
	k, err := Open(privateDir(t))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return k
}

// writeHandcraftedEntry assembles an entryFile around a pre-sealed
// blob and writes it to disk under name.json. It is the test-only
// moral equivalent of Store without the deriveMetadata step.
func writeHandcraftedEntry(t *testing.T, dir, name string, blob sealedBlob) {
	t.Helper()
	e := entryFile{
		Metadata: Metadata{Name: name, Scheme: derivation.MLDSA65},
		Sealed:   blob,
	}
	data, err := marshalEntry(e)
	if err != nil {
		t.Fatalf("marshalEntry: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, name+".json"), data, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
}

// privateDir returns a fresh temporary directory narrowed to mode 0700.
// testing.TB.TempDir creates its directories with the process umask
// applied to 0777 (typically 0755), which keyring.Open refuses.
func privateDir(tb testing.TB) string {
	tb.Helper()
	dir := tb.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		tb.Fatalf("Chmod: %v", err)
	}
	return dir
}
