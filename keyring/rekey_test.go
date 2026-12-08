package keyring_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Pantani/chainpq/keyring"
)

// TestRekeyChangesPassphrase proves Rekey re-seals the stored payload
// under a new KEK and leaves the old KEK unable to decrypt. It is the
// password-rotation flow: same stored secrets, new unlock credential.
func TestRekeyChangesPassphrase(t *testing.T) {
	t.Parallel()
	k := newKeyring(t)
	old := []byte("old-pw")
	fresh := []byte("new-pw")
	stored, err := k.Store("rot", defaultParams(), testMnemonic, "", old)
	if err != nil {
		t.Fatalf("Store: %v", err)
	}
	md, err := k.Rekey("rot", old, fresh)
	if err != nil {
		t.Fatalf("Rekey: %v", err)
	}
	if md.Fingerprint != stored.Fingerprint {
		t.Fatalf("Rekey changed fingerprint %q -> %q", stored.Fingerprint, md.Fingerprint)
	}
	if _, _, err := k.Load("rot", old); !errors.Is(err, keyring.ErrBadPassphrase) {
		t.Fatalf("Load with old KEK after Rekey err = %v, want ErrBadPassphrase", err)
	}
	w, _, err := k.Load("rot", fresh)
	if err != nil {
		t.Fatalf("Load with new KEK: %v", err)
	}
	t.Cleanup(w.Destroy)
	if w.Fingerprint() != stored.Fingerprint {
		t.Fatalf("Load after Rekey fingerprint %q, want %q", w.Fingerprint(), stored.Fingerprint)
	}
}

// TestRekeyWrongOldKEK proves the old KEK must match or Rekey refuses
// without touching the stored entry.
func TestRekeyWrongOldKEK(t *testing.T) {
	t.Parallel()
	k := newKeyring(t)
	right := []byte("right")
	if _, err := k.Store("rk", defaultParams(), testMnemonic, "", right); err != nil {
		t.Fatalf("Store: %v", err)
	}
	if _, err := k.Rekey("rk", []byte("wrong"), []byte("new")); !errors.Is(err, keyring.ErrBadPassphrase) {
		t.Fatalf("Rekey wrong KEK err = %v, want ErrBadPassphrase", err)
	}
	// Old entry still readable with the original KEK.
	w, _, err := k.Load("rk", right)
	if err != nil {
		t.Fatalf("Load after failed Rekey: %v", err)
	}
	w.Destroy()
}

// TestRekeyMissingEntry proves Rekey on an unknown name returns
// ErrNotFound and never writes a new file.
func TestRekeyMissingEntry(t *testing.T) {
	t.Parallel()
	k := newKeyring(t)
	if _, err := k.Rekey("ghost", []byte("a"), []byte("b")); !errors.Is(err, keyring.ErrNotFound) {
		t.Fatalf("Rekey missing err = %v, want ErrNotFound", err)
	}
	if _, err := os.Stat(filepath.Join(k.Dir, "ghost.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Rekey miss left a file behind: Stat err = %v", err)
	}
}

// TestRekeyInvalidName proves Rekey validates the entry name.
func TestRekeyInvalidName(t *testing.T) {
	t.Parallel()
	k := newKeyring(t)
	if _, err := k.Rekey("../evil", []byte("a"), []byte("b")); !errors.Is(err, keyring.ErrNameInvalid) {
		t.Fatalf("Rekey bad name err = %v, want ErrNameInvalid", err)
	}
}

// TestRekeySameKEK proves Rekey with kekOld == kekNew is a legal
// migration-only call: the stored payload is re-sealed under the
// current recipe without changing the passphrase.
func TestRekeySameKEK(t *testing.T) {
	t.Parallel()
	k := newKeyring(t)
	kek := []byte("same-pw")
	stored, err := k.Store("m", defaultParams(), testMnemonic, "", kek)
	if err != nil {
		t.Fatalf("Store: %v", err)
	}
	if _, err := k.Rekey("m", kek, kek); err != nil {
		t.Fatalf("Rekey same: %v", err)
	}
	w, md, err := k.Load("m", kek)
	if err != nil {
		t.Fatalf("Load after same-KEK Rekey: %v", err)
	}
	t.Cleanup(w.Destroy)
	if md.Fingerprint != stored.Fingerprint {
		t.Fatalf("Rekey same-KEK changed fingerprint")
	}
}

// TestRekeyRotatesOnDiskRecipe proves that after Rekey the entry file
// on disk reports version 2 and the Argon2id KDF, even when it was
// hand-crafted as a v1 file to begin with. This is the v1 -> v2
// migration gate.
func TestRekeyRotatesOnDiskRecipe(t *testing.T) {
	t.Parallel()
	k := newKeyring(t)
	kek := []byte("pw")
	writeV1Entry(t, k.Dir, "legacy", testMnemonic, "", kek)
	if _, err := k.Rekey("legacy", kek, kek); err != nil {
		t.Fatalf("Rekey legacy: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(k.Dir, "legacy.json"))
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	var wire struct {
		Version int `json:"version"`
		Sealed  struct {
			KDF struct {
				Algorithm string `json:"algorithm"`
			} `json:"kdf"`
			AEAD struct {
				Algorithm string `json:"algorithm"`
			} `json:"aead"`
		} `json:"sealed"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if wire.Version != keyring.Version {
		t.Fatalf("post-Rekey version = %d, want %d", wire.Version, keyring.Version)
	}
	if wire.Sealed.KDF.Algorithm != "argon2id" {
		t.Fatalf("post-Rekey KDF = %q, want argon2id", wire.Sealed.KDF.Algorithm)
	}
	if wire.Sealed.AEAD.Algorithm != "xchacha20-poly1305" {
		t.Fatalf("post-Rekey AEAD = %q, want xchacha20-poly1305", wire.Sealed.AEAD.Algorithm)
	}
}
