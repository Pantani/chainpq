package keyring

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Pantani/chainpq/derivation"
)

// TestLoadRejectsForeignDerivation proves an entry whose derivation
// identifier this build does not implement is refused with
// ErrDerivationMismatch before Argon2id runs. The entry is sealed under
// the AAD of its own (foreign-derivation) metadata, so its AEAD tag is
// valid: only the derivation check stands between Load and the KDF.
func TestLoadRejectsForeignDerivation(t *testing.T) {
	k := newInternalKeyring(t)
	md := Metadata{
		Name:          "foreign",
		Scheme:        derivation.MLDSA65,
		CoinType:      1,
		Fingerprint:   "deadbeefdeadbeefdeadbeefdeadbeef",
		CreatedAt:     time.Now().UTC().Truncate(time.Second),
		FormatVersion: FormatVersion,
		Derivation:    "pqhd-v9.9.9",
	}
	aad, err := canonicalMetadata(md)
	if err != nil {
		t.Fatalf("canonicalMetadata: %v", err)
	}
	blob, err := seal([]byte(`{"mnemonic":"m","passphrase":""}`), []byte("pw"), aad)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	data, err := marshalEntry(entryFile{Metadata: md, Sealed: blob})
	if err != nil {
		t.Fatalf("marshalEntry: %v", err)
	}
	if err := os.WriteFile(filepath.Join(k.Dir, "foreign.json"), data, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	start := time.Now()
	_, _, err = k.Load("foreign", []byte("pw"))
	elapsed := time.Since(start)
	if !errors.Is(err, ErrDerivationMismatch) {
		t.Fatalf("Load err = %v, want ErrDerivationMismatch", err)
	}
	// Argon2id at 64 MiB takes far longer than this; a fast return proves
	// the derivation check fired before the KDF.
	if elapsed > 50*time.Millisecond {
		t.Fatalf("Load took %s; Argon2id appears to have run before the derivation check", elapsed)
	}
}
