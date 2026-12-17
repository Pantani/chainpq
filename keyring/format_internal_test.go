package keyring

import (
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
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
	// Count KDF invocations through the seam rather than timing Load: this
	// keyring has audit enabled, so the rejection path writes and fsyncs an
	// audit record before returning, whose duration a wall-clock ceiling
	// cannot bound reliably on a loaded runner.
	var kdfCalls atomic.Int64
	origKDF := argon2IDKey
	t.Cleanup(func() { argon2IDKey = origKDF })
	argon2IDKey = func(password, salt []byte, tCost, memKiB uint32, threads uint8, keyLen uint32) []byte {
		kdfCalls.Add(1)
		return origKDF(password, salt, tCost, memKiB, threads, keyLen)
	}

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

	// Reset after the setup seal above (which also runs the KDF) so the count
	// reflects the Load path alone.
	kdfCalls.Store(0)
	_, _, err = k.Load("foreign", []byte("pw"))
	if !errors.Is(err, ErrDerivationMismatch) {
		t.Fatalf("Load err = %v, want ErrDerivationMismatch", err)
	}
	// The derivation check must fire before the KDF: Load never ran Argon2id.
	if n := kdfCalls.Load(); n != 0 {
		t.Fatalf("Argon2id ran %d time(s) before the derivation check; want 0", n)
	}
}
