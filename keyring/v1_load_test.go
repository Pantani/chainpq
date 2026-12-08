package keyring_test

import (
	"errors"
	"testing"

	"github.com/Pantani/chainpq/keyring"
)

// TestLoadV1Fixture proves a phase-1 (PBKDF2+AES-GCM) entry file is
// still readable with the v2 build. This is the v1 -> v2 compatibility
// gate: entries sealed before the migration must continue to decrypt
// without an explicit upgrade step, so an operator can run `chainpq
// keyring upgrade` on their own schedule.
func TestLoadV1Fixture(t *testing.T) {
	t.Parallel()
	k := newKeyring(t)
	kek := []byte("legacy-pw")
	writeV1Entry(t, k.Dir, "legacy", testMnemonic, "p4ss", kek)
	w, md, err := k.Load("legacy", kek)
	if err != nil {
		t.Fatalf("Load v1 fixture: %v", err)
	}
	t.Cleanup(w.Destroy)
	if md.Name != "legacy" {
		t.Fatalf("Load v1 metadata name = %q, want %q", md.Name, "legacy")
	}
	if w.Fingerprint() != md.Fingerprint {
		t.Fatalf("Load v1 wallet fp = %q, metadata fp = %q", w.Fingerprint(), md.Fingerprint)
	}
}

// TestLoadV1FixtureWrongKEK proves a wrong KEK against a v1 fixture
// surfaces as ErrBadPassphrase, same contract as v2.
func TestLoadV1FixtureWrongKEK(t *testing.T) {
	t.Parallel()
	k := newKeyring(t)
	kek := []byte("right-pw")
	writeV1Entry(t, k.Dir, "legacy", testMnemonic, "", kek)
	_, _, err := k.Load("legacy", []byte("wrong-pw"))
	if !errors.Is(err, keyring.ErrBadPassphrase) {
		t.Fatalf("Load v1 wrong KEK err = %v, want ErrBadPassphrase", err)
	}
}
