package signature_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/signature"
)

// mldsa65ExpandedSKSize is the FIPS 204 ML-DSA-65 *expanded* secret-key size in
// bytes. The NIST ACVP sigGen known-answer vectors carry the private key in
// exactly this expanded form, never as the 32-byte generation seed.
const mldsa65ExpandedSKSize = 4032

// TestSigGenKATBlocked documents — and guards the premise of — why chainpq pins
// the NIST ACVP ML-DSA *sigVer* known-answer vectors (see acvp_sigver_test.go)
// but NOT the *sigGen* vectors.
//
// The blocker is NOT determinism: Go's crypto/mldsa does expose a deterministic
// signing path, and chainpq could drive it. The blocker is key import: the ACVP
// sigGen cases provide the signer's private key only as the ~4032-byte EXPANDED
// secret key, while crypto/mldsa (and therefore signature.NewFromSeed) imports a
// key ONLY from its 32-byte generation seed. There is no standard-library API to
// load an expanded ML-DSA secret key, so no ACVP sigGen key can be reconstructed
// to reproduce its known answer. See docs/COMPATIBILITY.md ("NIST ACVP sigGen
// stays unpinned") and docs/ROADMAP.md (N7).
//
// UNBLOCKED 2026-12-15, not yet implemented: this holds for the original
// ML-DSA-sigGen-FIPS204 set only. NIST's ML-DSA-sigGen-FIPS204-tr1 set carries
// the 32-byte seed in every case; pinning it replaces this test (ROADMAP N7).
//
// What would unblock it: ACVP-format vectors that carry the 32-byte seed, or a
// crypto/mldsa API that imports an expanded secret key. This test is the
// greppable marker for that follow-up; it skips the KAT itself but first locks
// the wrapper contract the blocker rests on. These are WRAPPER-CONTRACT checks,
// not a backend-capability probe: NewFromSeed enforces the 32-byte length before
// it ever reaches crypto/mldsa (signer.go), so if the backend later gained an
// expanded-key import API this test would NOT notice — unblocking still needs a
// separate backend check or seed-carrying vectors.
func TestSigGenKATBlocked(t *testing.T) {
	// Contract 1: the chainpq import path accepts the 32-byte seed, and it works.
	seed := bytes.Repeat([]byte{0x2a}, 32)
	if _, err := signature.NewFromSeed(derivation.MLDSA65, seed); err != nil {
		t.Fatalf("NewFromSeed with a 32-byte seed must succeed, got: %v", err)
	}

	// Contract 2: an expanded-secret-key-sized buffer (the form ACVP sigGen ships)
	// is rejected by NewFromSeed's length check as a wrong-length seed — so the
	// chainpq wrapper exposes no way to load a sigGen key, whatever the backend
	// can or cannot import.
	expandedSK := bytes.Repeat([]byte{0x2a}, mldsa65ExpandedSKSize)
	_, err := signature.NewFromSeed(derivation.MLDSA65, expandedSK)
	if !errors.Is(err, chainpq.ErrInvalidSeedLength) {
		t.Fatalf("an expanded ML-DSA-65 secret key (%d bytes) must be rejected by "+
			"NewFromSeed as a wrong-length seed (chainpq.ErrInvalidSeedLength); got: %v",
			mldsa65ExpandedSKSize, err)
	}

	t.Skip("NIST ACVP ML-DSA sigGen KAT is not pinned yet: the original set carries " +
		"only the expanded private key, which crypto/mldsa cannot import; the " +
		"seed-carrying tr1 set is the follow-up. sigVer is pinned (acvp_sigver_test.go); see docs/COMPATIBILITY.md and ROADMAP N7.")
}
