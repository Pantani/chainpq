package signature

import (
	"crypto/mldsa"
	"testing"
)

// TestXiLenMatchesBackend asserts the chainpq xi-seed invariant (xiLen == 32)
// agrees with the crypto/mldsa seed size NewFromSeed feeds to the backend. The
// length check is expressed in chainpq's own terms (xiLen), but it must stay
// numerically equal to mldsa.PrivateKeySize; if a future toolchain changed the
// backend seed size, this test would fail rather than let NewFromSeed accept or
// reject seeds the backend no longer agrees with.
func TestXiLenMatchesBackend(t *testing.T) {
	t.Parallel()
	if xiLen != 32 {
		t.Errorf("xiLen = %d, want 32 (PQHD registry output_bytes)", xiLen)
	}
	if xiLen != mldsa.PrivateKeySize {
		t.Errorf("xiLen = %d, want mldsa.PrivateKeySize = %d", xiLen, mldsa.PrivateKeySize)
	}
}
