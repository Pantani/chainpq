package pqhdv010

import (
	"bytes"
	"errors"
	"testing"

	"github.com/Pantani/chainpq/derivation"
)

// This file pins two BIP-32 contracts the vector and fuzz tests leave implicit:
// the exact seed-length window, and that a successful hardened-path walk never
// disturbs the caller-owned master node. Both are white-box (package pqhdv010).

// TestNewMasterSeedLengthWindow pins the inclusive [16, 64]-byte (128..512-bit)
// BIP-32 seed window at both boundaries: a seed of exactly the minimum or
// maximum length must be accepted, and one byte under or over must be rejected
// with errInvalidSeedLen. The fuzz corpus feeds boundary-length seeds but
// tolerates any error, so only this test proves the boundary seeds SUCCEED —
// catching an off-by-one that would quietly reject a spec-valid seed.
func TestNewMasterSeedLengthWindow(t *testing.T) {
	t.Parallel()
	for _, n := range []int{minSeedBytes, maxSeedBytes} {
		master, err := newMaster(bytes.Repeat([]byte{0x24}, n))
		if err != nil {
			t.Fatalf("newMaster(%d-byte seed) = %v, want success", n, err)
		}
		master.zero()
	}
	for _, n := range []int{minSeedBytes - 1, maxSeedBytes + 1} {
		if _, err := newMaster(bytes.Repeat([]byte{0x24}, n)); !errors.Is(err, errInvalidSeedLen) {
			t.Fatalf("newMaster(%d-byte seed) err = %v, want errInvalidSeedLen", n, err)
		}
	}
}

// TestDeriveHardenedPathLeavesMasterIntact pins the caller contract documented
// on deriveHardenedPath: "master is left for the caller to zero". After a
// successful walk the master scalar must be unchanged and non-zero, so a caller
// that keeps deriving other paths from the same master is not silently handed a
// wiped key. This also guards the `node != master` success-branch guard against
// a negation that would zero the master mid-walk.
func TestDeriveHardenedPathLeavesMasterIntact(t *testing.T) {
	t.Parallel()
	master := testMaster(t)
	defer master.zero()

	before := master.key.Bytes()
	params := derivation.Params{Scheme: derivation.MLDSA65, CoinType: 60, Account: 1, Index: 7}
	leaf, err := deriveHardenedPath(master, params)
	if err != nil {
		t.Fatalf("deriveHardenedPath: %v", err)
	}
	defer leaf.zero()

	after := master.key.Bytes()
	if !bytes.Equal(before[:], after[:]) {
		t.Fatal("deriveHardenedPath must not mutate the caller-owned master scalar")
	}
	if master.key.IsZero() {
		t.Fatal("deriveHardenedPath must not zero the caller-owned master")
	}
}
