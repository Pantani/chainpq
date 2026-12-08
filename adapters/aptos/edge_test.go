package aptos_test

import (
	"bytes"
	"crypto/sha3"
	"errors"
	"testing"

	"github.com/Pantani/chainpq/adapters/aptos"
	"github.com/Pantani/chainpq/multisig"
)

// This file covers adapter-level error branches and idempotency invariants that
// the table and fuzz suites do not reach: structural rejection of a hand-crafted
// or nil assembled signature forwarded to VerifyOperationMultisig, the assembly
// errors for a duplicate or wrong-length part, and byte-exact descriptor
// re-encoding.

// TestVerifyOperationMultisigNilSignature confirms the adapter forwards a nil
// assembled signature to the core verifier, which rejects it structurally rather
// than panicking. (The nil-key guard fires first only when mpk is nil.)
func TestVerifyOperationMultisigNilSignature(t *testing.T) {
	xis := loadXis(t)
	mpk, err := aptos.NewMultisig(2, memberPubKeys(t, xis, 3))
	if err != nil {
		t.Fatalf("NewMultisig: %v", err)
	}
	if err := aptos.VerifyOperationMultisig(mpk, baseOp(), nil); !errors.Is(err, multisig.ErrInvalidSignature) {
		t.Fatalf("VerifyOperationMultisig(nil sig) = %v, want ErrInvalidSignature", err)
	}
}

// TestVerifyOperationMultisigOutOfRangeSigner builds a canonical signature whose
// sole signer index (99) exceeds the member count, then forwards it: the adapter
// must surface the core structural guard, not index out of bounds.
func TestVerifyOperationMultisigOutOfRangeSigner(t *testing.T) {
	xis := loadXis(t)
	mpk, err := aptos.NewMultisig(2, memberPubKeys(t, xis, 3))
	if err != nil {
		t.Fatalf("NewMultisig: %v", err)
	}
	// version=1, count=1, signer index=99, sig length=1, one signature byte.
	blob := []byte{0x01, 0, 0, 0, 1, 0, 0, 0, 99, 0, 0, 0, 1, 0x00}
	sig, err := multisig.ParseSignature(blob)
	if err != nil {
		t.Fatalf("ParseSignature(crafted) = %v", err)
	}
	if err := aptos.VerifyOperationMultisig(mpk, baseOp(), sig); !errors.Is(err, multisig.ErrInvalidSignature) {
		t.Fatalf("VerifyOperationMultisig(out-of-range signer) = %v, want ErrInvalidSignature", err)
	}
}

// TestAssembleMultisigDuplicateAndBadLength covers the two assembly errors the
// existing suite does not: the same member offered twice, and a real member with
// a wrong-length signature.
func TestAssembleMultisigDuplicateAndBadLength(t *testing.T) {
	xis := loadXis(t)
	pubs := memberPubKeys(t, xis, 3)
	mpk, err := aptos.NewMultisig(2, pubs)
	if err != nil {
		t.Fatalf("NewMultisig: %v", err)
	}
	p0, err := aptos.SignOperationMember(keyFromXi(t, xis[0]), baseOp())
	if err != nil {
		t.Fatalf("SignOperationMember: %v", err)
	}

	t.Run("duplicate member", func(t *testing.T) {
		if _, err := aptos.AssembleMultisig(mpk, []multisig.PartialSignature{p0, p0}); !errors.Is(err, multisig.ErrDuplicateMember) {
			t.Fatalf("AssembleMultisig(dup) = %v, want ErrDuplicateMember", err)
		}
	})
	t.Run("wrong signature length", func(t *testing.T) {
		bad := multisig.PartialSignature{PublicKey: pubs[1], Signature: make([]byte, 10)}
		if _, err := aptos.AssembleMultisig(mpk, []multisig.PartialSignature{bad}); !errors.Is(err, multisig.ErrInvalidSignature) {
			t.Fatalf("AssembleMultisig(bad len) = %v, want ErrInvalidSignature", err)
		}
	})
}

// TestMultisigAddressDomainSeparation pins the invariant that MultisigAddress
// actually incorporates the chainpq-specific domain prefix. If the prefix were
// ever dropped, the address would equal SHA3-256 of the raw descriptor; this
// test fails in that case. The prefix exists so the prototype address can
// never collide with a hash someone else happens to take over the same bytes.
func TestMultisigAddressDomainSeparation(t *testing.T) {
	xis := loadXis(t)
	mpk, err := aptos.NewMultisig(2, memberPubKeys(t, xis, 3))
	if err != nil {
		t.Fatalf("NewMultisig: %v", err)
	}
	addr, err := aptos.MultisigAddress(mpk)
	if err != nil {
		t.Fatalf("MultisigAddress: %v", err)
	}
	// Bare SHA3-256 of the descriptor — what the address would degenerate into
	// if the domain prefix were ever dropped.
	bare := sha3.Sum256(mpk.Bytes())
	if bytes.Equal(addr[:], bare[:]) {
		t.Fatal("MultisigAddress equals bare SHA3-256(descriptor); domain prefix missing")
	}
}

// TestMultisigDescriptorReencodeIdempotent pins the idempotency invariant: the
// canonical descriptor re-encodes byte-for-byte after a ParsePubKey round-trip,
// and the derived address is stable, so an address hashed from mpk.Bytes() never
// drifts.
func TestMultisigDescriptorReencodeIdempotent(t *testing.T) {
	xis := loadXis(t)
	mpk, err := aptos.NewMultisig(2, memberPubKeys(t, xis, 3))
	if err != nil {
		t.Fatalf("NewMultisig: %v", err)
	}
	desc := mpk.Bytes()
	parsed, err := multisig.ParsePubKey(desc)
	if err != nil {
		t.Fatalf("ParsePubKey: %v", err)
	}
	if !bytes.Equal(parsed.Bytes(), desc) {
		t.Fatal("descriptor did not re-encode identically")
	}
	a1, _ := aptos.MultisigAddress(mpk)
	a2, _ := aptos.MultisigAddress(parsed)
	if a1 != a2 {
		t.Fatal("MultisigAddress is not stable across re-encode")
	}
}
