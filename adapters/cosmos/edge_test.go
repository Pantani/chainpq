package cosmos

import (
	"reflect"
	"testing"
)

// TestAssembleMultisigIdempotent proves assembly is a pure function of its
// inputs: the same member parts, supplied in the same order, assemble to
// byte-identical MultiSignatureData across repeated calls, and reordering the
// parts yields equal data because each part lands in its own member slot.
func TestAssembleMultisigIdempotent(t *testing.T) {
	t.Parallel()
	cases := loadXiCases(t)
	msg := []byte("idempotent assembly")
	pubs := memberPubs(t, cases, 3)
	mpk, err := NewMultisigPubKey(2, pubs)
	if err != nil {
		t.Fatalf("NewMultisigPubKey: %v", err)
	}
	p0 := signPart(t, cases[0].xi, msg)
	p1 := signPart(t, cases[1].xi, msg)

	md1, err := AssembleMultisig(mpk, []MultisigSignature{p0, p1})
	if err != nil {
		t.Fatalf("AssembleMultisig #1: %v", err)
	}
	md2, err := AssembleMultisig(mpk, []MultisigSignature{p0, p1})
	if err != nil {
		t.Fatalf("AssembleMultisig #2: %v", err)
	}
	if !reflect.DeepEqual(md1, md2) {
		t.Fatalf("assembly is not deterministic for identical inputs")
	}
	// Order independence: the same two parts in the opposite order assemble to
	// the same data, since placement is by member slot, not arrival order.
	mdRev, err := AssembleMultisig(mpk, []MultisigSignature{p1, p0})
	if err != nil {
		t.Fatalf("AssembleMultisig (reversed): %v", err)
	}
	if !reflect.DeepEqual(md1, mdRev) {
		t.Fatalf("assembly depends on part order")
	}
}

// TestAssembleMultisigSignatureNonAliasing proves AssembleMultisig copies the
// caller's signature bytes: mutating the source slice after assembly must not
// change the assembled data, and the assembled set must still verify.
func TestAssembleMultisigSignatureNonAliasing(t *testing.T) {
	t.Parallel()
	cases := loadXiCases(t)
	msg := []byte("assembly non-aliasing")
	pubs := memberPubs(t, cases, 3)
	mpk, err := NewMultisigPubKey(2, pubs)
	if err != nil {
		t.Fatalf("NewMultisigPubKey: %v", err)
	}
	p0 := signPart(t, cases[0].xi, msg)
	p1 := signPart(t, cases[1].xi, msg)

	md, err := AssembleMultisig(mpk, []MultisigSignature{p0, p1})
	if err != nil {
		t.Fatalf("AssembleMultisig: %v", err)
	}
	// Mutating the caller's slice after assembly must not corrupt md: if the
	// assembler had aliased the signature, this would flip a byte inside md and
	// break verification.
	p0.Signature[0] ^= 0xff
	if err := VerifyMultisig(mpk, msg, md); err != nil {
		t.Fatalf("assembled data was corrupted by a post-assembly mutation: %v", err)
	}
}
