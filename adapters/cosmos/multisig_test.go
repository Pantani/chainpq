package cosmos

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// memberPubs derives the first n chainpq ML-DSA-65 member public keys from the
// pinned xi vectors. n must not exceed the number of pinned cases.
func memberPubs(t *testing.T, cases []xiCase, n int) [][]byte {
	t.Helper()
	if n > len(cases) {
		t.Fatalf("need %d members, only %d pinned xi cases", n, len(cases))
	}
	pubs := make([][]byte, n)
	for i := 0; i < n; i++ {
		pubs[i] = mustChainpqKey(t, cases[i].xi).PublicKey()
	}
	return pubs
}

// signPart signs msg with the Cosmos SDK key derived from xi (empty FIPS 204
// context) and returns the member part. SignFromSeed is the same path the
// adapter documents for producing a member signature.
func signPart(t *testing.T, xi, msg []byte) MultisigSignature {
	t.Helper()
	sig, pub, err := SignFromSeed(xi, msg)
	if err != nil {
		t.Fatalf("SignFromSeed: %v", err)
	}
	return MultisigSignature{PubKey: pub, Signature: sig}
}

// TestMultisigThresholdMatrix walks the k-of-n boundaries: exactly threshold
// signers must verify, one fewer must not, and a full set must verify.
func TestMultisigThresholdMatrix(t *testing.T) {
	cases := loadXiCases(t)
	msg := []byte("chainpq multisig threshold matrix")

	tests := []struct {
		name      string
		n         int
		threshold int
		signers   int // how many of the first `signers` members actually sign
		wantOK    bool
	}{
		{"1-of-1 signed", 1, 1, 1, true},
		{"2-of-3 exactly met", 3, 2, 2, true},
		{"2-of-3 one short", 3, 2, 1, false},
		{"2-of-3 all sign", 3, 2, 3, true},
		{"3-of-3 exactly met", 3, 3, 3, true},
		{"3-of-3 one short", 3, 3, 2, false},
		{"3-of-5 exactly met", 5, 3, 3, true},
		{"3-of-5 one short", 5, 3, 2, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pubs := memberPubs(t, cases, tc.n)
			mpk, err := NewMultisigPubKey(tc.threshold, pubs)
			if err != nil {
				t.Fatalf("NewMultisigPubKey: %v", err)
			}
			parts := make([]MultisigSignature, tc.signers)
			for i := 0; i < tc.signers; i++ {
				parts[i] = signPart(t, cases[i].xi, msg)
			}
			err = VerifyMultisigParts(mpk, msg, parts)
			if tc.wantOK && err != nil {
				t.Fatalf("expected verification success, got %v", err)
			}
			if !tc.wantOK && err == nil {
				t.Fatalf("expected verification failure, got success")
			}
		})
	}
}

// TestMultisigPartOrderIndependent proves the member signatures may be supplied
// in any order: assembly places each in its member slot.
func TestMultisigPartOrderIndependent(t *testing.T) {
	cases := loadXiCases(t)
	msg := []byte("order independence")
	pubs := memberPubs(t, cases, 3)
	mpk, err := NewMultisigPubKey(2, pubs)
	if err != nil {
		t.Fatalf("NewMultisigPubKey: %v", err)
	}
	// Sign with members 2 and 0, offered in reverse member order.
	parts := []MultisigSignature{
		signPart(t, cases[2].xi, msg),
		signPart(t, cases[0].xi, msg),
	}
	if err := VerifyMultisigParts(mpk, msg, parts); err != nil {
		t.Fatalf("reverse-order parts should verify: %v", err)
	}
}

// TestMultisigWrongMessage shows a set of valid member signatures over one
// message does not verify against another.
func TestMultisigWrongMessage(t *testing.T) {
	cases := loadXiCases(t)
	signed := []byte("the signed message")
	other := []byte("a different message")
	pubs := memberPubs(t, cases, 3)
	mpk, err := NewMultisigPubKey(2, pubs)
	if err != nil {
		t.Fatalf("NewMultisigPubKey: %v", err)
	}
	parts := []MultisigSignature{
		signPart(t, cases[0].xi, signed),
		signPart(t, cases[1].xi, signed),
	}
	if err := VerifyMultisigParts(mpk, other, parts); err == nil {
		t.Fatal("verification against a different message should fail")
	}
}

// TestMultisigTamperedSignature shows a single flipped signature byte breaks
// verification even when the threshold count is met.
func TestMultisigTamperedSignature(t *testing.T) {
	cases := loadXiCases(t)
	msg := []byte("tamper test")
	pubs := memberPubs(t, cases, 3)
	mpk, err := NewMultisigPubKey(2, pubs)
	if err != nil {
		t.Fatalf("NewMultisigPubKey: %v", err)
	}
	good := signPart(t, cases[0].xi, msg)
	bad := signPart(t, cases[1].xi, msg)
	bad.Signature[0] ^= 0xFF // flip a bit in the second member's signature
	if err := VerifyMultisigParts(mpk, msg, []MultisigSignature{good, bad}); err == nil {
		t.Fatal("a tampered member signature should fail verification")
	}
}

// TestNewMultisigPubKeyValidation covers every rejection path of the
// constructor so the SDK's panicking constructor is never reached with bad
// input.
func TestNewMultisigPubKeyValidation(t *testing.T) {
	cases := loadXiCases(t)
	pubs := memberPubs(t, cases, 3)

	t.Run("no members", func(t *testing.T) {
		if _, err := NewMultisigPubKey(1, nil); !errors.Is(err, ErrNoMembers) {
			t.Fatalf("want ErrNoMembers, got %v", err)
		}
	})
	t.Run("threshold too low", func(t *testing.T) {
		if _, err := NewMultisigPubKey(0, pubs); !errors.Is(err, ErrInvalidThreshold) {
			t.Fatalf("want ErrInvalidThreshold, got %v", err)
		}
	})
	t.Run("threshold above member count", func(t *testing.T) {
		if _, err := NewMultisigPubKey(4, pubs); !errors.Is(err, ErrInvalidThreshold) {
			t.Fatalf("want ErrInvalidThreshold, got %v", err)
		}
	})
	t.Run("duplicate member", func(t *testing.T) {
		dup := [][]byte{pubs[0], pubs[1], pubs[0]}
		if _, err := NewMultisigPubKey(2, dup); !errors.Is(err, ErrDuplicateMember) {
			t.Fatalf("want ErrDuplicateMember, got %v", err)
		}
	})
	t.Run("bad member length", func(t *testing.T) {
		bad := [][]byte{pubs[0], pubs[1][:10]}
		if _, err := NewMultisigPubKey(2, bad); !errors.Is(err, ErrInvalidPubKey) {
			t.Fatalf("want ErrInvalidPubKey, got %v", err)
		}
	})
}

// TestAssembleMultisigRejects covers the assembly-time rejection paths.
func TestAssembleMultisigRejects(t *testing.T) {
	cases := loadXiCases(t)
	msg := []byte("assembly rejects")
	pubs := memberPubs(t, cases, 3)
	mpk, err := NewMultisigPubKey(2, pubs)
	if err != nil {
		t.Fatalf("NewMultisigPubKey: %v", err)
	}

	t.Run("nil multisig pubkey", func(t *testing.T) {
		if _, err := AssembleMultisig(nil, nil); !errors.Is(err, ErrNilMultisigPubKey) {
			t.Fatalf("want ErrNilMultisigPubKey, got %v", err)
		}
	})
	t.Run("unknown member", func(t *testing.T) {
		// cases[3] is not among the first 3 members.
		part := signPart(t, cases[3].xi, msg)
		if _, err := AssembleMultisig(mpk, []MultisigSignature{part}); !errors.Is(err, ErrUnknownMember) {
			t.Fatalf("want ErrUnknownMember, got %v", err)
		}
	})
	t.Run("duplicate part", func(t *testing.T) {
		part := signPart(t, cases[0].xi, msg)
		if _, err := AssembleMultisig(mpk, []MultisigSignature{part, part}); !errors.Is(err, ErrDuplicateMember) {
			t.Fatalf("want ErrDuplicateMember, got %v", err)
		}
	})
	t.Run("bad signature length", func(t *testing.T) {
		part := signPart(t, cases[0].xi, msg)
		part.Signature = part.Signature[:100]
		if _, err := AssembleMultisig(mpk, []MultisigSignature{part}); !errors.Is(err, ErrInvalidSignatureLength) {
			t.Fatalf("want ErrInvalidSignatureLength, got %v", err)
		}
	})
	t.Run("bad member pubkey length", func(t *testing.T) {
		part := signPart(t, cases[0].xi, msg)
		part.PubKey = part.PubKey[:10]
		if _, err := AssembleMultisig(mpk, []MultisigSignature{part}); !errors.Is(err, ErrInvalidPubKey) {
			t.Fatalf("want ErrInvalidPubKey, got %v", err)
		}
	})
}

// TestMultisigAddress checks the address is deterministic, order-sensitive, and
// that the nil / empty-hrp paths return their sentinels.
func TestMultisigAddress(t *testing.T) {
	cases := loadXiCases(t)
	pubs := memberPubs(t, cases, 3)

	mpk, err := NewMultisigPubKey(2, pubs)
	if err != nil {
		t.Fatalf("NewMultisigPubKey: %v", err)
	}
	addr1, err := MultisigAccountAddress(mpk)
	if err != nil {
		t.Fatalf("MultisigAccountAddress: %v", err)
	}
	if len(addr1) != AddressSize {
		t.Fatalf("address length = %d, want %d", len(addr1), AddressSize)
	}

	// Pinned vector: the exact bytes the SDK's LegacyAminoPubKey.Address()
	// (= SHA256(legacy-amino bytes)[:20]) produces for a 2-of-3 multisig over
	// the first three pinned xi members, in order. This locks the documented
	// address scheme to the real SDK output so any drift in the amino encoding,
	// the hash family, or the member ordering is caught. Values are reproducible
	// from the pinned vectors; they are the oracle and are never adjusted to make
	// the test pass.
	const (
		wantAddrHex = "2d5efcc82f8cce1b1caf08a333afb830bc32e980"
		wantBech32  = "cosmos19400ejp03n8pk890pz3n8tacxz7r96vqsjqn9s"
	)
	if got := hex.EncodeToString(addr1); got != wantAddrHex {
		t.Fatalf("pinned multisig address = %s, want %s", got, wantAddrHex)
	}
	gotBech, err := MultisigBech32Address(mpk, "cosmos")
	if err != nil {
		t.Fatalf("MultisigBech32Address (pinned): %v", err)
	}
	if gotBech != wantBech32 {
		t.Fatalf("pinned multisig bech32 = %s, want %s", gotBech, wantBech32)
	}

	// Determinism: rebuilding the same multisig yields the same address.
	mpkSame, err := NewMultisigPubKey(2, pubs)
	if err != nil {
		t.Fatalf("NewMultisigPubKey (same): %v", err)
	}
	addrSame, err := MultisigAccountAddress(mpkSame)
	if err != nil {
		t.Fatalf("MultisigAccountAddress (same): %v", err)
	}
	if !bytes.Equal(addr1, addrSame) {
		t.Fatal("same member set and threshold must yield the same address")
	}

	// Order sensitivity: swapping two members changes the address.
	reordered := [][]byte{pubs[1], pubs[0], pubs[2]}
	mpkReordered, err := NewMultisigPubKey(2, reordered)
	if err != nil {
		t.Fatalf("NewMultisigPubKey (reordered): %v", err)
	}
	addrReordered, err := MultisigAccountAddress(mpkReordered)
	if err != nil {
		t.Fatalf("MultisigAccountAddress (reordered): %v", err)
	}
	if bytes.Equal(addr1, addrReordered) {
		t.Fatal("member order must affect the multisig address")
	}

	// Bech32 happy path and prefix.
	s, err := MultisigBech32Address(mpk, "cosmos")
	if err != nil {
		t.Fatalf("MultisigBech32Address: %v", err)
	}
	if !strings.HasPrefix(s, "cosmos1") {
		t.Fatalf("bech32 address %q lacks cosmos1 prefix", s)
	}

	// Nil and empty-hrp sentinels.
	if _, err := MultisigAccountAddress(nil); !errors.Is(err, ErrNilMultisigPubKey) {
		t.Fatalf("want ErrNilMultisigPubKey, got %v", err)
	}
	if _, err := MultisigBech32Address(mpk, ""); !errors.Is(err, ErrEmptyHRP) {
		t.Fatalf("want ErrEmptyHRP, got %v", err)
	}
	if _, err := MultisigBech32Address(nil, "cosmos"); !errors.Is(err, ErrNilMultisigPubKey) {
		t.Fatalf("want ErrNilMultisigPubKey, got %v", err)
	}
}

// TestVerifyMultisigNilData rejects nil signature data without panicking.
func TestVerifyMultisigNilData(t *testing.T) {
	cases := loadXiCases(t)
	pubs := memberPubs(t, cases, 2)
	mpk, err := NewMultisigPubKey(1, pubs)
	if err != nil {
		t.Fatalf("NewMultisigPubKey: %v", err)
	}
	if err := VerifyMultisig(mpk, []byte("x"), nil); !errors.Is(err, ErrMultisigVerification) {
		t.Fatalf("want ErrMultisigVerification, got %v", err)
	}
	if err := VerifyMultisig(nil, []byte("x"), nil); !errors.Is(err, ErrNilMultisigPubKey) {
		t.Fatalf("want ErrNilMultisigPubKey, got %v", err)
	}
}

// TestVerifyMultisigPartsSurfacesAssemblyError proves the one-shot form returns
// the assembly error unchanged (not a verification error) when a part is
// malformed, so callers can distinguish a bad input from a failed threshold.
func TestVerifyMultisigPartsSurfacesAssemblyError(t *testing.T) {
	cases := loadXiCases(t)
	msg := []byte("assembly error passthrough")
	pubs := memberPubs(t, cases, 3)
	mpk, err := NewMultisigPubKey(2, pubs)
	if err != nil {
		t.Fatalf("NewMultisigPubKey: %v", err)
	}
	// cases[3] is not a member, so assembly fails before verification.
	nonMember := signPart(t, cases[3].xi, msg)
	err = VerifyMultisigParts(mpk, msg, []MultisigSignature{nonMember})
	if !errors.Is(err, ErrUnknownMember) {
		t.Fatalf("want ErrUnknownMember from assembly, got %v", err)
	}
	if errors.Is(err, ErrMultisigVerification) {
		t.Fatal("assembly error must not be reported as a verification failure")
	}
}

// TestVerifyMultisigWrapsSDKCause proves the two-%w wrapper in VerifyMultisig
// preserves BOTH the ErrMultisigVerification sentinel AND the SDK's own cause
// in the error chain, so callers can inspect either side with errors.Is and
// multi-wrap traversal. Signing msg1 and verifying against msg2 drives the
// SDK's LegacyAminoPubKey.VerifyMultisignature to reject every member sig,
// which is the branch that hits the fmt.Errorf("%w: %w", ...) wrapper.
func TestVerifyMultisigWrapsSDKCause(t *testing.T) {
	cases := loadXiCases(t)
	signedMsg := []byte("chainpq multisig — the signed message")
	verifyMsg := []byte("chainpq multisig — a DIFFERENT message")
	pubs := memberPubs(t, cases, 3)
	mpk, err := NewMultisigPubKey(2, pubs)
	if err != nil {
		t.Fatalf("NewMultisigPubKey: %v", err)
	}
	parts := []MultisigSignature{
		signPart(t, cases[0].xi, signedMsg),
		signPart(t, cases[1].xi, signedMsg),
	}
	md, err := AssembleMultisig(mpk, parts)
	if err != nil {
		t.Fatalf("AssembleMultisig over valid signers must succeed, got %v", err)
	}
	err = VerifyMultisig(mpk, verifyMsg, md)
	if err == nil {
		t.Fatal("want VerifyMultisig to fail on message mismatch, got nil")
	}
	if !errors.Is(err, ErrMultisigVerification) {
		t.Fatalf("want ErrMultisigVerification in chain, got %v", err)
	}
	// The wrapper uses two %w verbs, so the returned error implements
	// Unwrap() []error. Confirm both the sentinel and the SDK cause are
	// present — the SDK cause is a distinct error, not just the sentinel.
	type multiWrap interface{ Unwrap() []error }
	mw, ok := err.(multiWrap)
	if !ok {
		t.Fatalf("want multi-wrap error from two %%w verbs, got %T", err)
	}
	causes := mw.Unwrap()
	if len(causes) < 2 {
		t.Fatalf("want at least 2 wrapped causes, got %d: %v", len(causes), causes)
	}
	var sawSentinel, sawSDKCause bool
	for _, c := range causes {
		if errors.Is(c, ErrMultisigVerification) {
			sawSentinel = true
			continue
		}
		if c != nil {
			sawSDKCause = true
		}
	}
	if !sawSentinel {
		t.Error("sentinel ErrMultisigVerification missing from wrapped causes")
	}
	if !sawSDKCause {
		t.Error("SDK cause missing from wrapped causes (second %w verb is not carrying anything)")
	}
}
