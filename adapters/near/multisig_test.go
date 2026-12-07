package near_test

import (
	"errors"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/adapters/near"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/multisig"
	"github.com/Pantani/chainpq/signature"
)

// memberPubKeys builds n distinct ML-DSA-65 member public keys from the pinned
// xi vectors.
func memberPubKeys(t *testing.T, xis [][]byte, n int) [][]byte {
	t.Helper()
	if n > len(xis) {
		t.Fatalf("need %d members, only %d pinned xi", n, len(xis))
	}
	pubs := make([][]byte, n)
	for i := 0; i < n; i++ {
		pubs[i] = keyFromXi(t, xis[i]).PublicKey()
	}
	return pubs
}

func TestMultisigThresholdMatrix(t *testing.T) {
	xis := loadXis(t)
	op := baseOp()
	tests := []struct {
		name      string
		n         int
		threshold int
		signers   int
		wantOK    bool
	}{
		{"1-of-1 signed", 1, 1, 1, true},
		{"2-of-3 met", 3, 2, 2, true},
		{"2-of-3 short", 3, 2, 1, false},
		{"2-of-3 all", 3, 2, 3, true},
		{"3-of-3 met", 3, 3, 3, true},
		{"3-of-3 short", 3, 3, 2, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pubs := memberPubKeys(t, xis, tc.n)
			mpk, err := near.NewMultisig(tc.threshold, pubs)
			if err != nil {
				t.Fatalf("NewMultisig: %v", err)
			}
			parts := make([]multisig.PartialSignature, tc.signers)
			for i := 0; i < tc.signers; i++ {
				parts[i], err = near.SignOperationMember(keyFromXi(t, xis[i]), op)
				if err != nil {
					t.Fatalf("SignOperationMember: %v", err)
				}
			}
			err = near.VerifyOperationMultisigParts(mpk, op, parts)
			if tc.wantOK && err != nil {
				t.Fatalf("want success, got %v", err)
			}
			if !tc.wantOK {
				if err == nil {
					t.Fatal("want failure, got success")
				}
				if tc.signers < tc.threshold && !errors.Is(err, multisig.ErrThresholdNotMet) {
					t.Fatalf("want ErrThresholdNotMet, got %v", err)
				}
			}
		})
	}
}

func TestMultisigAssembleThenVerify(t *testing.T) {
	xis := loadXis(t)
	op := baseOp()
	pubs := memberPubKeys(t, xis, 3)
	mpk, err := near.NewMultisig(2, pubs)
	if err != nil {
		t.Fatalf("NewMultisig: %v", err)
	}
	p0, err := near.SignOperationMember(keyFromXi(t, xis[0]), op)
	if err != nil {
		t.Fatalf("sign member 0: %v", err)
	}
	p2, err := near.SignOperationMember(keyFromXi(t, xis[2]), op)
	if err != nil {
		t.Fatalf("sign member 2: %v", err)
	}
	sig, err := near.AssembleMultisig(mpk, []multisig.PartialSignature{p2, p0})
	if err != nil {
		t.Fatalf("AssembleMultisig: %v", err)
	}
	if err := near.VerifyOperationMultisig(mpk, op, sig); err != nil {
		t.Fatalf("VerifyOperationMultisig: %v", err)
	}
}

func TestMultisigWrongOperationAndTamper(t *testing.T) {
	xis := loadXis(t)
	op := baseOp()
	pubs := memberPubKeys(t, xis, 3)
	mpk, err := near.NewMultisig(2, pubs)
	if err != nil {
		t.Fatalf("NewMultisig: %v", err)
	}
	p0, _ := near.SignOperationMember(keyFromXi(t, xis[0]), op)
	p1, _ := near.SignOperationMember(keyFromXi(t, xis[1]), op)

	t.Run("wrong operation", func(t *testing.T) {
		other := op
		other.Nonce = op.Nonce + 1
		if err := near.VerifyOperationMultisigParts(mpk, other, []multisig.PartialSignature{p0, p1}); !errors.Is(err, chainpq.ErrVerification) {
			t.Fatalf("want ErrVerification, got %v", err)
		}
	})
	t.Run("tampered signature", func(t *testing.T) {
		bad := multisig.PartialSignature{PublicKey: p1.PublicKey, Signature: append([]byte(nil), p1.Signature...)}
		bad.Signature[0] ^= 0xFF
		if err := near.VerifyOperationMultisigParts(mpk, op, []multisig.PartialSignature{p0, bad}); !errors.Is(err, chainpq.ErrVerification) {
			t.Fatalf("want ErrVerification, got %v", err)
		}
	})
}

func TestMultisigNonMember(t *testing.T) {
	xis := loadXis(t)
	op := baseOp()
	pubs := memberPubKeys(t, xis, 3)
	mpk, err := near.NewMultisig(2, pubs)
	if err != nil {
		t.Fatalf("NewMultisig: %v", err)
	}
	outsider, err := near.SignOperationMember(keyFromXi(t, xis[3]), op)
	if err != nil {
		t.Fatalf("sign outsider: %v", err)
	}
	if err := near.VerifyOperationMultisigParts(mpk, op, []multisig.PartialSignature{outsider}); !errors.Is(err, multisig.ErrUnknownMember) {
		t.Fatalf("want ErrUnknownMember, got %v", err)
	}
}

func TestNewMultisigValidation(t *testing.T) {
	xis := loadXis(t)
	pubs := memberPubKeys(t, xis, 3)

	t.Run("no members", func(t *testing.T) {
		if _, err := near.NewMultisig(1, nil); !errors.Is(err, multisig.ErrNoMembers) {
			t.Fatalf("want ErrNoMembers, got %v", err)
		}
	})
	t.Run("bad threshold", func(t *testing.T) {
		if _, err := near.NewMultisig(4, pubs); !errors.Is(err, multisig.ErrInvalidThreshold) {
			t.Fatalf("want ErrInvalidThreshold, got %v", err)
		}
	})
	t.Run("duplicate member", func(t *testing.T) {
		if _, err := near.NewMultisig(2, [][]byte{pubs[0], pubs[1], pubs[0]}); !errors.Is(err, multisig.ErrDuplicateMember) {
			t.Fatalf("want ErrDuplicateMember, got %v", err)
		}
	})
	t.Run("wrong pubkey length", func(t *testing.T) {
		if _, err := near.NewMultisig(2, [][]byte{pubs[0], pubs[1][:10]}); !errors.Is(err, multisig.ErrInvalidMember) {
			t.Fatalf("want ErrInvalidMember, got %v", err)
		}
	})
}

func TestMultisigNilGuards(t *testing.T) {
	op := baseOp()
	if err := near.VerifyOperationMultisig(nil, op, nil); !errors.Is(err, near.ErrNilMultisig) {
		t.Fatalf("VerifyOperationMultisig(nil): want ErrNilMultisig, got %v", err)
	}
	if err := near.VerifyOperationMultisigParts(nil, op, nil); !errors.Is(err, near.ErrNilMultisig) {
		t.Fatalf("VerifyOperationMultisigParts(nil): want ErrNilMultisig, got %v", err)
	}
	if _, err := near.AssembleMultisig(nil, nil); !errors.Is(err, near.ErrNilMultisig) {
		t.Fatalf("AssembleMultisig(nil): want ErrNilMultisig, got %v", err)
	}
	if _, err := near.MultisigAccountIDHash(nil); !errors.Is(err, near.ErrNilMultisig) {
		t.Fatalf("MultisigAccountIDHash(nil): want ErrNilMultisig, got %v", err)
	}
}

func TestSignOperationMemberRejectsBadKey(t *testing.T) {
	op := baseOp()
	if _, err := near.SignOperationMember(nil, op); !errors.Is(err, near.ErrNilKey) {
		t.Fatalf("want ErrNilKey, got %v", err)
	}
	xis := loadXis(t)
	k44, err := signature.NewFromSeed(derivation.MLDSA44, xis[0])
	if err != nil {
		t.Fatalf("NewFromSeed(MLDSA44): %v", err)
	}
	if _, err := near.SignOperationMember(k44, op); !errors.Is(err, chainpq.ErrUnsupportedScheme) {
		t.Fatalf("want ErrUnsupportedScheme, got %v", err)
	}
}

func TestMultisigAccountIDHash(t *testing.T) {
	xis := loadXis(t)
	pubs := memberPubKeys(t, xis, 3)
	mpk, err := near.NewMultisig(2, pubs)
	if err != nil {
		t.Fatalf("NewMultisig: %v", err)
	}
	id, err := near.MultisigAccountIDHash(mpk)
	if err != nil {
		t.Fatalf("MultisigAccountIDHash: %v", err)
	}
	if len(id) != 32 {
		t.Fatalf("account-id hash length = %d, want 32", len(id))
	}
	same, _ := near.NewMultisig(2, pubs)
	idSame, _ := near.MultisigAccountIDHash(same)
	if id != idSame {
		t.Fatal("same multisig must yield the same account-id hash")
	}
	reordered, _ := near.NewMultisig(2, [][]byte{pubs[1], pubs[0], pubs[2]})
	idReordered, _ := near.MultisigAccountIDHash(reordered)
	if id == idReordered {
		t.Fatal("member order must change the multisig account-id hash")
	}
}

func TestEstimateMultisigActionBytes(t *testing.T) {
	t.Parallel()
	want := 3*near.PubKeySize + 2*near.SignatureSize
	if got := near.EstimateMultisigActionBytes(3, 2); got != want {
		t.Fatalf("EstimateMultisigActionBytes(3,2) = %d, want %d", got, want)
	}
	if got := near.EstimateMultisigActionBytes(-1, -5); got != 0 {
		t.Fatalf("negative inputs should clamp to 0, got %d", got)
	}
	// A 2-of-3 multisig (12474 bytes) fits within NEAR's ~1.5 MiB runtime limit
	// but not within an artificially small cap, and a negative cap never fits.
	if !near.MultisigFitsInMaxTxnSize(3, 2, 1<<20) {
		t.Fatal("a 2-of-3 multisig should fit within a ~1 MiB transaction size")
	}
	if near.MultisigFitsInMaxTxnSize(3, 2, 10_000) {
		t.Fatal("a 2-of-3 multisig should not fit within a 10 KB cap")
	}
	if near.MultisigFitsInMaxTxnSize(3, 2, -1) {
		t.Fatal("a negative cap should never fit")
	}
}
