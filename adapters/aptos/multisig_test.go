package aptos_test

import (
	"errors"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/adapters/aptos"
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
			mpk, err := aptos.NewMultisig(tc.threshold, pubs)
			if err != nil {
				t.Fatalf("NewMultisig: %v", err)
			}
			parts := make([]multisig.PartialSignature, tc.signers)
			for i := 0; i < tc.signers; i++ {
				parts[i], err = aptos.SignOperationMember(keyFromXi(t, xis[i]), op)
				if err != nil {
					t.Fatalf("SignOperationMember: %v", err)
				}
			}
			err = aptos.VerifyOperationMultisigParts(mpk, op, parts)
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
	mpk, err := aptos.NewMultisig(2, pubs)
	if err != nil {
		t.Fatalf("NewMultisig: %v", err)
	}
	p0, err := aptos.SignOperationMember(keyFromXi(t, xis[0]), op)
	if err != nil {
		t.Fatalf("sign member 0: %v", err)
	}
	p2, err := aptos.SignOperationMember(keyFromXi(t, xis[2]), op)
	if err != nil {
		t.Fatalf("sign member 2: %v", err)
	}
	sig, err := aptos.AssembleMultisig(mpk, []multisig.PartialSignature{p2, p0})
	if err != nil {
		t.Fatalf("AssembleMultisig: %v", err)
	}
	if err := aptos.VerifyOperationMultisig(mpk, op, sig); err != nil {
		t.Fatalf("VerifyOperationMultisig: %v", err)
	}
}

func TestMultisigWrongOperationAndTamper(t *testing.T) {
	xis := loadXis(t)
	op := baseOp()
	pubs := memberPubKeys(t, xis, 3)
	mpk, err := aptos.NewMultisig(2, pubs)
	if err != nil {
		t.Fatalf("NewMultisig: %v", err)
	}
	p0, _ := aptos.SignOperationMember(keyFromXi(t, xis[0]), op)
	p1, _ := aptos.SignOperationMember(keyFromXi(t, xis[1]), op)

	t.Run("wrong operation", func(t *testing.T) {
		other := op
		other.SequenceNum = op.SequenceNum + 1
		if err := aptos.VerifyOperationMultisigParts(mpk, other, []multisig.PartialSignature{p0, p1}); !errors.Is(err, chainpq.ErrVerification) {
			t.Fatalf("want ErrVerification, got %v", err)
		}
	})
	t.Run("tampered signature", func(t *testing.T) {
		bad := multisig.PartialSignature{PublicKey: p1.PublicKey, Signature: append([]byte(nil), p1.Signature...)}
		bad.Signature[0] ^= 0xFF
		if err := aptos.VerifyOperationMultisigParts(mpk, op, []multisig.PartialSignature{p0, bad}); !errors.Is(err, chainpq.ErrVerification) {
			t.Fatalf("want ErrVerification, got %v", err)
		}
	})
}

func TestMultisigNonMember(t *testing.T) {
	xis := loadXis(t)
	op := baseOp()
	pubs := memberPubKeys(t, xis, 3)
	mpk, err := aptos.NewMultisig(2, pubs)
	if err != nil {
		t.Fatalf("NewMultisig: %v", err)
	}
	outsider, err := aptos.SignOperationMember(keyFromXi(t, xis[3]), op)
	if err != nil {
		t.Fatalf("sign outsider: %v", err)
	}
	if err := aptos.VerifyOperationMultisigParts(mpk, op, []multisig.PartialSignature{outsider}); !errors.Is(err, multisig.ErrUnknownMember) {
		t.Fatalf("want ErrUnknownMember, got %v", err)
	}
}

func TestNewMultisigValidation(t *testing.T) {
	xis := loadXis(t)
	pubs := memberPubKeys(t, xis, 3)

	t.Run("no members", func(t *testing.T) {
		if _, err := aptos.NewMultisig(1, nil); !errors.Is(err, multisig.ErrNoMembers) {
			t.Fatalf("want ErrNoMembers, got %v", err)
		}
	})
	t.Run("bad threshold", func(t *testing.T) {
		if _, err := aptos.NewMultisig(4, pubs); !errors.Is(err, multisig.ErrInvalidThreshold) {
			t.Fatalf("want ErrInvalidThreshold, got %v", err)
		}
	})
	t.Run("duplicate member", func(t *testing.T) {
		if _, err := aptos.NewMultisig(2, [][]byte{pubs[0], pubs[1], pubs[0]}); !errors.Is(err, multisig.ErrDuplicateMember) {
			t.Fatalf("want ErrDuplicateMember, got %v", err)
		}
	})
	t.Run("wrong pubkey length", func(t *testing.T) {
		if _, err := aptos.NewMultisig(2, [][]byte{pubs[0], pubs[1][:10]}); !errors.Is(err, multisig.ErrInvalidMember) {
			t.Fatalf("want ErrInvalidMember, got %v", err)
		}
	})
}

func TestMultisigNilGuards(t *testing.T) {
	op := baseOp()
	if err := aptos.VerifyOperationMultisig(nil, op, nil); !errors.Is(err, aptos.ErrNilMultisig) {
		t.Fatalf("VerifyOperationMultisig(nil): want ErrNilMultisig, got %v", err)
	}
	if err := aptos.VerifyOperationMultisigParts(nil, op, nil); !errors.Is(err, aptos.ErrNilMultisig) {
		t.Fatalf("VerifyOperationMultisigParts(nil): want ErrNilMultisig, got %v", err)
	}
	if _, err := aptos.AssembleMultisig(nil, nil); !errors.Is(err, aptos.ErrNilMultisig) {
		t.Fatalf("AssembleMultisig(nil): want ErrNilMultisig, got %v", err)
	}
	if _, err := aptos.MultisigAddress(nil); !errors.Is(err, aptos.ErrNilMultisig) {
		t.Fatalf("MultisigAddress(nil): want ErrNilMultisig, got %v", err)
	}
}

func TestSignOperationMemberRejectsBadKey(t *testing.T) {
	op := baseOp()
	if _, err := aptos.SignOperationMember(nil, op); !errors.Is(err, aptos.ErrNilKey) {
		t.Fatalf("want ErrNilKey, got %v", err)
	}
	xis := loadXis(t)
	k44, err := signature.NewFromSeed(derivation.MLDSA44, xis[0])
	if err != nil {
		t.Fatalf("NewFromSeed(MLDSA44): %v", err)
	}
	if _, err := aptos.SignOperationMember(k44, op); !errors.Is(err, chainpq.ErrUnsupportedScheme) {
		t.Fatalf("want ErrUnsupportedScheme, got %v", err)
	}
}

func TestMultisigAddress(t *testing.T) {
	xis := loadXis(t)
	pubs := memberPubKeys(t, xis, 3)
	mpk, err := aptos.NewMultisig(2, pubs)
	if err != nil {
		t.Fatalf("NewMultisig: %v", err)
	}
	addr, err := aptos.MultisigAddress(mpk)
	if err != nil {
		t.Fatalf("MultisigAddress: %v", err)
	}
	if len(addr) != 32 {
		t.Fatalf("address length = %d, want 32", len(addr))
	}
	same, _ := aptos.NewMultisig(2, pubs)
	addrSame, _ := aptos.MultisigAddress(same)
	if addr != addrSame {
		t.Fatal("same multisig must yield the same address")
	}
	reordered, _ := aptos.NewMultisig(2, [][]byte{pubs[1], pubs[0], pubs[2]})
	addrReordered, _ := aptos.MultisigAddress(reordered)
	if addr == addrReordered {
		t.Fatal("member order must change the multisig address")
	}
}

func TestEstimateMultisigTxnBytes(t *testing.T) {
	want := 3*aptos.PubKeySize + 2*aptos.SignatureSize
	if got := aptos.EstimateMultisigTxnBytes(3, 2); got != want {
		t.Fatalf("EstimateMultisigTxnBytes(3,2) = %d, want %d", got, want)
	}
	if !aptos.MultisigFitsInMaxTxnSize(3, 2) {
		t.Fatal("a 2-of-3 multisig should fit within MaxTransactionBytes")
	}
	if got := aptos.EstimateMultisigTxnBytes(-1, -5); got != 0 {
		t.Fatalf("negative inputs should clamp to 0, got %d", got)
	}
}
