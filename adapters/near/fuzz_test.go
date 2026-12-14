package near_test

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/adapters/near"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/multisig"
	"github.com/Pantani/chainpq/signature"
)

// This file fuzzes the near adapter's untrusted-input surfaces. The invariants
// are the ones an attacker can probe: the digest encoder never panics, is
// deterministic, is the documented fixed length, and is field-sensitive;
// VerifyOperation and AssembleMultisig never panic, never accept garbage, and
// never return a value alongside an error; a canonical multisig descriptor
// round-trips through ParsePubKey byte-for-byte and its derived account-id hash
// is invariant across that round-trip; and the k-of-n sign/assemble/verify path
// is order-independent, enforces the threshold, and rejects a one-bit tamper.
// ML-DSA keys and member signatures are built once per fuzz function (outside
// f.Fuzz) so the per-input body stays cheap and the seed corpus runs fast under
// `go test`.

// byteCursor deterministically draws fixed-size fields from a fuzz-supplied byte
// slice, zero-padding when the slice runs short so every draw is defined for any
// input length.
type byteCursor struct {
	b   []byte
	pos int
}

func (c *byteCursor) take(n int) []byte {
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		if c.pos < len(c.b) {
			out[i] = c.b[c.pos]
			c.pos++
		}
	}
	return out
}

func (c *byteCursor) u64() uint64 { return binary.LittleEndian.Uint64(c.take(8)) }

// opFromBytes builds an Operation whose every field is drawn from data, so the
// fuzzer controls the whole signed preimage.
func opFromBytes(data []byte) near.Operation {
	c := byteCursor{b: data}
	var op near.Operation
	copy(op.NetworkID[:], c.take(32))
	copy(op.SignerIDHash[:], c.take(32))
	copy(op.PublicKey[:], c.take(32))
	op.Nonce = c.u64()
	copy(op.ReceiverIDHash[:], c.take(32))
	copy(op.BlockHash[:], c.take(32))
	copy(op.ActionsHash[:], c.take(32))
	return op
}

// fuzzXis loads the pinned xi seeds for a testing.TB (the existing loadXis takes
// only *testing.T, which a fuzz function cannot supply).
func fuzzXis(tb testing.TB) [][]byte {
	tb.Helper()
	raw, err := os.ReadFile(filepath.Clean(vectorFile))
	if err != nil {
		tb.Fatalf("read vector file: %v", err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		tb.Fatalf("decode vector file: %v", err)
	}
	if len(v.Cases) < 4 {
		tb.Fatalf("need at least 4 pinned xi, have %d", len(v.Cases))
	}
	xis := make([][]byte, 0, len(v.Cases))
	for i, c := range v.Cases {
		xi, err := hex.DecodeString(c.Inputs.Xi)
		if err != nil {
			tb.Fatalf("case %d: decode xi: %v", i, err)
		}
		xis = append(xis, xi)
	}
	return xis
}

func fuzzKey(tb testing.TB, xi []byte) *signature.Key {
	tb.Helper()
	k, err := signature.NewFromSeed(derivation.MLDSA65, xi)
	if err != nil {
		tb.Fatalf("NewMLDSA65FromSeed: %v", err)
	}
	return k
}

// distinctMembers maps sel bytes onto distinct member indices in [0,n),
// preserving first-seen order, so a fuzzer can choose an arbitrary ordered,
// duplicate-free subset of members.
func distinctMembers(sel []byte, n int) []int {
	seen := make([]bool, n)
	out := make([]int, 0, n)
	for _, b := range sel {
		idx := int(b) % n
		if !seen[idx] {
			seen[idx] = true
			out = append(out, idx)
		}
	}
	return out
}

// FuzzDigestInvariants asserts Digest never panics, always returns 32 bytes, is
// deterministic for a fixed Operation, and changes when a signed field changes.
func FuzzDigestInvariants(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x01, 0x02, 0x03})
	f.Add(bytes.Repeat([]byte{0xff}, 215))
	f.Fuzz(func(t *testing.T, data []byte) {
		op := opFromBytes(data)
		d1 := near.Digest(op)
		if len(d1) != 32 {
			t.Fatalf("Digest length = %d, want 32", len(d1))
		}
		if d2 := near.Digest(op); !bytes.Equal(d1, d2) {
			t.Fatalf("Digest not deterministic: %x vs %x", d1, d2)
		}
		// NetworkID is part of the signed preimage, so flipping a byte of it must
		// change the digest (collision is cryptographically infeasible).
		op2 := op
		op2.NetworkID[0] ^= 0xff
		if bytes.Equal(d1, near.Digest(op2)) {
			t.Fatal("flipping NetworkID[0] did not change the digest")
		}
	})
}

// FuzzVerifyOperationRejectsGarbage asserts VerifyOperation never panics and
// never accepts attacker-chosen bytes: wrong lengths yield the length sentinels,
// and correct-length garbage yields chainpq.ErrVerification (never nil).
func FuzzVerifyOperationRejectsGarbage(f *testing.F) {
	f.Add([]byte(nil), []byte(nil))
	f.Add(make([]byte, near.PubKeySize), make([]byte, near.SignatureSize))
	f.Add(make([]byte, near.PubKeySize-1), make([]byte, near.SignatureSize))
	f.Add(make([]byte, near.PubKeySize), make([]byte, near.SignatureSize+1))
	f.Fuzz(func(t *testing.T, pub, sig []byte) {
		err := near.VerifyOperation(pub, baseOp(), sig)
		switch {
		case len(pub) != near.PubKeySize:
			if !errors.Is(err, near.ErrInvalidPubKey) {
				t.Fatalf("pub len %d: err = %v, want ErrInvalidPubKey", len(pub), err)
			}
		case len(sig) != near.SignatureSize:
			if !errors.Is(err, near.ErrInvalidSignature) {
				t.Fatalf("sig len %d: err = %v, want ErrInvalidSignature", len(sig), err)
			}
		default:
			if !errors.Is(err, chainpq.ErrVerification) {
				t.Fatalf("correct-length garbage verified or wrong error: %v", err)
			}
		}
	})
}

// FuzzAssembleMultisigRejectsGarbage feeds attacker-controlled part bytes to
// AssembleMultisig (the adapter's untrusted multisig-blob surface). It asserts no
// panic, that an error is never paired with a non-nil Signature, and that any
// Signature that does assemble still never verifies as a lone signer under the
// 2-of-3 policy.
func FuzzAssembleMultisigRejectsGarbage(f *testing.F) {
	xis := fuzzXis(f)
	const n = 3
	op := baseOp()
	pubs := make([][]byte, n)
	for i := 0; i < n; i++ {
		pubs[i] = fuzzKey(f, xis[i]).PublicKey()
	}
	mpk, err := near.NewMultisig(2, pubs)
	if err != nil {
		f.Fatalf("NewMultisig: %v", err)
	}

	f.Add(byte(0), []byte{0x00})
	f.Add(byte(0), make([]byte, near.SignatureSize))
	f.Add(byte(1), []byte{})
	f.Fuzz(func(t *testing.T, pubSel byte, sigBytes []byte) {
		var pub []byte
		if pubSel&1 == 0 {
			pub = pubs[int(pubSel>>1)%n] // a real member
		} else {
			pub = make([]byte, int(pubSel)) // garbage of attacker-chosen length
		}
		part := multisig.PartialSignature{PublicKey: pub, Signature: sigBytes}
		sig, err := near.AssembleMultisig(mpk, []multisig.PartialSignature{part})
		if err != nil {
			if sig != nil {
				t.Fatalf("AssembleMultisig returned a non-nil signature with error %v", err)
			}
			return
		}
		if verr := near.VerifyOperationMultisig(mpk, op, sig); verr == nil {
			t.Fatal("a lone garbage signer verified under a 2-of-3 policy")
		}
	})
}

// FuzzMultisigDescriptorRoundTrip asserts that for any valid member subset and
// threshold, the canonical descriptor round-trips through ParsePubKey exactly and
// the derived account-id hash is deterministic and invariant across the
// round-trip.
func FuzzMultisigDescriptorRoundTrip(f *testing.F) {
	xis := fuzzXis(f)
	const n = 4
	pubs := make([][]byte, n)
	for i := 0; i < n; i++ {
		pubs[i] = fuzzKey(f, xis[i]).PublicKey()
	}
	f.Add([]byte{1, 0, 1, 2})
	f.Add([]byte{2, 0, 1, 2, 3})
	f.Add([]byte{0})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, sel []byte) {
		members := distinctMembers(sel, n)
		if len(members) == 0 {
			return // a multisig needs at least one member
		}
		memberPubs := make([][]byte, len(members))
		for i, idx := range members {
			memberPubs[i] = pubs[idx]
		}
		threshold := 1
		if len(sel) > 0 {
			threshold = int(sel[0])%len(members) + 1 // always in [1,len]
		}
		mpk, err := near.NewMultisig(threshold, memberPubs)
		if err != nil {
			t.Fatalf("NewMultisig(threshold=%d, n=%d) = %v", threshold, len(members), err)
		}
		desc := mpk.Bytes()
		parsed, err := multisig.ParsePubKey(desc)
		if err != nil {
			t.Fatalf("ParsePubKey(canonical descriptor) = %v", err)
		}
		if !bytes.Equal(parsed.Bytes(), desc) {
			t.Fatal("descriptor Bytes/ParsePubKey is not a round-trip")
		}
		a1, err := near.MultisigAccountIDHash(mpk)
		if err != nil {
			t.Fatalf("MultisigAccountIDHash(mpk) = %v", err)
		}
		a2, err := near.MultisigAccountIDHash(parsed)
		if err != nil {
			t.Fatalf("MultisigAccountIDHash(parsed) = %v", err)
		}
		if a1 != a2 {
			t.Fatal("MultisigAccountIDHash changed across a descriptor round-trip")
		}
	})
}

// FuzzMultisigAssembleVerify asserts the k-of-n path invariants against a fixed
// 2-of-3 policy: assembly is order-independent (identical canonical bytes), the
// assembled signature round-trips through ParseSignature, the threshold is
// enforced, and a one-bit tamper on a present signature fails verification.
func FuzzMultisigAssembleVerify(f *testing.F) {
	xis := fuzzXis(f)
	const n = 3
	op := baseOp()
	pubs := make([][]byte, n)
	parts := make([]multisig.PartialSignature, n)
	for i := 0; i < n; i++ {
		k := fuzzKey(f, xis[i])
		pubs[i] = k.PublicKey()
		p, err := near.SignOperationMember(k, op)
		if err != nil {
			f.Fatalf("SignOperationMember: %v", err)
		}
		parts[i] = p
	}
	mpk, err := near.NewMultisig(2, pubs)
	if err != nil {
		f.Fatalf("NewMultisig: %v", err)
	}

	f.Add([]byte{0, 1})
	f.Add([]byte{2, 1, 0})
	f.Add([]byte{0})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, sel []byte) {
		chosen := distinctMembers(sel, n)
		picked := make([]multisig.PartialSignature, len(chosen))
		for i, idx := range chosen {
			picked[i] = parts[idx]
		}
		sig, err := near.AssembleMultisig(mpk, picked)
		if err != nil {
			t.Fatalf("AssembleMultisig(distinct parts) = %v", err)
		}
		sorted := append([]int(nil), chosen...)
		sort.Ints(sorted)
		sortedParts := make([]multisig.PartialSignature, len(sorted))
		for i, idx := range sorted {
			sortedParts[i] = parts[idx]
		}
		sig2, err := near.AssembleMultisig(mpk, sortedParts)
		if err != nil {
			t.Fatalf("AssembleMultisig(sorted parts) = %v", err)
		}
		if !bytes.Equal(sig.Bytes(), sig2.Bytes()) {
			t.Fatal("AssembleMultisig is not order-independent")
		}
		reparsed, err := multisig.ParseSignature(sig.Bytes())
		if err != nil {
			t.Fatalf("ParseSignature(assembled) = %v", err)
		}
		if !bytes.Equal(reparsed.Bytes(), sig.Bytes()) {
			t.Fatal("assembled signature Bytes/ParseSignature is not a round-trip")
		}
		verr := near.VerifyOperationMultisig(mpk, op, sig)
		if len(chosen) >= 2 {
			if verr != nil {
				t.Fatalf("threshold met (%d signers) but Verify = %v", len(chosen), verr)
			}
			tampered := make([]multisig.PartialSignature, len(picked))
			copy(tampered, picked)
			bad := append([]byte(nil), tampered[0].Signature...)
			bad[0] ^= 0x01
			tampered[0] = multisig.PartialSignature{PublicKey: tampered[0].PublicKey, Signature: bad}
			if terr := near.VerifyOperationMultisigParts(mpk, op, tampered); !errors.Is(terr, chainpq.ErrVerification) {
				t.Fatalf("one-bit tamper: err = %v, want chainpq.ErrVerification", terr)
			}
		} else if !errors.Is(verr, multisig.ErrThresholdNotMet) {
			t.Fatalf("threshold short (%d signers): err = %v, want ErrThresholdNotMet", len(chosen), verr)
		}
	})
}
