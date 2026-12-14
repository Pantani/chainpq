package aptos_test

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
	"github.com/Pantani/chainpq/adapters/aptos"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/multisig"
	"github.com/Pantani/chainpq/signature"
)

// This file fuzzes the aptos adapter's untrusted-input surfaces. The invariants
// are the ones an attacker can probe: the digest encoder never panics, is
// deterministic, is the documented fixed length, and is field-sensitive;
// VerifyOperation and AssembleMultisig never panic, never accept garbage, and
// never return a value alongside an error; a canonical multisig descriptor
// round-trips through ParsePubKey byte-for-byte and its derived address is
// invariant across that round-trip; and the k-of-n sign/assemble/verify path is
// order-independent, enforces the threshold, and rejects a one-bit tamper. ML-DSA
// keys and member signatures are built once per fuzz function (outside f.Fuzz) so
// the per-input body stays cheap and the seed corpus runs fast under `go test`.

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

func (c *byteCursor) u8() uint8   { return c.take(1)[0] }
func (c *byteCursor) u64() uint64 { return binary.LittleEndian.Uint64(c.take(8)) }

// opFromBytes builds an Operation whose every field is drawn from data, so the
// fuzzer controls the whole signed preimage.
func opFromBytes(data []byte) aptos.Operation {
	c := byteCursor{b: data}
	var op aptos.Operation
	op.ChainID = c.u8()
	copy(op.Sender[:], c.take(32))
	op.SequenceNum = c.u64()
	copy(op.PayloadHash[:], c.take(32))
	op.MaxGasAmount = c.u64()
	op.GasUnitPrice = c.u64()
	op.ExpirationTimestampSecs = c.u64()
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
	f.Add(bytes.Repeat([]byte{0xff}, 97))
	f.Fuzz(func(t *testing.T, data []byte) {
		op := opFromBytes(data)
		d1 := aptos.Digest(op)
		if len(d1) != 32 {
			t.Fatalf("Digest length = %d, want 32", len(d1))
		}
		if d2 := aptos.Digest(op); !bytes.Equal(d1, d2) {
			t.Fatalf("Digest not deterministic: %x vs %x", d1, d2)
		}
		// Sender is part of the signed serialization, so flipping a byte of it
		// must change the digest (collision is cryptographically infeasible).
		op2 := op
		op2.Sender[0] ^= 0xff
		if bytes.Equal(d1, aptos.Digest(op2)) {
			t.Fatal("flipping Sender[0] did not change the digest")
		}
	})
}

// flipOpBit returns op with a single bit flipped at byte offset pos of the
// BCS-like preimage serialize() builds, mapped back onto the Operation field
// that carries that byte. The layout mirrors aptos.go's serialize():
//
//	[0,32)   Sender
//	[32,40)  SequenceNum              LE u64
//	[40,72)  PayloadHash
//	[72,80)  MaxGasAmount             LE u64
//	[80,88)  GasUnitPrice             LE u64
//	[88,96)  ExpirationTimestampSecs  LE u64
//	[96]     ChainID
//
// so every one of the 97 preimage bytes maps to exactly one field.
func flipOpBit(op aptos.Operation, pos int, bit uint8) aptos.Operation {
	mask := byte(1) << (bit & 0x07)
	switch {
	case pos < 32:
		op.Sender[pos] ^= mask
	case pos < 40:
		op.SequenceNum ^= uint64(mask) << (8 * (pos - 32))
	case pos < 72:
		op.PayloadHash[pos-40] ^= mask
	case pos < 80:
		op.MaxGasAmount ^= uint64(mask) << (8 * (pos - 72))
	case pos < 88:
		op.GasUnitPrice ^= uint64(mask) << (8 * (pos - 80))
	case pos < 96:
		op.ExpirationTimestampSecs ^= uint64(mask) << (8 * (pos - 88))
	default: // pos == 96
		op.ChainID ^= mask
	}
	return op
}

// FuzzDigestFieldSensitivity asserts the digest is sensitive to every byte of
// the serialized operation: flipping any single bit of any field must change
// the 32-byte output. It extends FuzzDigestInvariants, which only flips
// Sender[0], to the full 97-byte BCS-style preimage — any field whose bits
// silently dropped out of the digest would cause this fuzzer to find a
// colliding pair.
func FuzzDigestFieldSensitivity(f *testing.F) {
	const preimageBytes = 97 // serialize(op) length, see aptos.go
	f.Add(uint8(0), uint8(0))
	f.Add(uint8(32), uint8(0))   // SequenceNum low byte
	f.Add(uint8(72), uint8(7))   // MaxGasAmount low byte, high bit
	f.Add(uint8(95), uint8(7))   // ExpirationTimestampSecs high byte, high bit
	f.Add(uint8(96), uint8(0))   // ChainID
	f.Add(uint8(200), uint8(13)) // out-of-range inputs round-trip into the preimage
	f.Fuzz(func(t *testing.T, bytePos, bitPos uint8) {
		op := baseOp()
		d1 := aptos.Digest(op)
		pos := int(bytePos) % preimageBytes
		op2 := flipOpBit(op, pos, bitPos)
		d2 := aptos.Digest(op2)
		if bytes.Equal(d1, d2) {
			t.Fatalf("flipping byte %d bit %d did not change the digest", pos, bitPos&0x07)
		}
	})
}

// FuzzVerifyOperationRejectsGarbage asserts VerifyOperation never panics and
// never accepts attacker-chosen bytes: wrong lengths yield the length sentinels,
// and correct-length garbage yields chainpq.ErrVerification (never nil).
func FuzzVerifyOperationRejectsGarbage(f *testing.F) {
	f.Add([]byte(nil), []byte(nil))
	f.Add(make([]byte, aptos.PubKeySize), make([]byte, aptos.SignatureSize))
	f.Add(make([]byte, aptos.PubKeySize-1), make([]byte, aptos.SignatureSize))
	f.Add(make([]byte, aptos.PubKeySize), make([]byte, aptos.SignatureSize+1))
	f.Fuzz(func(t *testing.T, pub, sig []byte) {
		err := aptos.VerifyOperation(pub, baseOp(), sig)
		switch {
		case len(pub) != aptos.PubKeySize:
			if !errors.Is(err, aptos.ErrInvalidPubKey) {
				t.Fatalf("pub len %d: err = %v, want ErrInvalidPubKey", len(pub), err)
			}
		case len(sig) != aptos.SignatureSize:
			if !errors.Is(err, aptos.ErrInvalidSignature) {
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
// AssembleMultisig (the adapter's untrusted multisig-blob surface) against two
// multisigs built from the same members: a 2-of-3 and a 1-of-3.
//
// Against the 2-of-3 it asserts the assembler never panics, never returns a
// non-nil Signature alongside an error, and that a lone signer can never meet
// the threshold — a threshold guard that holds even if signature verification
// were weakened or skipped.
//
// Against the 1-of-3 a part that did assemble DOES meet the threshold, so
// VerifyOperationMultisig reaches the per-member signature check. Its verdict
// is compared with the single-key verifier (aptos.VerifyOperation) over the
// same member, operation and signature: the two must always agree. A valid
// member signature over baseOp is seeded into the corpus so the oracle has a
// true==true case as well as the common false==false. This is the assertion
// that would catch a skipped or weakened signature check — the threshold
// guard alone cannot see it.
func FuzzAssembleMultisigRejectsGarbage(f *testing.F) {
	xis := fuzzXis(f)
	const n = 3
	op := baseOp()
	keys := make([]*signature.Key, n)
	pubs := make([][]byte, n)
	for i := 0; i < n; i++ {
		keys[i] = fuzzKey(f, xis[i])
		pubs[i] = keys[i].PublicKey()
	}
	mpk, err := aptos.NewMultisig(2, pubs)
	if err != nil {
		f.Fatalf("NewMultisig(2-of-3): %v", err)
	}
	mpk1, err := aptos.NewMultisig(1, pubs)
	if err != nil {
		f.Fatalf("NewMultisig(1-of-3): %v", err)
	}
	// A genuinely valid signature by member 0 over baseOp gives the verdict
	// oracle a true==true case; the corpus seeds it alongside the common
	// correct-length-garbage inputs.
	validPart, err := aptos.SignOperationMember(keys[0], op)
	if err != nil {
		f.Fatalf("SignOperationMember(member 0): %v", err)
	}
	sigLen := make([]byte, aptos.SignatureSize) // correct length, not a valid signature

	f.Add(byte(0), []byte{0x00})
	f.Add(byte(0), sigLen)
	f.Add(byte(0), validPart.Signature) // valid member + valid signature: positive-verdict agreement
	f.Add(byte(0), sigLen[:aptos.SignatureSize-1])
	f.Add(byte(0), append(append([]byte(nil), sigLen...), 0x00))
	f.Add(byte(1), []byte{})
	f.Fuzz(func(t *testing.T, pubSel byte, sigBytes []byte) {
		var pub []byte
		if pubSel&1 == 0 {
			pub = pubs[int(pubSel>>1)%n] // a real member
		} else {
			pub = make([]byte, int(pubSel)) // garbage of attacker-chosen length
		}
		part := multisig.PartialSignature{PublicKey: pub, Signature: sigBytes}
		sig, err := aptos.AssembleMultisig(mpk, []multisig.PartialSignature{part})
		if err != nil {
			if sig != nil {
				t.Fatalf("AssembleMultisig returned a non-nil signature with error %v", err)
			}
			return
		}
		// Assembled with a single signer, verification must fail the 2-of-3
		// threshold whether or not the signature is valid. This is a
		// threshold guard, not a signature check.
		if verr := aptos.VerifyOperationMultisig(mpk, op, sig); verr == nil {
			t.Fatal("a lone signer verified under a 2-of-3 policy")
		}

		// The same accepted part DOES meet the 1-of-3 threshold, so
		// VerifyOperationMultisig now reaches the per-member signature check.
		// Its verdict must agree with the single-key verifier for the same
		// member, operation and signature — the assertion that actually
		// exercises (and guards) signature verification.
		sig1, err := aptos.AssembleMultisig(mpk1, []multisig.PartialSignature{part})
		if err != nil || sig1 == nil {
			t.Fatalf("1-of-3 assembly of an already-validated part failed: err=%v", err)
		}
		multisigOK := aptos.VerifyOperationMultisig(mpk1, op, sig1) == nil
		singleOK := aptos.VerifyOperation(pub, op, sigBytes) == nil
		if multisigOK != singleOK {
			t.Fatalf("1-of-3 multisig verdict %v disagrees with single-key verdict %v", multisigOK, singleOK)
		}
	})
}

// FuzzMultisigDescriptorRoundTrip asserts that for any valid member subset and
// threshold, the canonical descriptor round-trips through ParsePubKey exactly and
// the derived address is deterministic and invariant across the round-trip.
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
		mpk, err := aptos.NewMultisig(threshold, memberPubs)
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
		a1, err := aptos.MultisigAddress(mpk)
		if err != nil {
			t.Fatalf("MultisigAddress(mpk) = %v", err)
		}
		a2, err := aptos.MultisigAddress(parsed)
		if err != nil {
			t.Fatalf("MultisigAddress(parsed) = %v", err)
		}
		if a1 != a2 {
			t.Fatal("MultisigAddress changed across a descriptor round-trip")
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
		p, err := aptos.SignOperationMember(k, op)
		if err != nil {
			f.Fatalf("SignOperationMember: %v", err)
		}
		parts[i] = p
	}
	mpk, err := aptos.NewMultisig(2, pubs)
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
		sig, err := aptos.AssembleMultisig(mpk, picked)
		if err != nil {
			t.Fatalf("AssembleMultisig(distinct parts) = %v", err)
		}
		// Order-independence: the same members in sorted order assemble to the
		// identical canonical encoding.
		sorted := append([]int(nil), chosen...)
		sort.Ints(sorted)
		sortedParts := make([]multisig.PartialSignature, len(sorted))
		for i, idx := range sorted {
			sortedParts[i] = parts[idx]
		}
		sig2, err := aptos.AssembleMultisig(mpk, sortedParts)
		if err != nil {
			t.Fatalf("AssembleMultisig(sorted parts) = %v", err)
		}
		if !bytes.Equal(sig.Bytes(), sig2.Bytes()) {
			t.Fatal("AssembleMultisig is not order-independent")
		}
		// Canonical signature round-trips through ParseSignature.
		reparsed, err := multisig.ParseSignature(sig.Bytes())
		if err != nil {
			t.Fatalf("ParseSignature(assembled) = %v", err)
		}
		if !bytes.Equal(reparsed.Bytes(), sig.Bytes()) {
			t.Fatal("assembled signature Bytes/ParseSignature is not a round-trip")
		}
		// Threshold semantics for the 2-of-3 policy.
		verr := aptos.VerifyOperationMultisig(mpk, op, sig)
		if len(chosen) >= 2 {
			if verr != nil {
				t.Fatalf("threshold met (%d signers) but Verify = %v", len(chosen), verr)
			}
			// One-bit tamper on a present member must fail verification.
			tampered := make([]multisig.PartialSignature, len(picked))
			copy(tampered, picked)
			bad := append([]byte(nil), tampered[0].Signature...)
			bad[0] ^= 0x01
			tampered[0] = multisig.PartialSignature{PublicKey: tampered[0].PublicKey, Signature: bad}
			if terr := aptos.VerifyOperationMultisigParts(mpk, op, tampered); !errors.Is(terr, chainpq.ErrVerification) {
				t.Fatalf("one-bit tamper: err = %v, want chainpq.ErrVerification", terr)
			}
		} else if !errors.Is(verr, multisig.ErrThresholdNotMet) {
			t.Fatalf("threshold short (%d signers): err = %v, want ErrThresholdNotMet", len(chosen), verr)
		}
	})
}
