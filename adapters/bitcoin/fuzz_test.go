package bitcoin_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sync"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/adapters/bitcoin"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/signature"
)

// This file fuzzes the three untrusted-input surfaces of the adapter:
//
//   - Digest (the prototype sighash encoder): must never panic, must be
//     deterministic, must always return exactly wantDigestLen bytes, and must be
//     field-sensitive — flipping any single Operation field changes the digest
//     (the domain-separation property the preimage layout exists to provide).
//   - VerifyOperation on untrusted pubKey/sig bytes: must never panic, must
//     report the right length sentinel for wrong-sized inputs, and must never
//     falsely accept — any correct-length but unauthenticated pair verifies as
//     chainpq.ErrVerification, never nil.
//   - The sign -> verify round-trip: a genuine signature verifies, and a
//     one-bit tamper of the operation, signature, or public key is rejected
//     with chainpq.ErrVerification.
//
// The adapter exposes no byte parser/decoder (Operation is a fixed struct with
// no Parse/Bytes pair), so there is no Bytes∘Parse round-trip to fuzz; the
// encoder and the verifier are the untrusted surfaces.

// fuzzSeed is a fixed, non-secret 32-byte seed used to build the one signing key
// shared across the sign/verify fuzz iterations. A real xi is secret; this is a
// deterministic constant so the fuzzer never pays for key generation per call.
func fuzzSeedBytes() []byte {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	return seed
}

var (
	sharedKeyOnce sync.Once
	sharedKeyVal  *signature.Key
	sharedPubVal  []byte
)

// sharedKey returns a process-wide fixed ML-DSA-65 key and its public key. Built
// once so sign/verify fuzzing does not regenerate a key on every input.
func sharedKey(tb testing.TB) (*signature.Key, []byte) {
	tb.Helper()
	sharedKeyOnce.Do(func() {
		k, err := signature.NewFromSeed(derivation.MLDSA65, fuzzSeedBytes())
		if err != nil {
			panic("fuzz: build shared key: " + err.Error())
		}
		sharedKeyVal = k
		sharedPubVal = k.PublicKey()
	})
	return sharedKeyVal, sharedPubVal
}

// opReader fills Operation fields from a byte slice, returning zero once the
// slice is exhausted. This makes every truncated seed deterministic: a blob cut
// off at a field boundary leaves every later field zero, so each field's read
// path is exercised without panicking.
type opReader struct {
	data []byte
	pos  int
}

func (r *opReader) u8() byte {
	if r.pos >= len(r.data) {
		return 0
	}
	b := r.data[r.pos]
	r.pos++
	return b
}

func (r *opReader) fill(dst []byte) {
	for i := range dst {
		dst[i] = r.u8()
	}
}

func (r *opReader) u32() uint32 {
	var b [4]byte
	r.fill(b[:])
	return binary.LittleEndian.Uint32(b[:])
}

func (r *opReader) u64() uint64 {
	var b [8]byte
	r.fill(b[:])
	return binary.LittleEndian.Uint64(b[:])
}

// opFromBytes maps arbitrary fuzz bytes onto an Operation, reading fields in the
// documented preimage order so that a seed truncated at a field boundary leaves
// exactly the later fields zero.
func opFromBytes(data []byte) bitcoin.Operation {
	r := &opReader{data: data}
	var op bitcoin.Operation
	r.fill(op.NetworkMagic[:])
	r.fill(op.PrevTxID[:])
	op.PrevVout = r.u32()
	r.fill(op.ScriptHash[:])
	op.Amount = r.u64()
	op.Sequence = r.u32()
	op.LockTime = r.u32()
	return op
}

// digestSeeds returns corpus blobs truncated at each preimage field boundary
// (0, 4, 36, 40, 72, 80, 84, 88 bytes) plus all-0xFF of full length, so every
// opReader read path is hit deterministically by `go test` without -fuzz.
func digestSeeds() [][]byte {
	// Preimage field boundaries, cumulative: magic(4), +prevTxID(32)=36,
	// +prevVout(4)=40, +scriptHash(32)=72, +amount(8)=80, +sequence(4)=84,
	// +lockTime(4)=88.
	boundaries := []int{0, 4, 36, 40, 72, 80, 84, 88}
	seeds := make([][]byte, 0, len(boundaries)+2)
	for _, n := range boundaries {
		seeds = append(seeds, bytes.Repeat([]byte{0xAB}, n))
	}
	seeds = append(seeds, bytes.Repeat([]byte{0x00}, 88))
	seeds = append(seeds, bytes.Repeat([]byte{0xFF}, 88))
	return seeds
}

// flipMutations returns one mutation per Operation field that is guaranteed to
// change the field's value for ANY starting op (it flips a bit rather than
// assigning a fixed constant, unlike the baseOp-relative fieldMutations in the
// main test file). Each must therefore change the digest regardless of the
// fuzzer-chosen input.
func flipMutations() []struct {
	name   string
	mutate func(op *bitcoin.Operation)
} {
	return []struct {
		name   string
		mutate func(op *bitcoin.Operation)
	}{
		{"NetworkMagic", func(op *bitcoin.Operation) { op.NetworkMagic[0] ^= 0x01 }},
		{"PrevTxID", func(op *bitcoin.Operation) { op.PrevTxID[0] ^= 0x01 }},
		{"PrevVout", func(op *bitcoin.Operation) { op.PrevVout ^= 0x01 }},
		{"ScriptHash", func(op *bitcoin.Operation) { op.ScriptHash[31] ^= 0x01 }},
		{"Amount", func(op *bitcoin.Operation) { op.Amount ^= 0x01 }},
		{"Sequence", func(op *bitcoin.Operation) { op.Sequence ^= 0x01 }},
		{"LockTime", func(op *bitcoin.Operation) { op.LockTime ^= 0x01 }},
	}
}

// FuzzDigest asserts Digest never panics, is deterministic, has the fixed
// 32-byte length, and is field-sensitive: flipping any one field changes it.
func FuzzDigest(f *testing.F) {
	for _, s := range digestSeeds() {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		op := opFromBytes(data)

		d1 := bitcoin.Digest(op)
		if len(d1) != wantDigestLen {
			t.Fatalf("Digest length = %d, want %d", len(d1), wantDigestLen)
		}
		// Determinism: a second call over the same op yields identical bytes.
		if d2 := bitcoin.Digest(op); !bytes.Equal(d1, d2) {
			t.Fatalf("Digest not deterministic: %x vs %x", d1, d2)
		}

		// Domain separation: each single-field bit-flip must change the digest.
		for _, m := range flipMutations() {
			mutated := op // array fields copy by value
			m.mutate(&mutated)
			dm := bitcoin.Digest(mutated)
			if len(dm) != wantDigestLen {
				t.Fatalf("mutated(%s) digest length = %d, want %d", m.name, len(dm), wantDigestLen)
			}
			if bytes.Equal(d1, dm) {
				t.Fatalf("mutating %s did not change the digest (%x)", m.name, dm)
			}
		}
	})
}

// FuzzVerifyOperationUntrusted feeds arbitrary pubKey/sig bytes (and an
// arbitrary operation) to VerifyOperation. It must never panic, must map wrong
// lengths to the documented sentinels, and must never falsely accept: a
// correct-length but unauthenticated pair verifies as chainpq.ErrVerification.
func FuzzVerifyOperationUntrusted(f *testing.F) {
	_, pub := sharedKey(f)
	// Seeds: empty, correct-length-but-random pub/sig, and a valid pubkey paired
	// with a random (correct-length) signature.
	f.Add([]byte(nil), []byte(nil), []byte(nil))
	f.Add(make([]byte, bitcoin.PubKeySize), make([]byte, bitcoin.SignatureSize), []byte{0x01})
	f.Add(pub, make([]byte, bitcoin.SignatureSize), bytes.Repeat([]byte{0xAB}, 88))

	f.Fuzz(func(t *testing.T, pubKey, sig, opBytes []byte) {
		op := opFromBytes(opBytes)
		err := bitcoin.VerifyOperation(pubKey, op, sig) // must not panic
		switch {
		case len(pubKey) != bitcoin.PubKeySize:
			if !errors.Is(err, bitcoin.ErrInvalidPubKey) {
				t.Fatalf("pubkey len %d: err = %v, want ErrInvalidPubKey", len(pubKey), err)
			}
		case len(sig) != bitcoin.SignatureSize:
			if !errors.Is(err, bitcoin.ErrInvalidSignature) {
				t.Fatalf("sig len %d: err = %v, want ErrInvalidSignature", len(sig), err)
			}
		default:
			// Correct lengths but no genuine signature over this op: the only
			// acceptable outcome is a verification failure. A nil here would be a
			// catastrophic false accept.
			if !errors.Is(err, chainpq.ErrVerification) {
				t.Fatalf("correct-length unauthenticated input: err = %v, want chainpq.ErrVerification", err)
			}
		}
	})
}

// FuzzSignVerifyRoundTrip signs a fuzzed operation with the shared key and
// asserts: the genuine signature verifies, the returned digest equals Digest(op),
// and a one-bit tamper of the operation, the signature, or the public key is
// rejected with chainpq.ErrVerification.
func FuzzSignVerifyRoundTrip(f *testing.F) {
	key, pub := sharedKey(f)
	for _, s := range digestSeeds() {
		f.Add(s, byte(0))
		f.Add(s, byte(1))
		f.Add(s, byte(2))
	}
	f.Fuzz(func(t *testing.T, data []byte, which byte) {
		op := opFromBytes(data)

		sig, digest, err := bitcoin.SignOperation(key, op)
		if err != nil {
			t.Fatalf("SignOperation: %v", err)
		}
		if !bytes.Equal(digest, bitcoin.Digest(op)) {
			t.Fatalf("returned digest != Digest(op)")
		}
		if len(sig) != bitcoin.SignatureSize {
			t.Fatalf("signature length = %d, want %d", len(sig), bitcoin.SignatureSize)
		}
		// Genuine signature verifies.
		if err := bitcoin.VerifyOperation(pub, op, sig); err != nil {
			t.Fatalf("VerifyOperation(genuine): %v", err)
		}

		// A one-bit tamper on one of the three inputs must break verification.
		switch which % 3 {
		case 0:
			// Tamper the operation: flipping any field changes the signed digest.
			tampered := op
			tampered.Sequence ^= 0x01
			if err := bitcoin.VerifyOperation(pub, tampered, sig); !errors.Is(err, chainpq.ErrVerification) {
				t.Fatalf("tampered op verified: err = %v, want chainpq.ErrVerification", err)
			}
		case 1:
			// Tamper the signature.
			bad := append([]byte(nil), sig...)
			bad[int(which)%len(bad)] ^= 0x01
			if err := bitcoin.VerifyOperation(pub, op, bad); !errors.Is(err, chainpq.ErrVerification) {
				t.Fatalf("tampered sig verified: err = %v, want chainpq.ErrVerification", err)
			}
		default:
			// Tamper the public key (a copy, never the shared handle's bytes).
			badPub := append([]byte(nil), pub...)
			badPub[int(which)%len(badPub)] ^= 0x01
			if err := bitcoin.VerifyOperation(badPub, op, sig); !errors.Is(err, chainpq.ErrVerification) {
				t.Fatalf("tampered pubkey verified: err = %v, want chainpq.ErrVerification", err)
			}
		}
	})
}
