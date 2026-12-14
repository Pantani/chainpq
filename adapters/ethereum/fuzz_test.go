package ethereum_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sync"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/adapters/ethereum"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/signature"
)

// This file fuzzes the three untrusted-input surfaces of the adapter:
//
//   - Digest (the EIP-712-style envelope encoder): must never panic, must be
//     deterministic, must always return exactly 32 bytes, and must be
//     field-sensitive — flipping any one Operation field changes the digest
//     (domain separation, including the ChainID / VerifyingContract domain so a
//     signature for one chain or contract is not valid for another).
//   - VerifyOperation on untrusted pubKey/sig bytes: must never panic, must
//     report the right length sentinel for wrong-sized inputs, and must never
//     falsely accept — any correct-length but unauthenticated pair verifies as
//     chainpq.ErrVerification, never nil.
//   - The sign -> verify round-trip: a genuine signature verifies, and a
//     one-bit tamper of the operation, signature, or public key is rejected.
//
// The adapter exposes no byte parser/decoder, so there is no Bytes∘Parse
// round-trip to fuzz; the encoder and the verifier are the untrusted surfaces.

const fuzzDigestLen = 32

// fuzzSeedBytes is a fixed, non-secret 32-byte seed for the shared signing key.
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

// sharedKey returns a process-wide fixed ML-DSA-65 key and its public key, built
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
// slice is exhausted, so truncated seeds are deterministic and panic-free.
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

func (r *opReader) u64() uint64 {
	var b [8]byte
	r.fill(b[:])
	return binary.LittleEndian.Uint64(b[:])
}

// opFromBytes maps arbitrary fuzz bytes onto an Operation, reading fields in a
// fixed order so a seed truncated at a boundary leaves the later fields zero.
func opFromBytes(data []byte) ethereum.Operation {
	r := &opReader{data: data}
	var op ethereum.Operation
	op.ChainID = r.u64()
	r.fill(op.VerifyingContract[:])
	r.fill(op.Sender[:])
	op.Nonce = r.u64()
	r.fill(op.CallDataHash[:])
	return op
}

// flipMutations returns one mutation per Operation field guaranteed to change
// the field's value for ANY starting op (a bit flip, not a fixed assignment), so
// each must change the digest regardless of the fuzzer-chosen input.
func flipMutations() []struct {
	name   string
	mutate func(op *ethereum.Operation)
} {
	return []struct {
		name   string
		mutate func(op *ethereum.Operation)
	}{
		{"ChainID", func(op *ethereum.Operation) { op.ChainID ^= 0x01 }},
		{"VerifyingContract", func(op *ethereum.Operation) { op.VerifyingContract[0] ^= 0x01 }},
		{"Sender", func(op *ethereum.Operation) { op.Sender[19] ^= 0x01 }},
		{"Nonce", func(op *ethereum.Operation) { op.Nonce ^= 0x01 }},
		{"CallDataHash", func(op *ethereum.Operation) { op.CallDataHash[0] ^= 0x01 }},
	}
}

// digestSeeds returns corpus blobs truncated at each field boundary (field read
// order: chainID(8), verifyingContract(20)=28, sender(20)=48, nonce(8)=56,
// callDataHash(32)=88) plus all-zero and all-0xFF full-length blobs, so every
// opReader read path is hit deterministically by `go test` without -fuzz.
func digestSeeds() [][]byte {
	boundaries := []int{0, 8, 28, 48, 56, 88}
	seeds := make([][]byte, 0, len(boundaries)+2)
	for _, n := range boundaries {
		seeds = append(seeds, bytes.Repeat([]byte{0xAB}, n))
	}
	seeds = append(seeds, bytes.Repeat([]byte{0x00}, 88))
	seeds = append(seeds, bytes.Repeat([]byte{0xFF}, 88))
	return seeds
}

// FuzzDigest asserts Digest never panics, is deterministic, is exactly 32 bytes,
// and is field-sensitive: flipping any one field changes it.
func FuzzDigest(f *testing.F) {
	for _, s := range digestSeeds() {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		op := opFromBytes(data)

		d1 := ethereum.Digest(op)
		if len(d1) != fuzzDigestLen {
			t.Fatalf("Digest length = %d, want %d", len(d1), fuzzDigestLen)
		}
		if d2 := ethereum.Digest(op); !bytes.Equal(d1, d2) {
			t.Fatalf("Digest not deterministic: %x vs %x", d1, d2)
		}

		for _, m := range flipMutations() {
			mutated := op
			m.mutate(&mutated)
			dm := ethereum.Digest(mutated)
			if len(dm) != fuzzDigestLen {
				t.Fatalf("mutated(%s) digest length = %d, want %d", m.name, len(dm), fuzzDigestLen)
			}
			if bytes.Equal(d1, dm) {
				t.Fatalf("mutating %s did not change the digest (%x)", m.name, dm)
			}
		}
	})
}

// FuzzVerifyOperationUntrusted feeds arbitrary pubKey/sig bytes (and an arbitrary
// operation) to VerifyOperation. It must never panic, must map wrong lengths to
// the documented sentinels, and must never falsely accept.
func FuzzVerifyOperationUntrusted(f *testing.F) {
	_, pub := sharedKey(f)
	f.Add([]byte(nil), []byte(nil), []byte(nil))
	f.Add(make([]byte, ethereum.PubKeySize), make([]byte, ethereum.SignatureSize), []byte{0x01})
	f.Add(pub, make([]byte, ethereum.SignatureSize), bytes.Repeat([]byte{0xAB}, 88))

	f.Fuzz(func(t *testing.T, pubKey, sig, opBytes []byte) {
		op := opFromBytes(opBytes)
		err := ethereum.VerifyOperation(pubKey, op, sig) // must not panic
		switch {
		case len(pubKey) != ethereum.PubKeySize:
			if !errors.Is(err, ethereum.ErrInvalidPubKey) {
				t.Fatalf("pubkey len %d: err = %v, want ErrInvalidPubKey", len(pubKey), err)
			}
		case len(sig) != ethereum.SignatureSize:
			if !errors.Is(err, ethereum.ErrInvalidSignature) {
				t.Fatalf("sig len %d: err = %v, want ErrInvalidSignature", len(sig), err)
			}
		default:
			if !errors.Is(err, chainpq.ErrVerification) {
				t.Fatalf("correct-length unauthenticated input: err = %v, want chainpq.ErrVerification", err)
			}
		}
	})
}

// FuzzSignVerifyRoundTrip signs a fuzzed operation with the shared key and
// asserts: the genuine signature verifies, the returned digest equals Digest(op),
// and a one-bit tamper of the operation, signature, or public key is rejected.
func FuzzSignVerifyRoundTrip(f *testing.F) {
	key, pub := sharedKey(f)
	for _, s := range digestSeeds() {
		f.Add(s, byte(0))
		f.Add(s, byte(1))
		f.Add(s, byte(2))
	}
	f.Fuzz(func(t *testing.T, data []byte, which byte) {
		op := opFromBytes(data)

		sig, digest, err := ethereum.SignOperation(key, op)
		if err != nil {
			t.Fatalf("SignOperation: %v", err)
		}
		if !bytes.Equal(digest, ethereum.Digest(op)) {
			t.Fatalf("returned digest != Digest(op)")
		}
		if len(sig) != ethereum.SignatureSize {
			t.Fatalf("signature length = %d, want %d", len(sig), ethereum.SignatureSize)
		}
		if err := ethereum.VerifyOperation(pub, op, sig); err != nil {
			t.Fatalf("VerifyOperation(genuine): %v", err)
		}

		switch which % 3 {
		case 0:
			tampered := op
			tampered.Nonce ^= 0x01
			if err := ethereum.VerifyOperation(pub, tampered, sig); !errors.Is(err, chainpq.ErrVerification) {
				t.Fatalf("tampered op verified: err = %v, want chainpq.ErrVerification", err)
			}
		case 1:
			bad := append([]byte(nil), sig...)
			bad[int(which)%len(bad)] ^= 0x01
			if err := ethereum.VerifyOperation(pub, op, bad); !errors.Is(err, chainpq.ErrVerification) {
				t.Fatalf("tampered sig verified: err = %v, want chainpq.ErrVerification", err)
			}
		default:
			badPub := append([]byte(nil), pub...)
			badPub[int(which)%len(badPub)] ^= 0x01
			if err := ethereum.VerifyOperation(badPub, op, sig); !errors.Is(err, chainpq.ErrVerification) {
				t.Fatalf("tampered pubkey verified: err = %v, want chainpq.ErrVerification", err)
			}
		}
	})
}
