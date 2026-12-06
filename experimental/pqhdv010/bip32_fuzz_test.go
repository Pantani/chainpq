package pqhdv010

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"github.com/Pantani/chainpq/derivation"
)

// This file fuzzes the hand-rolled BIP-32 core (bip32.go) directly — the one
// piece of in-house key-combination math that replaced btcutil/hdkeychain. The
// public-API fuzzer FuzzDeriveMLDSA65Seed exercises phrase/passphrase parsing;
// these two drive the scalar arithmetic underneath it, so the CKDpriv +
// ModNScalar.Add path is covered in isolation and the invariants a BIP-32 child
// must satisfy are asserted on every reachable input.

// mustHexSeed decodes a hex seed for a corpus entry; it panics on a bad literal
// because the inputs are fixed test constants.
func mustHexSeed(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// FuzzDeriveNode fuzzes the full hardened-path walk (newMaster →
// deriveHardened → combine) over an arbitrary seed and the three
// caller-supplied path levels. It asserts that deriveNode never panics, never
// returns secret bytes alongside an error, and — on success — always yields a
// valid secp256k1 private scalar (exactly 32 bytes, below the group order, and
// nonzero), produced deterministically.
func FuzzDeriveNode(f *testing.F) {
	// A real pinned BIP-39 seed (the all-"abandon" vector) and boundary/edge
	// seeds, each with a mix of in- and out-of-range hardened levels.
	f.Add(mustHexSeed("408b285c123836004f4b8842c89324c1f01382450c0d439af345ba7fc49acf705489c6fc77dbd4e3dc1dd8cc6bc9f043db8ada1e243c4a0eafb290d399480840"), uint32(0), uint32(0), uint32(0))
	f.Add(bytes.Repeat([]byte{0x24}, 32), uint32(60), uint32(1), uint32(7))
	f.Add(make([]byte, minSeedBytes), uint32(1), uint32(2), uint32(3))
	f.Add(make([]byte, maxSeedBytes), hardenedKeyStart-1, hardenedKeyStart-1, hardenedKeyStart-1)
	f.Add(make([]byte, maxSeedBytes), hardenedKeyStart, uint32(0), uint32(0)) // out-of-range level
	f.Add([]byte{0x01, 0x02, 0x03}, uint32(0), uint32(0), uint32(0))          // too-short seed

	f.Fuzz(func(t *testing.T, seed []byte, coin, account, index uint32) {
		params := derivation.Params{CoinType: coin, Scheme: derivation.MLDSA65, Account: account, Index: index}
		got, err := deriveNode(seed, params)
		if err != nil {
			if got != nil {
				t.Fatalf("deriveNode returned bytes with an error: %x", got)
			}
			return
		}
		if len(got) != 32 {
			t.Fatalf("leaf key length = %d, want 32", len(got))
		}
		// A BIP-32 private child must be a usable secp256k1 scalar: in range
		// (no overflow of the group order) and nonzero.
		var s secp256k1.ModNScalar
		if overflow := s.SetByteSlice(got); overflow {
			t.Fatalf("leaf scalar overflows the group order")
		}
		if s.IsZero() {
			t.Fatalf("leaf scalar is zero (not a valid private key)")
		}
		// Same inputs must give the same leaf.
		got2, err2 := deriveNode(seed, params)
		if err2 != nil {
			t.Fatalf("second deriveNode errored: %v", err2)
		}
		if !bytes.Equal(got, got2) {
			t.Fatalf("deriveNode not deterministic: %x vs %x", got, got2)
		}
	})
}

// FuzzCombine fuzzes the scalar addition at the heart of CKDpriv:
// child = (parse256(Il) + kpar) mod n. It asserts combine never panics for any
// Il length or parent scalar, only ever fails with errInvalidChild, and on
// success returns a nonzero child. The success-path cross-check re-applies the
// same SetByteSlice + Add (sharing combine's first-32-byte truncation), so it is
// a consistency check, not an oracle independent of combine; the independent
// byte-parity oracle is TestVectorXi. In production Il is always exactly 32
// bytes, so the truncation never bites.
func FuzzCombine(f *testing.F) {
	f.Add(bytes.Repeat([]byte{0x11}, 32), bytes.Repeat([]byte{0x22}, 32))
	f.Add(bytes.Repeat([]byte{0xFF}, 32), bytes.Repeat([]byte{0x11}, 32)) // Il overflows n
	f.Add([]byte{}, bytes.Repeat([]byte{0x11}, 32))                       // empty Il (==0)
	f.Add(bytes.Repeat([]byte{0xAA}, 48), bytes.Repeat([]byte{0x01}, 8))  // odd lengths

	f.Fuzz(func(t *testing.T, il, kparBytes []byte) {
		var kpar secp256k1.ModNScalar
		kpar.SetByteSlice(kparBytes) // any length/overflow is a fine parent input

		child, err := combine(il, &kpar)
		if err != nil {
			if err != errInvalidChild {
				t.Fatalf("combine error = %v, want errInvalidChild", err)
			}
			return
		}
		if child.IsZero() {
			t.Fatalf("combine returned a zero child without an error")
		}
		// Recompute parse256(Il) + kpar and compare. This re-applies the same
		// SetByteSlice (first-32-byte truncation) + Add that combine uses, so it
		// is a consistency check against combine, not an independent oracle; for
		// a >32-byte Il both sides drop the trailing bytes identically. combine
		// only reaches here when the (truncated) Il did not overflow n.
		var ilNum, want secp256k1.ModNScalar
		if overflow := ilNum.SetByteSlice(il); overflow {
			t.Fatalf("combine accepted an Il that overflows n")
		}
		want = *ilNum.Add(&kpar)
		if !child.Equals(&want) {
			t.Fatal("combine child does not equal parse256(Il) + kpar mod n")
		}
	})
}
