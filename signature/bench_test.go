package signature_test

import (
	"encoding/hex"
	"testing"

	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/signature"
)

// benchXiHex is a fixed 32-byte ML-DSA-65 xi (a public PQHD test vector, not
// secret) so key construction benchmarks avoid re-running derivation.
const benchXiHex = "697e4b5b98e2895499e18d47cfa0b3c22d3511572d5cc2cb09a4a11a58aa0f3b"

// benchMessage is the fixed payload signed and verified in the benchmarks.
var benchMessage = []byte("chainpq ml-dsa-65 benchmark message")

// benchXi decodes benchXiHex, failing the benchmark if the fixture is malformed.
func benchXi(b *testing.B) []byte {
	b.Helper()
	xi, err := hex.DecodeString(benchXiHex)
	if err != nil {
		b.Fatal(err)
	}
	return xi
}

// benchKey builds the ML-DSA-65 key used across the signing benchmarks.
func benchKey(b *testing.B) *signature.Key {
	b.Helper()
	key, err := signature.NewFromSeed(derivation.MLDSA65, benchXi(b))
	if err != nil {
		b.Fatal(err)
	}
	return key
}

// BenchmarkNewMLDSA65FromSeed measures ML-DSA-65 key generation from a 32-byte
// xi (ML-DSA.KeyGen_internal).
func BenchmarkNewMLDSA65FromSeed(b *testing.B) {
	xi := benchXi(b)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := signature.NewFromSeed(derivation.MLDSA65, xi); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkSign measures randomized ML-DSA-65 signing (3309-byte signature).
func BenchmarkSign(b *testing.B) {
	key := benchKey(b)
	b.ReportAllocs()
	for b.Loop() {
		if _, err := key.Sign(benchMessage, nil); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkVerifyMLDSA65 measures ML-DSA-65 verification of a valid signature.
func BenchmarkVerifyMLDSA65(b *testing.B) {
	key := benchKey(b)
	pub := key.PublicKey()
	sig, err := key.Sign(benchMessage, nil)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if err := signature.Verify(derivation.MLDSA65, pub, benchMessage, sig, nil); err != nil {
			b.Fatal(err)
		}
	}
}
