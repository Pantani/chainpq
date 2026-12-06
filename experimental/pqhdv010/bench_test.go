package pqhdv010_test

import (
	"testing"

	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/experimental/pqhdv010"
)

// benchMnemonic24 is a valid 24-word BIP-39 mnemonic (public test vector, not
// secret) used to benchmark the full PQHD v0.1.0 derivation.
const benchMnemonic24 = "abandon abandon abandon abandon abandon abandon abandon abandon " +
	"abandon abandon abandon abandon abandon abandon abandon abandon " +
	"abandon abandon abandon abandon abandon abandon abandon art"

// BenchmarkDeriveMLDSA65Seed measures the complete xi derivation: BIP-39 seed,
// the hardened BIP-32 path, BIP-85 entropy, and the SHAKE256 expansion.
func BenchmarkDeriveMLDSA65Seed(b *testing.B) {
	params := derivation.Params{CoinType: 60, Scheme: derivation.MLDSA65, Account: 1, Index: 7}
	b.ReportAllocs()
	for range b.N {
		if _, err := pqhdv010.DeriveMLDSA65Seed(benchMnemonic24, "TREZOR", params); err != nil {
			b.Fatal(err)
		}
	}
}
