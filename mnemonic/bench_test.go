package mnemonic_test

import (
	"testing"

	"github.com/Pantani/chainpq/mnemonic"
)

// benchMnemonic24 is a valid 24-word BIP-39 mnemonic (public test vector, not
// secret) used to benchmark ToSeed without regenerating entropy each iteration.
const benchMnemonic24 = "abandon abandon abandon abandon abandon abandon abandon abandon " +
	"abandon abandon abandon abandon abandon abandon abandon abandon " +
	"abandon abandon abandon abandon abandon abandon abandon art"

// BenchmarkNewMnemonic24 measures fresh 24-word mnemonic generation, including
// the crypto/rand entropy read and checksum computation.
func BenchmarkNewMnemonic24(b *testing.B) {
	b.ReportAllocs()
	for range b.N {
		if _, err := mnemonic.NewMnemonic24(); err != nil {
			b.Fatal(err)
		}
	}
}

// BenchmarkToSeed measures the PBKDF2-HMAC-SHA512 (2048 iterations) seed
// derivation, the dominant cost of restoring a wallet.
func BenchmarkToSeed(b *testing.B) {
	b.ReportAllocs()
	for range b.N {
		if _, err := mnemonic.ToSeed(benchMnemonic24, "TREZOR"); err != nil {
			b.Fatal(err)
		}
	}
}
