package nearnep649_test

import (
	"testing"

	"github.com/Pantani/chainpq/experimental/nearnep649"
)

const benchMnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

func BenchmarkDeriveMLDSA65Seed(b *testing.B) {
	for i := 0; i < b.N; i++ {
		if _, err := nearnep649.DeriveMLDSA65Seed(benchMnemonic, "", 0); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDeriveKey(b *testing.B) {
	for i := 0; i < b.N; i++ {
		if _, err := nearnep649.DeriveKey(benchMnemonic, "", 0); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAccountKeyHash(b *testing.B) {
	key, err := nearnep649.DeriveKey(benchMnemonic, "", 0)
	if err != nil {
		b.Fatal(err)
	}
	pub := key.PublicKey()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := nearnep649.AccountKeyHash(pub); err != nil {
			b.Fatal(err)
		}
	}
}
