package wallet_test

import (
	"testing"

	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/wallet"
)

// benchMnemonic24 is a valid 24-word BIP-39 mnemonic (public test vector, not
// secret) used to benchmark Restore and Sign.
const benchMnemonic24 = "abandon abandon abandon abandon abandon abandon abandon abandon " +
	"abandon abandon abandon abandon abandon abandon abandon abandon " +
	"abandon abandon abandon abandon abandon abandon abandon art"

// benchMessage is the fixed payload signed in BenchmarkSign.
var benchMessage = []byte("chainpq wallet benchmark message")

// benchParams is the derivation scope shared by the wallet benchmarks.
var benchParams = derivation.Params{CoinType: 60, Scheme: derivation.MLDSA65, Account: 1, Index: 7}

// BenchmarkCreate measures a full wallet creation: fresh mnemonic, PQHD
// derivation, and ML-DSA-65 key generation.
func BenchmarkCreate(b *testing.B) {
	b.ReportAllocs()
	for range b.N {
		w, err := wallet.Create("TREZOR", benchParams)
		if err != nil {
			b.Fatal(err)
		}
		w.Destroy()
	}
}

// BenchmarkRestore measures restoring a wallet from a known mnemonic: derivation
// plus key generation, without the entropy read.
func BenchmarkRestore(b *testing.B) {
	b.ReportAllocs()
	for range b.N {
		w, err := wallet.Restore(benchMnemonic24, "TREZOR", benchParams)
		if err != nil {
			b.Fatal(err)
		}
		w.Destroy()
	}
}

// BenchmarkSign measures signing through the wallet handle.
func BenchmarkSign(b *testing.B) {
	w, err := wallet.Restore(benchMnemonic24, "TREZOR", benchParams)
	if err != nil {
		b.Fatal(err)
	}
	defer w.Destroy()
	b.ReportAllocs()
	for range b.N {
		if _, err := w.Sign(benchMessage, nil); err != nil {
			b.Fatal(err)
		}
	}
}
