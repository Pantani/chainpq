//go:build liboqs

package liboqs_test

// Comparative benchmarks: chainpq's stdlib crypto/mldsa vs liboqs, same machine,
// for keygen / sign / verify across ML-DSA-44/65/87. These are latency
// microbenchmarks, not throughput or security claims: chainpq keygen expands a
// fixed seed while liboqs keygen also draws randomness, and signing is hedged on
// both sides. Run: go test -tags=liboqs -run=^$ -bench=. ./...

import (
	"testing"

	"github.com/Pantani/chainpq/interop/liboqs"
	"github.com/Pantani/chainpq/signature"
)

func BenchmarkKeygen(b *testing.B) {
	for _, s := range schemes {
		seed := fixedSeed(byte(s.oqs))
		b.Run("chainpq/"+s.name, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_, _ = signature.NewFromSeed(s.ch, seed)
			}
		})
		b.Run("liboqs/"+s.name, func(b *testing.B) {
			pk := make([]byte, liboqs.PKLen(s.oqs))
			sk := make([]byte, liboqs.SKLen(s.oqs))
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				liboqs.Keypair(s.oqs, pk, sk)
			}
		})
	}
}

func BenchmarkSign(b *testing.B) {
	for _, s := range schemes {
		key, err := signature.NewFromSeed(s.ch, fixedSeed(byte(s.oqs)))
		if err != nil {
			b.Fatal(err)
		}
		b.Run("chainpq/"+s.name, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_, _ = key.Sign(testMsg, nil)
			}
		})
		b.Run("liboqs/"+s.name, func(b *testing.B) {
			pk := make([]byte, liboqs.PKLen(s.oqs))
			sk := make([]byte, liboqs.SKLen(s.oqs))
			sig := make([]byte, liboqs.SigLen(s.oqs))
			liboqs.Keypair(s.oqs, pk, sk)
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				liboqs.Sign(s.oqs, sig, testMsg, nil, sk)
			}
		})
	}
}

func BenchmarkVerify(b *testing.B) {
	for _, s := range schemes {
		key, err := signature.NewFromSeed(s.ch, fixedSeed(byte(s.oqs)))
		if err != nil {
			b.Fatal(err)
		}
		pk := key.PublicKey()
		sig, err := key.Sign(testMsg, nil)
		if err != nil {
			b.Fatal(err)
		}
		b.Run("chainpq/"+s.name, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_ = signature.Verify(s.ch, pk, testMsg, sig, nil)
			}
		})
		// liboqs verifies its own keypair+signature (a chainpq sig would verify
		// identically; this keeps the liboqs path self-contained).
		opk, osig, ok := liboqs.KeypairSign(s.oqs, testMsg, nil)
		if !ok {
			b.Fatal("liboqs keygen+sign failed")
		}
		b.Run("liboqs/"+s.name, func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				liboqs.Verify(s.oqs, opk, testMsg, osig, nil)
			}
		})
	}
}
