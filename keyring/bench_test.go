package keyring_test

import (
	"testing"

	"github.com/Pantani/chainpq/keyring"
)

// BenchmarkStore measures one full Store cycle: wallet.Restore for the
// fingerprint, PBKDF2-SHA512 derivation, AES-GCM seal, and the atomic
// temp-file write. It is dominated by PBKDF2 at 600,000 iterations.
func BenchmarkStore(b *testing.B) {
	dir := b.TempDir()
	k, err := keyring.Open(dir)
	if err != nil {
		b.Fatalf("Open: %v", err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		name := "bench"
		if _, err := k.Store(name, defaultParams(), testMnemonic, "", []byte("pw")); err != nil {
			b.Fatalf("Store: %v", err)
		}
		if err := k.Delete(name); err != nil {
			b.Fatalf("Delete: %v", err)
		}
	}
}

// BenchmarkLoad measures the Load cycle: PBKDF2-SHA512 derivation,
// AES-GCM open, and wallet.Restore. It is also dominated by PBKDF2.
func BenchmarkLoad(b *testing.B) {
	dir := b.TempDir()
	k, err := keyring.Open(dir)
	if err != nil {
		b.Fatalf("Open: %v", err)
	}
	kek := []byte("pw")
	if _, err := k.Store("bench", defaultParams(), testMnemonic, "", kek); err != nil {
		b.Fatalf("Store: %v", err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		w, _, err := k.Load("bench", kek)
		if err != nil {
			b.Fatalf("Load: %v", err)
		}
		w.Destroy()
	}
}
