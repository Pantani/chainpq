package keyring_test

import (
	"testing"

	"github.com/Pantani/chainpq/keyring"
)

// BenchmarkStore measures one full Store cycle: wallet.Restore for the
// fingerprint, Argon2id derivation, XChaCha20 seal, and the atomic
// temp-file write. Dominated by Argon2id at the shipped default
// (time=3, memory=64 MiB, threads=4).
func BenchmarkStore(b *testing.B) {
	dir := privateDir(b)
	k, err := keyring.OpenWithOptions(dir, keyring.Options{NoAudit: true})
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

// BenchmarkLoad measures the Load cycle: Argon2id derivation,
// XChaCha20 open, and wallet.Restore. Dominated by Argon2id.
func BenchmarkLoad(b *testing.B) {
	dir := privateDir(b)
	k, err := keyring.OpenWithOptions(dir, keyring.Options{NoAudit: true})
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
