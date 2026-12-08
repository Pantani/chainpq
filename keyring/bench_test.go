package keyring_test

import (
	"testing"

	"github.com/Pantani/chainpq/keyring"
)

// BenchmarkStoreV2 measures one full Store cycle under the v2 recipe:
// wallet.Restore for the fingerprint, Argon2id derivation, XChaCha20
// seal, and the atomic temp-file write. Dominated by Argon2id at the
// shipped default (time=3, memory=64 MiB, threads=4).
func BenchmarkStoreV2(b *testing.B) {
	dir := b.TempDir()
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

// BenchmarkLoadV2 measures the Load cycle under the v2 recipe:
// Argon2id derivation, XChaCha20 open, and wallet.Restore. Dominated
// by Argon2id.
func BenchmarkLoadV2(b *testing.B) {
	dir := b.TempDir()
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

// BenchmarkUpgradeV1toV2 measures the one-shot migration cost: reading
// a v1 entry, deriving under PBKDF2-SHA512, decrypting under AES-GCM,
// deriving under Argon2id, and resealing with XChaCha20. It is the
// cost an operator pays once per entry when running `chainpq keyring
// upgrade NAME`.
func BenchmarkUpgradeV1toV2(b *testing.B) {
	kek := []byte("pw")
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		b.StopTimer()
		dir := b.TempDir()
		k, err := keyring.OpenWithOptions(dir, keyring.Options{NoAudit: true})
		if err != nil {
			b.Fatalf("Open: %v", err)
		}
		writeV1EntryBench(b, dir, "legacy", testMnemonic, kek)
		b.StartTimer()
		if _, err := k.Rekey("legacy", kek, kek); err != nil {
			b.Fatalf("Rekey: %v", err)
		}
	}
}
