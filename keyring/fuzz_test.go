package keyring_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Pantani/chainpq/keyring"
)

// FuzzLoadEntry pushes arbitrary bytes through the entry-file loader
// path. The parser must never panic: every invalid input returns an
// error (ErrCorrupt / ErrBadPassphrase / ErrNameInvalid) and no panic
// leaks across the boundary. The seed corpus covers the common tamper
// points on the Argon2id + XChaCha20-Poly1305 wire shape: argon2id
// time/memory/threads above / below their bounds, and an unknown KDF /
// AEAD algorithm name.
func FuzzLoadEntry(f *testing.F) {
	// Skeletons
	f.Add([]byte("{}"))
	f.Add([]byte(`{"version":1,"metadata":{},"sealed":{}}`))
	f.Add([]byte(`{"version":999}`))
	f.Add([]byte("not json"))
	// Skeleton that passes the top-level gate.
	f.Add([]byte(`{"version":1,"metadata":{"scheme":"ML-DSA-65"},"sealed":{"kdf":{"algorithm":"argon2id","salt":"","time":3,"memory_kib":65536,"threads":4},"aead":{"algorithm":"xchacha20-poly1305","nonce":"","ciphertext":""}}}`))
	// memory-above-ceiling: the loader must reject before Argon2id runs.
	f.Add([]byte(`{"version":1,"metadata":{"scheme":"ML-DSA-65"},"sealed":{"kdf":{"algorithm":"argon2id","salt":"","time":3,"memory_kib":4294967295,"threads":4},"aead":{"algorithm":"xchacha20-poly1305","nonce":"","ciphertext":""}}}`))
	// time-above-ceiling.
	f.Add([]byte(`{"version":1,"metadata":{"scheme":"ML-DSA-65"},"sealed":{"kdf":{"algorithm":"argon2id","salt":"","time":4294967295,"memory_kib":65536,"threads":4},"aead":{"algorithm":"xchacha20-poly1305","nonce":"","ciphertext":""}}}`))
	// threads-above-ceiling.
	f.Add([]byte(`{"version":1,"metadata":{"scheme":"ML-DSA-65"},"sealed":{"kdf":{"algorithm":"argon2id","salt":"","time":3,"memory_kib":65536,"threads":255},"aead":{"algorithm":"xchacha20-poly1305","nonce":"","ciphertext":""}}}`))
	// Unknown KDF name — must land on validateBlob's default branch.
	f.Add([]byte(`{"version":1,"metadata":{"scheme":"ML-DSA-65"},"sealed":{"kdf":{"algorithm":"scrypt","salt":""},"aead":{"algorithm":"xchacha20-poly1305","nonce":"","ciphertext":""}}}`))
	// Versioned wire shape with no unknown fields: reaches the format and
	// derivation checks rather than tripping DisallowUnknownFields early.
	f.Add([]byte(`{"metadata":{"scheme":"ML-DSA-65","format_version":1,"derivation":"pqhd-v0.1.0"},"sealed":{"kdf":{"algorithm":"argon2id","salt":"","time":3,"memory_kib":65536,"threads":4},"aead":{"algorithm":"xchacha20-poly1305","nonce":"","ciphertext":""}}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		dir := privateDir(t)
		k, err := keyring.OpenWithOptions(dir, keyring.Options{NoAudit: true})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		defer k.Close() //nolint:errcheck // release the directory handle each iteration.
		if err := os.WriteFile(filepath.Join(dir, "x.json"), data, 0o600); err != nil {
			t.Fatalf("WriteFile: %v", err)
		}
		// Both Load and Get must terminate without panicking on arbitrary
		// bytes. We do not assert on the error class: ErrCorrupt is the
		// most likely outcome but structurally-valid random bytes that
		// pass the version gate will get further into the decrypt step.
		_, _, _ = k.Load("x", []byte("pw"))
		_, _ = k.Get("x")
	})
}

// FuzzName probes validateName indirectly: any string passed through
// Store, Load, Get, or Delete either succeeds or returns a non-nil
// error, and never panics.
func FuzzName(f *testing.F) {
	f.Add("")
	f.Add("a")
	f.Add("../evil")
	f.Add("a/b")
	f.Add("ação")
	f.Fuzz(func(t *testing.T, name string) {
		k, err := keyring.OpenWithOptions(privateDir(t), keyring.Options{NoAudit: true})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		defer k.Close() //nolint:errcheck // release the directory handle each iteration.
		_, _ = k.Get(name)
		_ = k.Delete(name)
	})
}
