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
// leaks across the boundary. The test writes the fuzz input to a
// well-named entry file and invokes Load. The seed corpus covers both
// v1 (phase-1) and v2 (phase-2) wire shapes, including the common
// tamper points: iters above / below the PBKDF2 bounds, argon2id
// time/memory/threads above / below their bounds, and an unknown KDF
// / AEAD algorithm name.
func FuzzLoadEntry(f *testing.F) {
	// Skeletons
	f.Add([]byte("{}"))
	f.Add([]byte(`{"version":1,"metadata":{},"sealed":{}}`))
	f.Add([]byte(`{"version":2,"metadata":{},"sealed":{}}`))
	f.Add([]byte(`{"version":999}`))
	f.Add([]byte("not json"))
	// v1 skeleton that passes the top-level gate.
	f.Add([]byte(`{"version":1,"metadata":{"scheme":"ML-DSA-65"},"sealed":{"kdf":{"algorithm":"pbkdf2-sha512","iters":1,"salt":""},"aead":{"algorithm":"aes-256-gcm","nonce":"","ciphertext":""}}}`))
	// v1 iters-above-ceiling: the loader must reject before PBKDF2 runs.
	f.Add([]byte(`{"version":1,"metadata":{"scheme":"ML-DSA-65"},"sealed":{"kdf":{"algorithm":"pbkdf2-sha512","iters":2147483647,"salt":""},"aead":{"algorithm":"aes-256-gcm","nonce":"","ciphertext":""}}}`))
	// v2 skeleton that passes the top-level gate.
	f.Add([]byte(`{"version":2,"metadata":{"scheme":"ML-DSA-65"},"sealed":{"kdf":{"algorithm":"argon2id","salt":"","time":3,"memory_kib":65536,"threads":4},"aead":{"algorithm":"xchacha20-poly1305","nonce":"","ciphertext":""}}}`))
	// v2 memory-above-ceiling: the loader must reject before Argon2id runs.
	f.Add([]byte(`{"version":2,"metadata":{"scheme":"ML-DSA-65"},"sealed":{"kdf":{"algorithm":"argon2id","salt":"","time":3,"memory_kib":4294967295,"threads":4},"aead":{"algorithm":"xchacha20-poly1305","nonce":"","ciphertext":""}}}`))
	// v2 time-above-ceiling.
	f.Add([]byte(`{"version":2,"metadata":{"scheme":"ML-DSA-65"},"sealed":{"kdf":{"algorithm":"argon2id","salt":"","time":4294967295,"memory_kib":65536,"threads":4},"aead":{"algorithm":"xchacha20-poly1305","nonce":"","ciphertext":""}}}`))
	// v2 threads-above-ceiling.
	f.Add([]byte(`{"version":2,"metadata":{"scheme":"ML-DSA-65"},"sealed":{"kdf":{"algorithm":"argon2id","salt":"","time":3,"memory_kib":65536,"threads":255},"aead":{"algorithm":"xchacha20-poly1305","nonce":"","ciphertext":""}}}`))
	// Unknown KDF name — must land on the open() default branch.
	f.Add([]byte(`{"version":2,"metadata":{"scheme":"ML-DSA-65"},"sealed":{"kdf":{"algorithm":"scrypt","salt":""},"aead":{"algorithm":"xchacha20-poly1305","nonce":"","ciphertext":""}}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		dir := t.TempDir()
		k, err := keyring.OpenWithOptions(dir, keyring.Options{NoAudit: true})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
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
		k, err := keyring.OpenWithOptions(t.TempDir(), keyring.Options{NoAudit: true})
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		_, _ = k.Get(name)
		_ = k.Delete(name)
	})
}
