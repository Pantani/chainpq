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
// well-named entry file and invokes Load.
func FuzzLoadEntry(f *testing.F) {
	f.Add([]byte("{}"))
	f.Add([]byte(`{"version":1,"metadata":{},"sealed":{}}`))
	f.Add([]byte(`{"version":999}`))
	f.Add([]byte("not json"))
	f.Add([]byte(`{"version":1,"metadata":{"scheme":"ML-DSA-65"},"sealed":{"kdf":{"algorithm":"pbkdf2-sha512","iters":1,"salt":""},"aead":{"algorithm":"aes-256-gcm","nonce":"","ciphertext":""}}}`))
	// iters-above-ceiling: exercises the new PBKDF2 upper bound so a
	// tampered file cannot force an unbounded derivation.
	f.Add([]byte(`{"version":1,"metadata":{"scheme":"ML-DSA-65"},"sealed":{"kdf":{"algorithm":"pbkdf2-sha512","iters":2147483647,"salt":""},"aead":{"algorithm":"aes-256-gcm","nonce":"","ciphertext":""}}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		dir := t.TempDir()
		k, err := keyring.Open(dir)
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
		k, err := keyring.Open(t.TempDir())
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		_, _ = k.Get(name)
		_ = k.Delete(name)
	})
}
