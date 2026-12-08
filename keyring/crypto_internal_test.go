package keyring

import (
	"bytes"
	"errors"
	"testing"
)

// TestSealOpenRoundTrip proves seal + open reproduce the plaintext for
// a non-trivial input, that a wrong KEK fails, and that tampering with
// the AAD after sealing also fails at the tag check.
func TestSealOpenRoundTrip(t *testing.T) {
	t.Parallel()
	pt := []byte("some plaintext bytes")
	kek := []byte("pw")
	aad := []byte(`{"name":"x"}`)
	blob, err := seal(pt, kek, aad)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if blob.KDF.Algorithm != kdfAlgArgon2id {
		t.Fatalf("seal KDF = %q, want %q", blob.KDF.Algorithm, kdfAlgArgon2id)
	}
	if blob.AEAD.Algorithm != aeadAlgXChaCha20Poly1305 {
		t.Fatalf("seal AEAD = %q, want %q", blob.AEAD.Algorithm, aeadAlgXChaCha20Poly1305)
	}
	got, err := open(blob, kek, aad)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatalf("round-trip mismatch: %q vs %q", got, pt)
	}
	if _, err := open(blob, []byte("other"), aad); !errors.Is(err, ErrBadPassphrase) {
		t.Fatalf("open wrong kek: err = %v, want ErrBadPassphrase", err)
	}
	if _, err := open(blob, kek, []byte(`{"name":"y"}`)); !errors.Is(err, ErrBadPassphrase) {
		t.Fatalf("open wrong aad: err = %v, want ErrBadPassphrase", err)
	}
}

// TestValidateBlob walks every error branch of validateBlob by mutating
// one field of a freshly sealed blob at a time. The happy path is
// implicit in TestSealOpenRoundTrip.
func TestValidateBlob(t *testing.T) {
	t.Parallel()
	seed, err := seal([]byte("x"), []byte("pw"), []byte("aad"))
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	cases := []struct {
		name string
		mut  func(sealedBlob) sealedBlob
	}{
		{"kdf-algo-unknown", func(b sealedBlob) sealedBlob { b.KDF.Algorithm = "md5"; return b }},
		{"aead-algo", func(b sealedBlob) sealedBlob { b.AEAD.Algorithm = "rot13"; return b }},
		{"salt-len", func(b sealedBlob) sealedBlob { b.KDF.Salt = b.KDF.Salt[:argon2SaltLen-1]; return b }},
		{"nonce-len", func(b sealedBlob) sealedBlob { b.AEAD.Nonce = b.AEAD.Nonce[:xchachaNonceLen-1]; return b }},
		{"time-zero", func(b sealedBlob) sealedBlob { b.KDF.Time = 0; return b }},
		{"time-above-max", func(b sealedBlob) sealedBlob { b.KDF.Time = argon2TimeMax + 1; return b }},
		{"memory-below-min", func(b sealedBlob) sealedBlob { b.KDF.Memory = argon2MemMinKiB - 1; return b }},
		{"memory-above-max", func(b sealedBlob) sealedBlob { b.KDF.Memory = argon2MemMaxKiB + 1; return b }},
		{"threads-zero", func(b sealedBlob) sealedBlob { b.KDF.Threads = 0; return b }},
		{"threads-above-max", func(b sealedBlob) sealedBlob { b.KDF.Threads = argon2ThreadsMax + 1; return b }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b := tc.mut(cloneBlob(seed))
			if err := validateBlob(b); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("validateBlob err = %v, want ErrCorrupt", err)
			}
			if _, err := open(b, []byte("pw"), []byte("aad")); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("open err = %v, want ErrCorrupt", err)
			}
		})
	}
}

// cloneBlob returns a deep copy of b so the mutating test cases do not
// clobber each other's slice fields.
func cloneBlob(b sealedBlob) sealedBlob {
	return sealedBlob{
		KDF: kdfParams{
			Algorithm: b.KDF.Algorithm,
			Salt:      append([]byte(nil), b.KDF.Salt...),
			Time:      b.KDF.Time,
			Memory:    b.KDF.Memory,
			Threads:   b.KDF.Threads,
		},
		AEAD: aeadParams{
			Algorithm:  b.AEAD.Algorithm,
			Nonce:      append([]byte(nil), b.AEAD.Nonce...),
			Ciphertext: append([]byte(nil), b.AEAD.Ciphertext...),
		},
	}
}

// TestSealIsUnique proves two seals of the same plaintext under the
// same KEK differ: a fresh salt and nonce are drawn every time.
func TestSealIsUnique(t *testing.T) {
	t.Parallel()
	a, err := seal([]byte("hi"), []byte("pw"), nil)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	b, err := seal([]byte("hi"), []byte("pw"), nil)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if bytes.Equal(a.KDF.Salt, b.KDF.Salt) {
		t.Fatalf("salts repeated across seals")
	}
	if bytes.Equal(a.AEAD.Nonce, b.AEAD.Nonce) {
		t.Fatalf("nonces repeated across seals")
	}
	if bytes.Equal(a.AEAD.Ciphertext, b.AEAD.Ciphertext) {
		t.Fatalf("ciphertexts repeated across seals")
	}
}

// TestNewXChaChaRejectsBadKey proves newXChaCha reports an error when
// dek is not 32 bytes. Unreachable from the public API (Argon2id's
// output is always dekLen bytes) but the guard earns its coverage.
func TestNewXChaChaRejectsBadKey(t *testing.T) {
	t.Parallel()
	if _, err := newXChaCha([]byte{1, 2, 3}); err == nil {
		t.Fatal("newXChaCha short key: want error, got nil")
	}
}
