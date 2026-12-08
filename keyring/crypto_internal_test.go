package keyring

import (
	"bytes"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha512"
	"errors"
	"testing"
)

// TestSealOpenRoundTrip proves seal + open reproduce the plaintext for
// a non-trivial input, that a wrong KEK fails, and that tampering with
// the AAD after sealing also fails at the tag check. The seal path is
// the v2 recipe (Argon2id + XChaCha20-Poly1305).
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

// TestValidateBlobV2 walks every error branch of validateBlobV2 by
// mutating one field of a freshly sealed v2 blob at a time. The happy
// path is implicit in TestSealOpenRoundTrip.
func TestValidateBlobV2(t *testing.T) {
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
			if tc.name == "kdf-algo-unknown" {
				// Dispatch at the open() top-level branches on
				// KDF.Algorithm; an unknown algorithm bypasses
				// validateBlobV2 and returns ErrCorrupt directly.
				if _, err := open(b, []byte("pw"), []byte("aad")); !errors.Is(err, ErrCorrupt) {
					t.Fatalf("open err = %v, want ErrCorrupt", err)
				}
				return
			}
			if err := validateBlobV2(b); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("validateBlobV2 err = %v, want ErrCorrupt", err)
			}
			if _, err := open(b, []byte("pw"), []byte("aad")); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("open err = %v, want ErrCorrupt", err)
			}
		})
	}
}

// TestValidateBlobV1 walks every error branch of validateBlobV1 by
// hand-rolling a v1 blob (Store never writes v1 any more) and mutating
// one field at a time. The happy path is implicit in
// TestOpenV1RoundTrip.
func TestValidateBlobV1(t *testing.T) {
	t.Parallel()
	seed := seedV1Blob(t, []byte("pw"), []byte("aad"), []byte("hi"))
	cases := []struct {
		name string
		mut  func(sealedBlob) sealedBlob
	}{
		{"aead-algo", func(b sealedBlob) sealedBlob { b.AEAD.Algorithm = "rot13"; return b }},
		{"salt-len", func(b sealedBlob) sealedBlob { b.KDF.Salt = b.KDF.Salt[:pbkdf2SaltLen-1]; return b }},
		{"nonce-len", func(b sealedBlob) sealedBlob { b.AEAD.Nonce = b.AEAD.Nonce[:gcmNonceLen-1]; return b }},
		{"iters-zero", func(b sealedBlob) sealedBlob { b.KDF.Iters = 0; return b }},
		{"iters-below-min", func(b sealedBlob) sealedBlob { b.KDF.Iters = pbkdf2ItersMin - 1; return b }},
		{"iters-above-max", func(b sealedBlob) sealedBlob { b.KDF.Iters = pbkdf2ItersMax + 1; return b }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b := tc.mut(cloneBlob(seed))
			if err := validateBlobV1(b); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("validateBlobV1 err = %v, want ErrCorrupt", err)
			}
			if _, err := open(b, []byte("pw"), []byte("aad")); !errors.Is(err, ErrCorrupt) {
				t.Fatalf("open err = %v, want ErrCorrupt", err)
			}
		})
	}
}

// TestOpenV1RoundTrip seals a plaintext with the v1 recipe (PBKDF2 +
// AES-GCM) and proves open reads it back with the v2 build. This is
// the backward-compatibility contract for entries sealed by phase-1
// chainpq.
func TestOpenV1RoundTrip(t *testing.T) {
	t.Parallel()
	pt := []byte("v1 payload")
	kek := []byte("pw")
	aad := []byte(`{"name":"v1"}`)
	blob := seedV1Blob(t, kek, aad, pt)
	got, err := open(blob, kek, aad)
	if err != nil {
		t.Fatalf("open v1: %v", err)
	}
	if !bytes.Equal(got, pt) {
		t.Fatalf("v1 round-trip mismatch: %q vs %q", got, pt)
	}
	if _, err := open(blob, []byte("wrong"), aad); !errors.Is(err, ErrBadPassphrase) {
		t.Fatalf("open v1 wrong kek: err = %v, want ErrBadPassphrase", err)
	}
	if _, err := open(blob, kek, []byte(`{"name":"other"}`)); !errors.Is(err, ErrBadPassphrase) {
		t.Fatalf("open v1 wrong aad: err = %v, want ErrBadPassphrase", err)
	}
}

// seedV1Blob builds a valid v1 sealed blob by hand. Store never writes
// v1 any more, so no production path produces one; test fixtures need
// their own constructor.
func seedV1Blob(t *testing.T, kek, aad, pt []byte) sealedBlob {
	t.Helper()
	salt := make([]byte, pbkdf2SaltLen)
	nonce := make([]byte, gcmNonceLen)
	if _, err := rand.Read(salt); err != nil {
		t.Fatalf("read salt: %v", err)
	}
	if _, err := rand.Read(nonce); err != nil {
		t.Fatalf("read nonce: %v", err)
	}
	dek, err := pbkdf2.Key(sha512.New, string(kek), salt, pbkdf2ItersMin, dekLen)
	if err != nil {
		t.Fatalf("derive key: %v", err)
	}
	ct, err := encryptGCMTest(dek, nonce, pt, aad)
	if err != nil {
		t.Fatalf("encrypt gcm: %v", err)
	}
	return sealedBlob{
		KDF: kdfParams{
			Algorithm: kdfAlgPBKDF2SHA512,
			Salt:      salt,
			Iters:     pbkdf2ItersMin,
		},
		AEAD: aeadParams{
			Algorithm:  aeadAlgAES256GCM,
			Nonce:      nonce,
			Ciphertext: ct,
		},
	}
}

// encryptGCMTest is a test-only helper mirroring the deleted
// production encryptGCM: it seals a plaintext under AES-256-GCM so
// seedV1Blob can build v1 fixtures that the read path must still
// decrypt.
func encryptGCMTest(dek, nonce, pt, aad []byte) ([]byte, error) {
	gcm, err := newGCM(dek)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nonce, pt, aad), nil
}

// cloneBlob returns a deep copy of b so the mutating test cases do not
// clobber each other's slice fields.
func cloneBlob(b sealedBlob) sealedBlob {
	out := sealedBlob{
		KDF: kdfParams{
			Algorithm: b.KDF.Algorithm,
			Salt:      append([]byte(nil), b.KDF.Salt...),
			Iters:     b.KDF.Iters,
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
	return out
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

// TestNewGCMRejectsBadKey proves newGCM reports an error when dek is
// not a valid AES key size. This is unreachable from the public API
// (the DEK is a fixed-size derived key) but the v1 read path still
// uses newGCM and the guard earns its coverage so a future refactor
// cannot silently bypass it.
func TestNewGCMRejectsBadKey(t *testing.T) {
	t.Parallel()
	if _, err := newGCM([]byte{1, 2, 3}); err == nil {
		t.Fatal("newGCM short key: want error, got nil")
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
