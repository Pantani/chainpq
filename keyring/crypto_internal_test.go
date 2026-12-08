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

// TestValidateBlob walks every error branch of validateBlob by
// mutating one field of a freshly sealed blob at a time. The happy
// path is implicit in TestSealOpenRoundTrip.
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
		{"kdf-algo", func(b sealedBlob) sealedBlob { b.KDF.Algorithm = "md5"; return b }},
		{"aead-algo", func(b sealedBlob) sealedBlob { b.AEAD.Algorithm = "rot13"; return b }},
		{"salt-len", func(b sealedBlob) sealedBlob { b.KDF.Salt = b.KDF.Salt[:saltLen-1]; return b }},
		{"nonce-len", func(b sealedBlob) sealedBlob { b.AEAD.Nonce = b.AEAD.Nonce[:nonceLen-1]; return b }},
		{"iters-zero", func(b sealedBlob) sealedBlob { b.KDF.Iters = 0; return b }},
		{"iters-below-min", func(b sealedBlob) sealedBlob { b.KDF.Iters = pbkdf2ItersMin - 1; return b }},
		{"iters-above-max", func(b sealedBlob) sealedBlob { b.KDF.Iters = pbkdf2ItersMax + 1; return b }},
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

// cloneBlob returns a deep copy of b so TestValidateBlob's cases do not
// clobber each other's salt and nonce slices.
func cloneBlob(b sealedBlob) sealedBlob {
	out := sealedBlob{
		KDF: kdfParams{
			Algorithm: b.KDF.Algorithm,
			Iters:     b.KDF.Iters,
			Salt:      append([]byte(nil), b.KDF.Salt...),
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
// (the DEK is a fixed-size PBKDF2 output) but the guard still earns
// its coverage here so a future refactor cannot silently bypass it.
func TestNewGCMRejectsBadKey(t *testing.T) {
	t.Parallel()
	if _, err := newGCM([]byte{1, 2, 3}); err == nil {
		t.Fatal("newGCM short key: want error, got nil")
	}
}
