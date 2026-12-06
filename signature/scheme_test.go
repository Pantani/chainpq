package signature_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/signature"
)

// seed32 returns a deterministic but non-trivial 32-byte xi for keygen. Any
// 32-byte value is a valid ML-DSA seed, so this exercises the round trip
// without depending on the derivation layer.
func seed32(fill byte) []byte {
	s := make([]byte, 32)
	for i := range s {
		s[i] = fill ^ byte(i)
	}
	return s
}

// schemeSizes pins the FIPS 204 public-key and signature lengths for each
// supported parameter set, so a wrong param-set selection fails loudly.
var schemeSizes = []struct {
	scheme derivation.Scheme
	name   string
	pubLen int
	sigLen int
}{
	{derivation.MLDSA44, "ML-DSA-44", 1312, 2420},
	{derivation.MLDSA65, "ML-DSA-65", 1952, 3309},
	{derivation.MLDSA87, "ML-DSA-87", 2592, 4627},
}

// TestSchemeRoundTrip exercises NewFromSeed/Sign/Verify for every supported
// scheme and asserts the FIPS-encoded sizes, the Scheme accessor, and that a
// tampered message is rejected.
func TestSchemeRoundTrip(t *testing.T) {
	msg := []byte("chainpq ml-dsa round trip")
	for _, s := range schemeSizes {
		s := s
		t.Run(s.name, func(t *testing.T) {
			t.Parallel()
			key, err := signature.NewFromSeed(s.scheme, seed32(byte(s.scheme)))
			if err != nil {
				t.Fatalf("NewFromSeed: %v", err)
			}
			if key.Scheme() != s.scheme {
				t.Fatalf("Scheme() = %v, want %v", key.Scheme(), s.scheme)
			}
			pub := key.PublicKey()
			if len(pub) != s.pubLen {
				t.Fatalf("public key length = %d, want %d", len(pub), s.pubLen)
			}
			sig, err := key.Sign(msg, nil)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if len(sig) != s.sigLen {
				t.Fatalf("signature length = %d, want %d", len(sig), s.sigLen)
			}
			if err := signature.Verify(s.scheme, pub, msg, sig, nil); err != nil {
				t.Fatalf("Verify = %v, want nil", err)
			}
			if err := signature.Verify(s.scheme, pub, []byte("tampered"), sig, nil); !errors.Is(err, chainpq.ErrVerification) {
				t.Fatalf("Verify(tampered) = %v, want ErrVerification", err)
			}
		})
	}
}

// TestDeterministicKeygen confirms that identical scheme+seed inputs yield an
// identical public key across independent constructions.
func TestDeterministicKeygen(t *testing.T) {
	t.Parallel()
	for _, s := range schemeSizes {
		s := s
		t.Run(s.name, func(t *testing.T) {
			t.Parallel()
			seed := seed32(0x5a)
			a, err := signature.NewFromSeed(s.scheme, seed)
			if err != nil {
				t.Fatalf("NewFromSeed a: %v", err)
			}
			b, err := signature.NewFromSeed(s.scheme, seed)
			if err != nil {
				t.Fatalf("NewFromSeed b: %v", err)
			}
			if !bytes.Equal(a.PublicKey(), b.PublicKey()) {
				t.Fatal("public key differs across identical keygen")
			}
		})
	}
}

// TestCrossSchemeDoesNotVerify confirms a signature/public key from one scheme
// never verifies under another — the param-set length mismatch surfaces as a
// verification failure, not a panic or a false accept.
func TestCrossSchemeDoesNotVerify(t *testing.T) {
	t.Parallel()
	msg := []byte("cross scheme")
	for _, signer := range schemeSizes {
		signer := signer
		key, err := signature.NewFromSeed(signer.scheme, seed32(0x11))
		if err != nil {
			t.Fatalf("NewFromSeed %s: %v", signer.name, err)
		}
		pub := key.PublicKey()
		sig, err := key.Sign(msg, nil)
		if err != nil {
			t.Fatalf("Sign %s: %v", signer.name, err)
		}
		for _, verifier := range schemeSizes {
			if verifier.scheme == signer.scheme {
				continue
			}
			if err := signature.Verify(verifier.scheme, pub, msg, sig, nil); !errors.Is(err, chainpq.ErrVerification) {
				t.Fatalf("Verify %s key under %s = %v, want ErrVerification", signer.name, verifier.name, err)
			}
		}
	}
}

// TestUnsupportedScheme covers the ErrUnsupportedScheme branch of NewFromSeed
// and Verify for indices this build cannot derive (reserved FN-DSA, an
// SLH-DSA index with no stdlib backend, and out-of-range neighbours).
func TestUnsupportedScheme(t *testing.T) {
	t.Parallel()
	for _, idx := range []uint32{0, 199, 203, 300, 400} {
		scheme := derivation.Scheme(idx)
		if _, err := signature.NewFromSeed(scheme, seed32(1)); !errors.Is(err, chainpq.ErrUnsupportedScheme) {
			t.Fatalf("NewFromSeed(%d) = %v, want ErrUnsupportedScheme", idx, err)
		}
		if err := signature.Verify(scheme, make([]byte, 1952), nil, nil, nil); !errors.Is(err, chainpq.ErrUnsupportedScheme) {
			t.Fatalf("Verify(%d) = %v, want ErrUnsupportedScheme", idx, err)
		}
	}
}

// TestBadSeedLength covers the ErrInvalidSeedLength branch for a supported
// scheme and confirms the scheme is validated before the seed length.
func TestBadSeedLength(t *testing.T) {
	t.Parallel()
	for _, n := range []int{0, 31, 33, 64} {
		if _, err := signature.NewFromSeed(derivation.MLDSA87, make([]byte, n)); !errors.Is(err, chainpq.ErrInvalidSeedLength) {
			t.Fatalf("NewFromSeed(len=%d) = %v, want ErrInvalidSeedLength", n, err)
		}
	}
	// An unsupported scheme is reported even when the seed is also the wrong
	// length (scheme is checked first).
	if _, err := signature.NewFromSeed(derivation.Scheme(1), make([]byte, 31)); !errors.Is(err, chainpq.ErrUnsupportedScheme) {
		t.Fatalf("NewFromSeed(bad scheme, bad len) = %v, want ErrUnsupportedScheme", err)
	}
}

// TestBackCompatWrappers confirms the retained ML-DSA-65 helpers stay wired to
// the generic path: a key built by the wrapper verifies through both the
// wrapper and the generic Verify, and the type alias holds.
func TestBackCompatWrappers(t *testing.T) {
	t.Parallel()
	msg := []byte("back-compat")
	var key *signature.MLDSA65Key // alias for *signature.Key
	key, err := signature.NewMLDSA65FromSeed(seed32(0x65))
	if err != nil {
		t.Fatalf("NewMLDSA65FromSeed: %v", err)
	}
	if key.Scheme() != derivation.MLDSA65 {
		t.Fatalf("Scheme() = %v, want MLDSA65", key.Scheme())
	}
	sig, err := key.Sign(msg, nil)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	pub := key.PublicKey()
	if err := signature.VerifyMLDSA65(pub, msg, sig, nil); err != nil {
		t.Fatalf("VerifyMLDSA65 = %v, want nil", err)
	}
	if err := signature.Verify(derivation.MLDSA65, pub, msg, sig, nil); err != nil {
		t.Fatalf("generic Verify of wrapper key = %v, want nil", err)
	}
}
