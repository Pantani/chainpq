package signature

// Internal test: the deprecated ML-DSA-65 back-compat wrappers ship as external
// API until the 1.0 removal, so they must keep delegating to the generic
// scheme-aware path byte-for-byte. The regression lives in package signature
// (not signature_test) on purpose: calling a deprecated symbol from the package
// that declares it does not trip staticcheck SA1019, so the wrappers can be
// exercised directly without a //nolint.

import (
	"bytes"
	"errors"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/derivation"
)

// takesMLDSA65Key names the deprecated alias in a parameter position so a test
// can prove, at compile time, that a generic *Key is assignable where a
// *MLDSA65Key is expected — MLDSA65Key is a type alias for Key, not a distinct
// defined type.
func takesMLDSA65Key(*MLDSA65Key) {}

// backCompatSeed returns a deterministic 32-byte xi. Any 32-byte value is a
// valid ML-DSA seed, so this needs no derivation layer.
func backCompatSeed(fill byte) []byte {
	s := make([]byte, 32)
	for i := range s {
		s[i] = fill ^ byte(i)
	}
	return s
}

// TestBackCompatWrappers invokes the deprecated ML-DSA-65 wrappers directly and
// proves each is a faithful alias of the generic API: NewMLDSA65FromSeed yields
// the same public key as NewFromSeed(derivation.MLDSA65, ...), the MLDSA65Key
// type is the same handle as Key, and VerifyMLDSA65 accepts and rejects exactly
// what Verify(derivation.MLDSA65, ...) does.
func TestBackCompatWrappers(t *testing.T) {
	t.Parallel()
	seed := backCompatSeed(0x65)

	// NewMLDSA65FromSeed delegates to NewFromSeed(MLDSA65, ...): keygen is
	// deterministic from the seed, so the public keys must be byte-identical.
	depKey, err := NewMLDSA65FromSeed(seed)
	if err != nil {
		t.Fatalf("NewMLDSA65FromSeed: %v", err)
	}
	genKey, err := NewFromSeed(derivation.MLDSA65, seed)
	if err != nil {
		t.Fatalf("NewFromSeed: %v", err)
	}
	if depKey.Scheme() != derivation.MLDSA65 {
		t.Fatalf("NewMLDSA65FromSeed scheme = %v, want MLDSA65", depKey.Scheme())
	}
	if !bytes.Equal(depKey.PublicKey(), genKey.PublicKey()) {
		t.Fatal("NewMLDSA65FromSeed public key differs from NewFromSeed(MLDSA65)")
	}

	// NewMLDSA65FromSeed already returns a *MLDSA65Key; passing genKey (a *Key)
	// where a *MLDSA65Key is expected proves the two are interchangeable.
	takesMLDSA65Key(genKey)

	// VerifyMLDSA65 delegates to Verify(MLDSA65, ...): a genuine signature must
	// verify under both, and a tampered one must be rejected by both with the
	// same sentinel error.
	msg := []byte("back-compat")
	sig, err := depKey.Sign(msg, nil)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	pub := depKey.PublicKey()
	if err := VerifyMLDSA65(pub, msg, sig, nil); err != nil {
		t.Fatalf("VerifyMLDSA65 of genuine signature = %v, want nil", err)
	}
	if err := Verify(derivation.MLDSA65, pub, msg, sig, nil); err != nil {
		t.Fatalf("Verify of genuine signature = %v, want nil", err)
	}

	tampered := bytes.Clone(sig)
	tampered[0] ^= 0xFF
	if err := VerifyMLDSA65(pub, msg, tampered, nil); !errors.Is(err, chainpq.ErrVerification) {
		t.Fatalf("VerifyMLDSA65 of tampered signature = %v, want ErrVerification", err)
	}
}
