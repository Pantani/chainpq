package signature

import (
	"crypto/mldsa"
	"errors"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/derivation"
)

// errBackendDown stands in for the crypto/mldsa construction failure that
// occurs only under the FIPS 140-3 module build, which CI does not run. The
// seams in backend.go let these otherwise-unreachable error paths be exercised.
var errBackendDown = errors.New("mldsa backend down (test seam)")

// TestNewFromSeedBackendUnavailable rebinds the private-key seam to fail and
// asserts that newPrivateKey and NewFromSeed both surface it as a wrapped
// chainpq.ErrMLDSAUnavailable. The returned error must not carry the seed.
func TestNewFromSeedBackendUnavailable(t *testing.T) {
	orig := mldsaNewPrivateKey
	t.Cleanup(func() { mldsaNewPrivateKey = orig })
	mldsaNewPrivateKey = func(mldsa.Parameters, []byte) (*mldsa.PrivateKey, error) {
		return nil, errBackendDown
	}

	xi := make([]byte, xiLen)
	for i := range xi {
		xi[i] = byte(i + 1)
	}
	_, err := NewFromSeed(derivation.MLDSA65, xi)
	if !errors.Is(err, chainpq.ErrMLDSAUnavailable) {
		t.Fatalf("NewFromSeed: want ErrMLDSAUnavailable, got %v", err)
	}
	if !errors.Is(err, errBackendDown) {
		t.Fatalf("NewFromSeed: want wrapped backend cause, got %v", err)
	}
}

// TestNewPublicKeyBackendUnavailable rebinds the public-key seam and the
// backend probe to fail so newPublicKey takes the unavailable branch (as
// opposed to the malformed-encoding branch, which reports ErrVerification).
func TestNewPublicKeyBackendUnavailable(t *testing.T) {
	origPub := mldsaNewPublicKey
	origProbe := backendProbe
	t.Cleanup(func() {
		mldsaNewPublicKey = origPub
		backendProbe = origProbe
	})
	mldsaNewPublicKey = func(mldsa.Parameters, []byte) (*mldsa.PublicKey, error) {
		return nil, errBackendDown
	}
	backendProbe = func() error { return errBackendDown }

	params, err := paramsFor(derivation.MLDSA65)
	if err != nil {
		t.Fatalf("paramsFor: unexpected error: %v", err)
	}
	_, err = newPublicKey(params, make([]byte, 32))
	if !errors.Is(err, chainpq.ErrMLDSAUnavailable) {
		t.Fatalf("newPublicKey: want ErrMLDSAUnavailable, got %v", err)
	}
}
