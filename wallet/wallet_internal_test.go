package wallet

import (
	"errors"
	"testing"

	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/signature"
)

// errSeam stands in for a collaborator failure that CI cannot otherwise reach:
// NewMnemonic24 fails only on a crypto/rand error, and NewFromSeed fails here
// only when the crypto/mldsa backend is unavailable (the FIPS 140-3 build).
var errSeam = errors.New("collaborator failure (test seam)")

// internalValidParams is a known-good MLDSA65 scope for the internal seam tests
// (the external wallet_test helpers are in a different package).
func internalValidParams() derivation.Params {
	return derivation.Params{CoinType: 60, Scheme: derivation.MLDSA65, Account: 0, Index: 0}
}

// TestCreateMnemonicError covers Create's entropy-failure branch by rebinding
// the mnemonic seam to fail; the error is wrapped, never the secret.
func TestCreateMnemonicError(t *testing.T) {
	orig := newMnemonic24
	t.Cleanup(func() { newMnemonic24 = orig })
	newMnemonic24 = func() (string, error) { return "", errSeam }

	if _, err := Create("passphrase", internalValidParams()); !errors.Is(err, errSeam) {
		t.Fatalf("Create: want wrapped seam error, got %v", err)
	}
}

// TestNewWalletKeyError covers newWallet's key-construction failure branch
// (which wipes xi and propagates). DeriveSeed must succeed first, so a real
// mnemonic is generated before only the signature seam is rebound.
func TestNewWalletKeyError(t *testing.T) {
	phrase, err := newMnemonic24() // real implementation
	if err != nil {
		t.Fatalf("newMnemonic24: unexpected error: %v", err)
	}

	orig := newSignatureKey
	t.Cleanup(func() { newSignatureKey = orig })
	newSignatureKey = func(derivation.Scheme, []byte) (*signature.Key, error) {
		return nil, errSeam
	}

	if _, err := Restore(phrase, "passphrase", internalValidParams()); !errors.Is(err, errSeam) {
		t.Fatalf("Restore: want propagated seam error, got %v", err)
	}
}
