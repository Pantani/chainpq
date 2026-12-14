package suiv1853

import (
	"fmt"
	"strings"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/internal/slip10mldsa"
	"github.com/Pantani/chainpq/internal/wipe"
	"github.com/Pantani/chainpq/mnemonic"
	"github.com/Pantani/chainpq/signature"
)

// DeriveSeed runs Sui's SLIP-0010 ML-DSA-65 derivation over a BIP-39/SLIP-0010
// binary seed and returns the 32-byte xi at path. path must satisfy
// ValidatePath (a Sui m/94'/784'/account'/change'/index' shape) and seed must
// be 16..64 bytes. The returned xi is the FIPS 204 ML-DSA key-generation seed
// and is the caller's to protect and wipe; intermediate nodes are wiped
// best-effort.
func DeriveSeed(seed []byte, path Path) ([]byte, error) {
	if err := ValidatePath(path); err != nil {
		return nil, err
	}
	return slip10mldsa.DeriveSeed(seed, path)
}

// DeriveMLDSA65Seed validates a BIP-39 mnemonic, derives its 64-byte binary
// seed, and returns the 32-byte xi at the given Sui path. phrase must be a
// valid BIP-39 mnemonic (12, 15, 18, 21, or 24 words) or it returns
// chainpq.ErrInvalidMnemonic; passphrase may be empty (the Sui CLI always uses
// an empty passphrase). path must satisfy ValidatePath. The BIP-39 seed is
// wiped; the returned xi is the caller's to protect and wipe.
//
// The phrase is canonicalized to single-space-separated words before the
// BIP-39 seed is derived, so non-canonical whitespace yields the same key as
// the canonical form rather than silently diverging.
func DeriveMLDSA65Seed(phrase, passphrase string, path Path) ([]byte, error) {
	if err := ValidatePath(path); err != nil {
		return nil, err
	}
	canonical := canonicalPhrase(phrase)
	if !mnemonic.Validate(canonical) {
		return nil, chainpq.ErrInvalidMnemonic
	}
	seed, err := mnemonic.ToSeed(canonical, passphrase)
	if err != nil {
		return nil, fmt.Errorf("chainpq: bip39 seed: %w", err)
	}
	defer wipe.Bytes(seed)
	return slip10mldsa.DeriveSeed(seed, path)
}

// DeriveKey derives the Sui ML-DSA-65 signing key for the given BIP-39 mnemonic
// at path; Address / AddressHex render the matching Sui address from its public
// key. phrase must be a valid BIP-39 mnemonic and path must satisfy
// ValidatePath. The xi is wiped once the key is built; the returned key is the
// caller's to protect.
func DeriveKey(phrase, passphrase string, path Path) (*signature.Key, error) {
	xi, err := DeriveMLDSA65Seed(phrase, passphrase, path)
	if err != nil {
		return nil, err
	}
	defer wipe.Bytes(xi)
	return signature.NewFromSeed(derivation.MLDSA65, xi)
}

// canonicalPhrase collapses the mnemonic's whitespace to single spaces by
// splitting on any run of Unicode whitespace and rejoining with one space. The
// passphrase is not touched.
func canonicalPhrase(phrase string) string {
	return strings.Join(strings.Fields(phrase), " ")
}
