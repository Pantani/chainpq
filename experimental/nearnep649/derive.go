package nearnep649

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

// DeriveSeed runs the SLIP-0010 ML-DSA-65 derivation over a BIP-39/SLIP-0010
// binary seed and returns the 32-byte xi at path. seed must be 16..64 bytes and
// every path level must be below 2^31 (hardening is applied automatically;
// ML-DSA has no unhardened derivation). The returned xi is the FIPS 204 ML-DSA
// key-generation seed and is the caller's to protect and wipe; intermediate
// nodes are wiped best-effort. It is the shared slip10mldsa.DeriveSeed.
func DeriveSeed(seed []byte, path Path) ([]byte, error) {
	return slip10mldsa.DeriveSeed(seed, path)
}

// DeriveMLDSA65Seed validates a BIP-39 mnemonic, derives its 64-byte binary
// seed, and returns the 32-byte xi at NEAR's default path m/44'/397'/account'.
// phrase must be a valid BIP-39 mnemonic (12, 15, 18, 21, or 24 words) or it
// returns chainpq.ErrInvalidMnemonic; passphrase may be empty. The BIP-39 seed
// is wiped; the returned xi is the caller's to protect and wipe.
//
// The phrase is canonicalized to single-space-separated words before the
// BIP-39 seed is derived (see canonicalPhrase), so non-canonical whitespace —
// leading, trailing, repeated, tab, or newline separators — yields the same key
// as the canonical form, rather than silently diverging.
func DeriveMLDSA65Seed(phrase, passphrase string, account uint32) ([]byte, error) {
	canonical := canonicalPhrase(phrase)
	if !mnemonic.Validate(canonical) {
		return nil, chainpq.ErrInvalidMnemonic
	}
	seed, err := mnemonic.ToSeed(canonical, passphrase)
	if err != nil {
		return nil, fmt.Errorf("chainpq: bip39 seed: %w", err)
	}
	defer wipe.Bytes(seed)
	return DeriveSeed(seed, NEARAccountPath(account))
}

// canonicalPhrase collapses the mnemonic's whitespace to single spaces by
// splitting on any run of Unicode whitespace and rejoining with one space. The
// BIP-39 seed is derived from the mnemonic as text, so two phrases that differ
// only in spacing would otherwise derive different keys; mnemonic.ToSeed also
// applies NFKD normalization. The passphrase is not touched.
func canonicalPhrase(phrase string) string {
	return strings.Join(strings.Fields(phrase), " ")
}

// DeriveKey derives the ML-DSA-65 signing key that NEP-649 specifies for the
// given BIP-39 mnemonic at m/44'/397'/account', and PublicKeyString /
// AccountKeyHash render it in NEAR's string forms. The raw-seed -> key step is
// verified against the official NEP-649 vectors (which start from raw seeds);
// the full mnemonic -> account composition is covered by a chainpq regression
// vector built from independently verifiable parts (see
// testdata/nep-649/PROVENANCE.json), not by a NEAR-wallet cross-check. phrase
// must be a valid BIP-39 mnemonic; passphrase may
// be empty. The xi is wiped once the key is built; the returned key is the
// caller's to protect.
func DeriveKey(phrase, passphrase string, account uint32) (*signature.Key, error) {
	xi, err := DeriveMLDSA65Seed(phrase, passphrase, account)
	if err != nil {
		return nil, err
	}
	defer wipe.Bytes(xi)
	return signature.NewFromSeed(derivation.MLDSA65, xi)
}
