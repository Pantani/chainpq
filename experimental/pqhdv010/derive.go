// Package pqhdv010 implements the PQHD v0.1.0 key derivation for ML-DSA-65.
//
// # Experimental
//
// PQHD is a draft, v0.1.0. The package name carries the version so callers see
// that the derivation is not stable. Keys derived here must not protect real
// assets until the spec stabilizes and the implementation is independently
// audited. PQHD is not ERC-8499 and the two never interoperate.
//
// # Procedure
//
// DeriveMLDSA65Seed reproduces docs/DERIVATION.md exactly:
//
//  1. Require a valid BIP-39 mnemonic of exactly 24 words.
//  2. Derive the 64-byte BIP-39 seed (PBKDF2-HMAC-SHA512, 2048 iters).
//  3. Derive the secp256k1 private key k at the hardened BIP-32 path
//     m/83696968'/505153'/<coin_type>'/201'/<account>'/<index>' using a
//     reviewed BIP-32 library (no hand-rolled curve math).
//  4. BIP-85 entropy = HMAC-SHA512(key="bip-entropy-from-k", message=k).
//  5. output = SHAKE256(entropy)[0:32]; xi = output (exactly 32 bytes).
//
// The 32-byte xi is the input to ML-DSA.KeyGen_internal via the signature
// backend; this package never generates the key, never derives a key directly
// from the phrase, and never truncates the BIP-39 seed.
//
// # Secret handling
//
// The BIP-39 seed, the BIP-32 extended keys, k, the BIP-85 entropy, and xi are
// all secret. Extended keys are zeroed with (*ExtendedKey).Zero and no xpub or
// xprv is ever exposed, because the draft warns that exposing them can
// compromise derivation. Intermediate byte buffers are wiped best-effort; note
// that Go's garbage collector may copy backing arrays and that the phrase and
// passphrase, held as immutable strings, cannot be wiped at all. The returned
// xi is the caller's to protect and wipe.
package pqhdv010

import (
	"fmt"
	"strings"

	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"
	"golang.org/x/text/unicode/norm"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/mnemonic"
)

const (
	// xiLen is the ML-DSA-65 registry output: a 32-byte xi.
	xiLen = 32
	// wordCount is the exact BIP-39 mnemonic length PQHD requires.
	wordCount = 24
)

// DeriveMLDSA65Seed derives the 32-byte ML-DSA-65 xi for phrase, passphrase,
// and params under PQHD v0.1.0. phrase must be a valid 24-word BIP-39 mnemonic
// and params must satisfy derivation.Params.Validate; otherwise it returns a
// wrapped chainpq.ErrInvalidMnemonic, chainpq.ErrUnsupportedScheme, or
// chainpq.ErrInvalidIndex. The same inputs always yield the same xi. No error
// value and no log carries any secret; the returned slice is secret material.
func DeriveMLDSA65Seed(phrase, passphrase string, params derivation.Params) ([]byte, error) {
	if err := params.Validate(); err != nil {
		return nil, err
	}
	canonical := canonicalPhrase(phrase)
	if err := validatePhrase(canonical); err != nil {
		return nil, err
	}
	seed, err := mnemonic.ToSeed(canonical, passphrase)
	if err != nil {
		return nil, fmt.Errorf("chainpq: bip39 seed: %w", err)
	}
	defer wipe(seed)
	return deriveXi(seed, params)
}

// canonicalPhrase NFKD-normalizes phrase, splits it on any whitespace, and
// rejoins the words with single spaces. Leading, trailing, repeated, and tab or
// newline separators therefore yield the same xi. The passphrase is not touched.
func canonicalPhrase(phrase string) string {
	return strings.Join(strings.Fields(norm.NFKD.String(phrase)), " ")
}

// validatePhrase enforces the exactly-24-word rule and full BIP-39 validation
// (wordlist + checksum) without revealing which check failed or any word.
func validatePhrase(phrase string) error {
	if len(strings.Fields(phrase)) != wordCount {
		return fmt.Errorf("%w: expected %d words", chainpq.ErrInvalidMnemonic, wordCount)
	}
	if !mnemonic.Validate(phrase) {
		return chainpq.ErrInvalidMnemonic
	}
	return nil
}

// deriveXi runs the BIP-32 path, BIP-85 entropy, and SHAKE256 expansion over a
// BIP-39 seed and returns the 32-byte xi. It wipes k and the entropy.
func deriveXi(seed []byte, params derivation.Params) ([]byte, error) {
	k, err := deriveNode(seed, params)
	if err != nil {
		return nil, err
	}
	defer wipe(k)
	entropy := bip85Entropy(k)
	defer wipe(entropy)
	return expandSHAKE256(entropy, xiLen)
}

// deriveNode derives the leaf secp256k1 private key for the PQHD path and
// returns its 32 big-endian bytes. The chaincfg network only supplies
// serialization version bytes, which PQHD never emits, so MainNetParams is used
// and the extended keys are zeroed rather than serialized.
func deriveNode(seed []byte, params derivation.Params) ([]byte, error) {
	master, err := hdkeychain.NewMaster(seed, &chaincfg.MainNetParams)
	if err != nil {
		return nil, fmt.Errorf("chainpq: bip32 master: %w", err)
	}
	defer master.Zero()
	leaf, err := deriveHardenedPath(master, params)
	if err != nil {
		return nil, err
	}
	defer leaf.Zero()
	priv, err := leaf.ECPrivKey()
	if err != nil {
		return nil, fmt.Errorf("chainpq: leaf private key: %w", err)
	}
	defer priv.Zero()
	return priv.Serialize(), nil
}

// wipe zeroes b best-effort. Go's garbage collector may already have copied the
// backing array, so this reduces but cannot eliminate secret residue.
func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
