// Package pqhdv010 implements the PQHD v0.1.0 key derivation for the ML-DSA
// schemes (ML-DSA-44, ML-DSA-65, and ML-DSA-87).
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
// DeriveSeed reproduces docs/DERIVATION.md exactly for the scheme named in
// params (the only per-scheme difference is the registry index at the scheme
// level of the path; the KDF output is a 32-byte xi for all three):
//
//  1. Require a valid BIP-39 mnemonic of exactly 24 words.
//  2. Derive the 64-byte BIP-39 seed (PBKDF2-HMAC-SHA512, 2048 iters).
//  3. Derive the secp256k1 private key k at the hardened BIP-32 path
//     m/83696968'/505153'/<coin_type>'/<scheme>'/<account>'/<index>', where
//     <scheme> is the registry index (200, 201, or 202). The path is hardened
//     at every level, so derivation is HMAC-SHA512 plus one scalar addition mod
//     the group order; that scalar math is delegated to the reviewed decred
//     secp256k1 library and no curve point math is performed (see bip32.go and
//     docs/DEPENDENCIES.md).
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
// all secret. Extended keys are zeroed with (*extKey).zero and no xpub or
// xprv is ever exposed, because the draft warns that exposing them can
// compromise derivation. Intermediate byte buffers are wiped best-effort; note
// that Go's garbage collector may copy backing arrays and that the phrase and
// passphrase, held as immutable strings, cannot be wiped at all. The returned
// xi is the caller's to protect and wipe.
package pqhdv010

import (
	"fmt"
	"runtime"
	"strings"

	"golang.org/x/text/unicode/norm"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/mnemonic"
)

const (
	// xiLen is the ML-DSA registry output for every supported scheme: a
	// 32-byte xi.
	xiLen = 32
	// wordCount is the exact BIP-39 mnemonic length PQHD requires.
	wordCount = 24
)

// DeriveSeed derives the 32-byte ML-DSA xi for phrase, passphrase, and params
// under PQHD v0.1.0. The scheme in params selects the registry index at the
// scheme level of the path (ML-DSA-44/65/87); the xi is 32 bytes for all three.
// phrase must be a valid 24-word BIP-39 mnemonic and params must satisfy
// derivation.Params.Validate; otherwise it returns a wrapped
// chainpq.ErrInvalidMnemonic, chainpq.ErrUnsupportedScheme, or
// chainpq.ErrInvalidIndex. The same inputs always yield the same xi. No error
// value and no log carries any secret; the returned slice is secret material.
func DeriveSeed(phrase, passphrase string, params derivation.Params) ([]byte, error) {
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

// DeriveMLDSA65Seed derives the xi for the scheme named in params and is a
// wrapper over DeriveSeed retained for backward compatibility. Despite the
// name it honors params.Scheme, so callers already select the scheme through
// params; new code should call DeriveSeed.
func DeriveMLDSA65Seed(phrase, passphrase string, params derivation.Params) ([]byte, error) {
	return DeriveSeed(phrase, passphrase, params)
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
// returns its 32 big-endian bytes. Every level is hardened, so no network
// serialization bytes are involved; the master and intermediate nodes are
// zeroed rather than serialized.
func deriveNode(seed []byte, params derivation.Params) ([]byte, error) {
	master, err := newMaster(seed)
	if err != nil {
		return nil, fmt.Errorf("chainpq: bip32 master: %w", err)
	}
	defer master.zero()
	leaf, err := deriveHardenedPath(master, params)
	if err != nil {
		return nil, err
	}
	defer leaf.zero()
	return leaf.bytes(), nil
}

// wipe zeroes b best-effort. Go's garbage collector may already have copied the
// backing array, so this reduces but cannot eliminate secret residue. The
// //go:noinline boundary and trailing runtime.KeepAlive discourage the compiler
// from treating the zeroing stores as dead and eliminating them, but neither is
// a language-level guarantee that the stores are retained.
//
//go:noinline
func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
	runtime.KeepAlive(b)
}
