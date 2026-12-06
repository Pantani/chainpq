// Package wallet is the high-level chainpq entry point. It ties the BIP-39
// mnemonic layer, the PQHD v0.1.0 derivation, and the ML-DSA-65 signature
// backend into a single handle: create or restore a wallet, read its public
// key, sign and verify messages, compare restorations by a public fingerprint,
// and wipe the secret material when done.
//
// # Experimental
//
// The derivation (PQHD v0.1.0) is a draft. Keys produced here must not protect
// real assets until the spec stabilizes and the implementation is independently
// audited.
//
// # Secret handling
//
// A Wallet keeps only the derived ML-DSA-65 key handle, the derived 32-byte xi
// seed (retained solely so Destroy can wipe it), and the non-secret derivation
// Params. It deliberately does not retain the mnemonic or passphrase: those are
// immutable Go strings that cannot be wiped, so holding them would only widen
// the window a secret lives in memory. The Wallet never marshals, never logs,
// and its String method is redacted. There is no exported accessor for the
// mnemonic, seed, or xi, and the private key is never auto-serialized.
package wallet

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/experimental/pqhdv010"
	"github.com/Pantani/chainpq/mnemonic"
	"github.com/Pantani/chainpq/signature"
)

// fingerprintBytes is the number of leading SHA-256 bytes of the public key
// used for the public fingerprint. Sixteen bytes (32 hex characters) are ample
// to compare restorations without publishing the whole key.
const fingerprintBytes = 16

// Wallet is a chainpq ML-DSA-65 wallet. It holds the derived key and secret
// seed in unexported fields and must be created with Create or Restore; its
// zero value is not usable. It is safe for concurrent signing (the underlying
// crypto/mldsa key is), but Destroy must not race with other methods. The
// Wallet holds secret material, so it is always used through a pointer and must
// not be copied.
type Wallet struct {
	params derivation.Params
	key    *signature.MLDSA65Key
	xi     []byte
}

// Create generates a fresh 24-word BIP-39 mnemonic and returns the wallet
// derived from it for passphrase and params under PQHD v0.1.0. The generated
// mnemonic is not returned and not retained; a caller that needs to back up the
// wallet must generate the mnemonic itself (mnemonic.NewMnemonic24) and call
// Restore. It returns a wrapped error if entropy or derivation fails; no error
// carries secret material.
func Create(passphrase string, params derivation.Params) (*Wallet, error) {
	phrase, err := mnemonic.NewMnemonic24()
	if err != nil {
		return nil, fmt.Errorf("chainpq: create wallet: %w", err)
	}
	return newWallet(phrase, passphrase, params)
}

// Restore rebuilds the wallet for an existing 24-word BIP-39 mnemonic,
// passphrase, and params. It validates params and the mnemonic (exactly 24
// words, wordlist, and checksum) before deriving, returning a wrapped
// chainpq.ErrUnsupportedScheme, chainpq.ErrInvalidIndex, or
// chainpq.ErrInvalidMnemonic on failure. The same inputs always restore the
// same public key. No error carries secret material.
func Restore(mnemonic, passphrase string, params derivation.Params) (*Wallet, error) {
	return newWallet(mnemonic, passphrase, params)
}

// newWallet derives xi for the inputs and builds the key, retaining xi for
// Destroy. DeriveMLDSA65Seed performs all params and mnemonic validation, so
// the validation lives in exactly one place. On any failure the derived xi is
// wiped before returning.
func newWallet(phrase, passphrase string, params derivation.Params) (*Wallet, error) {
	xi, err := pqhdv010.DeriveMLDSA65Seed(phrase, passphrase, params)
	if err != nil {
		return nil, err
	}
	key, err := signature.NewMLDSA65FromSeed(xi)
	if err != nil {
		wipe(xi)
		return nil, err
	}
	return &Wallet{params: params, key: key, xi: xi}, nil
}

// PublicKey returns the FIPS-encoded ML-DSA-65 public key (1952 bytes), or nil
// if the wallet has been destroyed. The public key is not secret and is safe to
// publish, log, or fingerprint.
func (w *Wallet) PublicKey() []byte {
	if w.key == nil {
		return nil
	}
	return w.key.PublicKey()
}

// Sign returns an ML-DSA-65 signature over message using opts for the signing
// context; opts may be nil for the empty default context. It returns a wrapped
// chainpq.ErrWalletDestroyed if the wallet has been destroyed, otherwise a
// wrapped signing error. No error carries the message or the key.
func (w *Wallet) Sign(message []byte, opts *signature.Options) ([]byte, error) {
	if w.key == nil {
		return nil, fmt.Errorf("chainpq: sign: %w", chainpq.ErrWalletDestroyed)
	}
	return w.key.Sign(message, opts)
}

// Fingerprint returns a short public identifier for the wallet: the hex of the
// first 16 bytes of SHA-256 over the public key. It is derived only from the
// public key, never from the secret seed, so two wallets restored from the same
// inputs share a fingerprint and different inputs do not. It returns the empty
// string if the wallet has been destroyed.
func (w *Wallet) Fingerprint() string {
	pub := w.PublicKey()
	if pub == nil {
		return ""
	}
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:fingerprintBytes])
}

// String returns a redacted description carrying only the public fingerprint.
// It never reveals the mnemonic, passphrase, seed, or private key.
func (w *Wallet) String() string {
	return fmt.Sprintf("chainpq.Wallet(fingerprint=%s)", w.Fingerprint())
}

// Format writes the same redacted description as String for every value verb,
// including %#v and %d, so reflection-based formatting never reaches the
// unexported xi or key fields. %T and %p do not route through Format: they
// print the type name and pointer address, which carry no secret material.
func (w *Wallet) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprint(f, w.String())
}

// Destroy wipes the wallet's retained secret material best-effort and makes
// further signing fail with chainpq.ErrWalletDestroyed. It zeroes the retained
// xi buffer and drops the key reference; it is safe to call more than once.
//
// This is best-effort only: Go's garbage collector may already have copied the
// xi backing array, and the crypto/mldsa private key exposes no wipe API, so
// its bytes cannot be zeroed here. Dropping the reference lets the collector
// reclaim it, but does not guarantee the memory is cleared promptly.
func (w *Wallet) Destroy() {
	wipe(w.xi)
	w.xi = nil
	w.key = nil
}

// wipe zeroes b best-effort. Go's garbage collector may already have copied the
// backing array, so this reduces but does not eliminate secret residue.
func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
