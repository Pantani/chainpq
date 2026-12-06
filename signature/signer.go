// Package signature wraps the ML-DSA-65 (FIPS 204) signature scheme for
// chainpq. It is the only place the crypto/mldsa backend is used; callers see a
// small, stable API of opaque byte slices and the MLDSA65Key handle, never the
// backend types.
//
// # Scope
//
// This package signs and verifies with ML-DSA-65. It does not derive keys:
// the 32-byte xi seed comes from github.com/Pantani/chainpq/experimental/pqhdv010
// (PQHD v0.1.0) or any other 32-byte source the caller trusts. Public keys are
// FIPS-encoded (1952 bytes) and signatures are 3309 bytes.
//
// # Secret handling
//
// An MLDSA65Key holds the private key in an unexported field; it never
// marshals, never logs, and its String method is redacted. Public keys are not
// secret and are returned as bytes. The xi seed passed to NewMLDSA65FromSeed is
// the caller's to protect and wipe; this package keeps no copy of it beyond the
// crypto/mldsa key it builds.
//
// # Context
//
// Options.Context maps to the FIPS 204 signing context (domain separation). It
// is empty by default and must be identical for signing and verifying. Do not
// set a context unless a target protocol documents one.
package signature

import (
	"crypto/mldsa"
	"crypto/rand"
	"fmt"

	"github.com/Pantani/chainpq"
)

// Options carries the ML-DSA signing context. The zero value (empty Context) is
// the FIPS 204 default and is correct unless a protocol documents a
// domain-separation value. The same Options must be used to sign and verify.
type Options struct {
	// Context distinguishes signatures made for different purposes. It must be
	// at most 255 bytes and must match between signing and verification.
	Context string
}

// MLDSA65Key is a chainpq handle to an ML-DSA-65 private key. It holds the
// backend key in an unexported field, is safe for concurrent use, and must be
// created with NewMLDSA65FromSeed. Its zero value is not usable. The key is
// secret: it never serializes and never appears in logs, errors, or String.
type MLDSA65Key struct {
	sk *mldsa.PrivateKey
}

// NewMLDSA65FromSeed builds an ML-DSA-65 key from the 32-byte xi seed. xi must
// be exactly 32 bytes or it returns a wrapped chainpq.ErrInvalidSeedLength; if
// the crypto/mldsa backend is unavailable (for example under the FIPS 140-3 Go
// module) it returns a wrapped chainpq.ErrMLDSAUnavailable. No error carries the
// seed or any other secret.
func NewMLDSA65FromSeed(xi []byte) (*MLDSA65Key, error) {
	if len(xi) != mldsa.PrivateKeySize {
		return nil, fmt.Errorf("%w: ml-dsa-65 xi must be %d bytes", chainpq.ErrInvalidSeedLength, mldsa.PrivateKeySize)
	}
	sk, err := newPrivateKey(xi)
	if err != nil {
		return nil, err
	}
	return &MLDSA65Key{sk: sk}, nil
}

// PublicKey returns the FIPS-encoded ML-DSA-65 public key (1952 bytes). The
// public key is not secret and is safe to publish, log, or fingerprint.
func (k *MLDSA65Key) PublicKey() []byte {
	return k.sk.PublicKey().Bytes()
}

// Sign returns an ML-DSA-65 signature (3309 bytes) over message using opts for
// the signing context. opts may be nil for the empty default context. Signing
// is randomized via crypto/rand. It returns a wrapped error on failure (for
// example a context longer than 255 bytes); the error never carries the message
// or the key.
func (k *MLDSA65Key) Sign(message []byte, opts *Options) ([]byte, error) {
	sig, err := k.sk.Sign(rand.Reader, message, toBackendOptions(opts))
	if err != nil {
		return nil, fmt.Errorf("chainpq: ml-dsa-65 sign: %w", err)
	}
	return sig, nil
}

// String returns a redacted description and never reveals key material.
func (k *MLDSA65Key) String() string {
	return "chainpq.MLDSA65Key(<redacted>)"
}

// Format writes the same redacted description as String for every value verb,
// so %#v and %d cannot expose the private key through reflection. %T and %p do
// not route through Format: they print the type name and pointer address only.
func (k *MLDSA65Key) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprint(f, k.String())
}

// VerifyMLDSA65 verifies signature over message under the FIPS-encoded
// publicKey, using opts for the signing context. opts may be nil for the empty
// default context and must match the context used to sign. It returns nil on
// success and chainpq.ErrVerification when the signature, message, or public key
// does not verify. If the crypto/mldsa backend is unavailable it returns a
// wrapped chainpq.ErrMLDSAUnavailable. No error carries secret material or any
// detail that could aid forgery.
func VerifyMLDSA65(publicKey, message, signature []byte, opts *Options) error {
	pk, err := newPublicKey(publicKey)
	if err != nil {
		return err
	}
	if mldsa.Verify(pk, message, signature, toBackendOptions(opts)) != nil {
		return chainpq.ErrVerification
	}
	return nil
}
