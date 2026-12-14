// Package signature wraps the ML-DSA (FIPS 204) signature schemes for chainpq.
// It is the only place the crypto/mldsa backend is used; callers see a small,
// stable API of opaque byte slices and the Key handle, never the backend types.
//
// # Scope
//
// This package signs and verifies with the three active PQHD ML-DSA parameter
// sets — ML-DSA-44 (scheme 200), ML-DSA-65 (201), and ML-DSA-87 (202) — all
// selected by a derivation.Scheme. It does not derive keys: the 32-byte xi seed
// comes from github.com/Pantani/chainpq/experimental/pqhdv010 (PQHD v0.1.0) or
// any other 32-byte source the caller trusts. Public keys and signatures are
// FIPS-encoded; their sizes depend on the scheme (ML-DSA-44: 1312-byte key,
// 2420-byte signature; ML-DSA-65: 1952 / 3309; ML-DSA-87: 2592 / 4627).
//
// # Secret handling
//
// A Key holds the private key in an unexported field; it never marshals, never
// logs, and its String method is redacted. Public keys are not secret and are
// returned as bytes. The xi seed passed to NewFromSeed is the caller's to
// protect and wipe; this package keeps no copy of it beyond the crypto/mldsa
// key it builds.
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
	"github.com/Pantani/chainpq/derivation"
)

// xiLen is the chainpq/PQHD invariant for the xi seed: every active ML-DSA
// scheme takes a 32-byte registry output (output_bytes: 32). This is the public
// contract NewFromSeed enforces, expressed in chainpq's own terms rather than
// borrowed from a backend constant. A test asserts it equals the crypto/mldsa
// seed size, so a backend change that broke the equality would fail CI instead
// of silently redefining chainpq's accepted seed length.
const xiLen = 32

// Options carries the ML-DSA signing context. The zero value (empty Context) is
// the FIPS 204 default and is correct unless a protocol documents a
// domain-separation value. The same Options must be used to sign and verify.
type Options struct {
	// Context distinguishes signatures made for different purposes. It must be
	// at most 255 bytes and must match between signing and verification.
	Context string
}

// Key is a chainpq handle to an ML-DSA private key for one of the supported
// schemes. It holds the backend key in an unexported field, is safe for
// concurrent use, and must be created with NewFromSeed. Its zero value is not
// usable. The key is secret: it never serializes and never appears in logs,
// errors, or String. It is always used through a pointer and must not be
// copied — the _ noCopy field makes `go vet -copylocks` report a copy. That is
// a vet check, not a compiler error, and Format has a pointer receiver, so a
// copied Key is formatted by reflection. The backend key is therefore held
// behind the sk accessor closure, not in a pointer field: fmt prints a func as
// an address under every verb, whereas it follows a pointer under the verbs a
// pointer does not support (%s, %q) and would dump the private key.
type Key struct {
	_      noCopy
	scheme derivation.Scheme
	sk     func() *mldsa.PrivateKey
}

// MLDSA65Key is retained for backward compatibility and is an alias for Key:
// the handle is scheme-tagged, so an MLDSA65Key built by NewMLDSA65FromSeed and
// a Key built by NewFromSeed are the same type. New code should use Key.
//
// Deprecated: the "65" in the name is misleading — this is an alias for the
// scheme-tagged Key, which can hold a key for any supported ML-DSA scheme, not
// only ML-DSA-65. Use Key. Retained for backward compatibility; scheduled for
// removal in the 1.0 API freeze.
type MLDSA65Key = Key

// NewFromSeed builds an ML-DSA key for scheme from the 32-byte xi seed. scheme
// must be one of derivation.MLDSA44, MLDSA65, or MLDSA87 or it returns a wrapped
// chainpq.ErrUnsupportedScheme. xi must be exactly 32 bytes or it returns a
// wrapped chainpq.ErrInvalidSeedLength; if the crypto/mldsa backend is
// unavailable (for example under FIPS 140-3 module v1.0.0) it returns a wrapped
// chainpq.ErrMLDSAUnavailable. No error carries the seed or any other secret.
func NewFromSeed(scheme derivation.Scheme, xi []byte) (*Key, error) {
	params, err := paramsFor(scheme)
	if err != nil {
		return nil, err
	}
	if len(xi) != xiLen {
		return nil, fmt.Errorf("%w: %s xi must be %d bytes", chainpq.ErrInvalidSeedLength, scheme, xiLen)
	}
	sk, err := newPrivateKey(params, xi)
	if err != nil {
		return nil, err
	}
	return &Key{scheme: scheme, sk: func() *mldsa.PrivateKey { return sk }}, nil
}

// NewMLDSA65FromSeed builds an ML-DSA-65 key from the 32-byte xi seed. It is a
// convenience wrapper over NewFromSeed(derivation.MLDSA65, xi) retained for
// backward compatibility.
//
// Deprecated: use NewFromSeed(derivation.MLDSA65, xi). Retained as a working
// wrapper for backward compatibility; scheduled for removal in the 1.0 API
// freeze.
func NewMLDSA65FromSeed(xi []byte) (*MLDSA65Key, error) {
	return NewFromSeed(derivation.MLDSA65, xi)
}

// Scheme reports which ML-DSA parameter set this key uses.
func (k *Key) Scheme() derivation.Scheme {
	return k.scheme
}

// PublicKey returns the FIPS-encoded ML-DSA public key for the key's scheme
// (1312, 1952, or 2592 bytes for ML-DSA-44/65/87). The public key is not secret
// and is safe to publish, log, or fingerprint.
func (k *Key) PublicKey() []byte {
	return k.sk().PublicKey().Bytes()
}

// Sign returns an ML-DSA signature over message using opts for the signing
// context. opts may be nil for the empty default context. Signing is randomized
// via crypto/rand. It returns a wrapped error on failure (for example a context
// longer than 255 bytes); the error never carries the message or the key.
func (k *Key) Sign(message []byte, opts *Options) ([]byte, error) {
	sig, err := k.sk().Sign(rand.Reader, message, toBackendOptions(opts))
	if err != nil {
		return nil, fmt.Errorf("chainpq: %s sign: %w", k.scheme, err)
	}
	return sig, nil
}

// String returns a redacted description and never reveals key material. It
// names the scheme (non-secret) to aid debugging.
func (k *Key) String() string {
	return fmt.Sprintf("chainpq.Key(%s, <redacted>)", k.scheme)
}

// Format writes the same redacted description as String for every value verb,
// so %#v and %d cannot expose the private key through reflection. %T and %p do
// not route through Format: they print the type name and pointer address only.
func (k *Key) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprint(f, k.String())
}

// Verify verifies signature over message under the FIPS-encoded publicKey for
// scheme, using opts for the signing context. scheme must be one of the
// supported ML-DSA schemes or it returns a wrapped chainpq.ErrUnsupportedScheme.
// opts may be nil for the empty default context and must match the context used
// to sign. It returns nil on success and chainpq.ErrVerification when the
// signature, message, or public key does not verify (including a public key or
// signature of the wrong length for scheme). If the crypto/mldsa backend is
// unavailable it returns a wrapped chainpq.ErrMLDSAUnavailable. No error carries
// secret material or any detail that could aid forgery.
func Verify(scheme derivation.Scheme, publicKey, message, signature []byte, opts *Options) error {
	params, err := paramsFor(scheme)
	if err != nil {
		return err
	}
	pk, err := newPublicKey(params, publicKey)
	if err != nil {
		return err
	}
	if mldsa.Verify(pk, message, signature, toBackendOptions(opts)) != nil {
		return chainpq.ErrVerification
	}
	return nil
}

// VerifyMLDSA65 verifies an ML-DSA-65 signature. It is a convenience wrapper
// over Verify(derivation.MLDSA65, ...) retained for backward compatibility.
//
// Deprecated: use Verify(derivation.MLDSA65, ...). Retained as a working
// wrapper for backward compatibility; scheduled for removal in the 1.0 API
// freeze.
func VerifyMLDSA65(publicKey, message, signature []byte, opts *Options) error {
	return Verify(derivation.MLDSA65, publicKey, message, signature, opts)
}
