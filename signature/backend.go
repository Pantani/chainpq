package signature

import (
	"crypto/mldsa"
	"fmt"
	"sync"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/derivation"
)

// Seams over the crypto/mldsa constructors. Production code always binds the
// real standard-library functions; tests rebind them to exercise the
// backend-unavailable error paths, which otherwise fire only under a build
// against FIPS 140-3 Go Cryptographic Module v1.0.0 (it predates ML-DSA;
// v1.26.0 includes it).
var (
	mldsaNewPrivateKey = mldsa.NewPrivateKey
	mldsaNewPublicKey  = mldsa.NewPublicKey
)

// paramsFor maps a PQHD scheme index to the crypto/mldsa parameter set that
// implements it. The MLDSAxx constructors memoize their result in the standard
// library, so this is a cheap, allocation-free accessor that keeps the
// parameter choice in one place. An index this build does not support yields a
// wrapped chainpq.ErrUnsupportedScheme and the zero Parameters value; callers
// must check the error before using the parameters.
func paramsFor(scheme derivation.Scheme) (mldsa.Parameters, error) {
	switch scheme {
	case derivation.MLDSA44:
		return mldsa.MLDSA44(), nil
	case derivation.MLDSA65:
		return mldsa.MLDSA65(), nil
	case derivation.MLDSA87:
		return mldsa.MLDSA87(), nil
	default:
		return mldsa.Parameters{}, fmt.Errorf("%w: %d", chainpq.ErrUnsupportedScheme, uint32(scheme))
	}
}

// newPrivateKey builds the backend private key for params from a seed the
// caller has already validated to be xiLen bytes. With a correctly sized seed
// the only way crypto/mldsa can fail is backend unavailability (a FIPS 140-3
// module v1.0.0 build), so any error is wrapped as chainpq.ErrMLDSAUnavailable.
func newPrivateKey(params mldsa.Parameters, seed []byte) (*mldsa.PrivateKey, error) {
	sk, err := mldsaNewPrivateKey(params, seed)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", chainpq.ErrMLDSAUnavailable, err)
	}
	return sk, nil
}

// newPublicKey decodes a FIPS-encoded public key under params. A decode error
// means either the backend is unavailable or the encoding is malformed (wrong
// length or not a valid key for this parameter set); the one-time backendProbe
// tells these apart so a bad public key reports as a verification failure and
// only a missing backend reports as unavailable.
func newPublicKey(params mldsa.Parameters, encoding []byte) (*mldsa.PublicKey, error) {
	pk, err := mldsaNewPublicKey(params, encoding)
	if err == nil {
		return pk, nil
	}
	if probeErr := backendProbe(); probeErr != nil {
		return nil, fmt.Errorf("%w: %w", chainpq.ErrMLDSAUnavailable, probeErr)
	}
	return nil, chainpq.ErrVerification
}

// toBackendOptions maps the public Options to crypto/mldsa.Options. A nil opts
// yields the empty default context (FIPS 204, no domain separation).
func toBackendOptions(opts *Options) *mldsa.Options {
	if opts == nil {
		return &mldsa.Options{}
	}
	return &mldsa.Options{Context: opts.Context}
}

// backendProbe reports, once per process, whether the crypto/mldsa backend is
// available. A mldsa.PrivateKeySize zero seed is always valid input and the
// parameter set does not affect availability, so the only way this construction
// fails is that the backend is unavailable; the result is memoized because that
// condition is fixed for the life of the process.
var backendProbe = sync.OnceValue(func() error {
	_, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, mldsa.PrivateKeySize))
	return err
})
