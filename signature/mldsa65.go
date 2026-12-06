package signature

import (
	"crypto/mldsa"
	"fmt"
	"sync"

	"github.com/Pantani/chainpq"
)

// params returns the fixed ML-DSA-65 parameter set. MLDSA65 memoizes its result
// in the standard library, so this is a cheap, allocation-free accessor that
// keeps the parameter choice in one place.
func params() mldsa.Parameters {
	return mldsa.MLDSA65()
}

// newPrivateKey builds the backend private key from a seed the caller has
// already validated to be mldsa.PrivateKeySize bytes. With a correctly sized
// seed the only way crypto/mldsa can fail is backend unavailability (the FIPS
// 140-3 module build), so any error is wrapped as chainpq.ErrMLDSAUnavailable.
func newPrivateKey(seed []byte) (*mldsa.PrivateKey, error) {
	sk, err := mldsa.NewPrivateKey(params(), seed)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", chainpq.ErrMLDSAUnavailable, err)
	}
	return sk, nil
}

// newPublicKey decodes a FIPS-encoded ML-DSA-65 public key. A decode error means
// either the backend is unavailable or the encoding is malformed; the one-time
// backendProbe tells these apart so a bad public key reports as a verification
// failure and only a missing backend reports as unavailable.
func newPublicKey(encoding []byte) (*mldsa.PublicKey, error) {
	pk, err := mldsa.NewPublicKey(params(), encoding)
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
// available. A mldsa.PrivateKeySize zero seed is always valid input, so the only
// way this construction fails is that the backend is unavailable; the result is
// memoized because that condition is fixed for the life of the process.
var backendProbe = sync.OnceValue(func() error {
	_, err := mldsa.NewPrivateKey(params(), make([]byte, mldsa.PrivateKeySize))
	return err
})
