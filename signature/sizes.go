package signature

import "github.com/Pantani/chainpq/derivation"

// Sizes returns the FIPS-encoded public-key and signature byte lengths for
// scheme (ML-DSA-44: 1312 / 2420, ML-DSA-65: 1952 / 3309, ML-DSA-87: 2592 /
// 4627). It returns a wrapped chainpq.ErrUnsupportedScheme and zeroes for a
// scheme this build does not support. The sizes are read from the crypto/mldsa
// parameter set, so they stay in step with the backend rather than being
// hand-copied constants.
func Sizes(scheme derivation.Scheme) (pubLen, sigLen int, err error) {
	params, err := paramsFor(scheme)
	if err != nil {
		return 0, 0, err
	}
	return params.PublicKeySize(), params.SignatureSize(), nil
}
