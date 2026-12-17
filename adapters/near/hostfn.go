package near

import (
	"errors"
	"fmt"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/signature"
)

// HostFnMinProtocolVersion is the first NEAR protocol version that enables the
// ml_dsa_verify host function (nearcore 2.14.0).
const HostFnMinProtocolVersion = 87

// ErrHostAbort models nearcore's HostError::MlDsaVerifyInvalidInput, which
// aborts the calling contract. MLDSAVerify wraps it together with
// ErrInvalidSignature or ErrInvalidPubKey.
var ErrHostAbort = errors.New("chainpq/adapters/near: host abort MlDsaVerifyInvalidInput")

// SignMessage signs the full msg with key so that NEAR's ml_dsa_verify host
// function accepts the result: ML-DSA-65 with the empty context and no pre-hash.
// It returns ErrNilKey for a nil key and a wrapped chainpq.ErrUnsupportedScheme
// for a key of another parameter set.
//
// The host function binds nothing but msg. A contract must put the network, its
// own account id, and a nonce in the message, or a signature can be replayed.
//
// This path signs under the empty FIPS 204 context, as ml_dsa_verify requires.
// The operation path (SignOperation / VerifyOperation) binds OperationContext,
// so a signature from this function never verifies as an operation signature,
// and an operation signature never verifies through MLDSAVerify — even over the
// same bytes.
func SignMessage(key *signature.Key, msg []byte) ([]byte, error) {
	if err := checkKey(key); err != nil {
		return nil, err
	}
	sig, err := key.Sign(msg, nil)
	if err != nil {
		return nil, fmt.Errorf("chainpq/adapters/near: sign message: %w", err)
	}
	return sig, nil
}

// MLDSAVerify models NEAR's ml_dsa_verify host function entirely in Go, with the
// host's argument order. It returns true where the host returns 1 and false,
// with a nil error, where the host returns 0: callers must check the bool.
//
// Where the host aborts the contract, because sig or publicKey has the wrong
// length, it returns an error wrapping ErrHostAbort; sig is checked first, as in
// the host. An unavailable crypto/mldsa backend has no host equivalent and is
// returned as chainpq.ErrMLDSAUnavailable without ErrHostAbort.
//
// Gas, register inputs, and memory bounds are not modeled.
func MLDSAVerify(sig, msg, publicKey []byte) (bool, error) {
	if err := checkLengths(sig, publicKey); err != nil {
		return false, fmt.Errorf("%w: %w", ErrHostAbort, err)
	}
	err := signature.Verify(derivation.MLDSA65, publicKey, msg, sig, nil)
	if errors.Is(err, chainpq.ErrVerification) {
		return false, nil
	}
	return err == nil, err
}

// checkLengths applies the host's length checks in the host's order.
func checkLengths(sig, publicKey []byte) error {
	if len(sig) != SignatureSize {
		return fmt.Errorf("%w: want %d bytes, got %d", ErrInvalidSignature, SignatureSize, len(sig))
	}
	if len(publicKey) != PubKeySize {
		return fmt.Errorf("%w: want %d bytes, got %d", ErrInvalidPubKey, PubKeySize, len(publicKey))
	}
	return nil
}
