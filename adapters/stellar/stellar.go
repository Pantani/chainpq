// Package stellar is an EXPERIMENTAL verify-in-Go model of the three Soroban
// host functions Stellar added in CAP-0087 (protocol 30): verify_sig_ml_dsa_44,
// verify_sig_ml_dsa_65, and verify_sig_ml_dsa_87. It is a SEPARATE Go module
// (adapters/stellar) that depends only on the Go standard library and chainpq.
//
// # What this adapter is
//
// CAP-0087 exposes the FIPS 204 external, pure ML-DSA.Verify(pk, M, sigma, ctx)
// to smart contracts. VerifySig takes the same four byte strings and applies the
// same acceptance rules, so a signature it accepts is one the host function is
// specified to accept. Unlike chainpq's digest-shaped prototypes, there is no
// prototype encoding here: the message is passed whole, with no chain-defined
// digest, prefix, or pre-hash.
//
// # What it is NOT
//
//   - It is NOT account authentication. Stellar accounts still sign transactions
//     with ed25519. ML-DSA is checked only by a CONTRACT that calls the host
//     function, for example a custom (smart) account's __check_auth.
//
//   - It is NOT on-chain evidence. Verification runs entirely in Go; nothing is
//     submitted to a Stellar network and no XDR encoder is provided. An opt-in
//     test (interop/soroban) runs its signatures through a contract in the local
//     Soroban VM.
//
//   - It does NOT meter. The host also charges a CPU budget and fails when it is
//     exhausted; VerifySig models input validity only.
//
//   - It implies no mnemonic-level interoperability with any Stellar wallet.
//
// # Replay protection is the caller's job
//
// The host function verifies exactly the bytes it is given. It binds neither the
// network, the contract, nor a nonce. A contract must put those in the message
// (a custom account's signature_payload already commits to them), or a valid
// signature can be replayed elsewhere.
//
// # Secret handling
//
// Sign takes an already-constructed *signature.Key; chainpq never exports
// private-key bytes. Public keys, messages, contexts, and signatures are public.
// No error carries secret material, and this package never logs.
package stellar

import (
	"errors"
	"fmt"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/signature"
)

const (
	// MinProtocolVersion is the first Stellar protocol version that exports the
	// CAP-0087 host functions.
	MinProtocolVersion = 30

	// MaxContextSize is the longest FIPS 204 context, in bytes, the host
	// functions accept.
	MaxContextSize = 255
)

var (
	// ErrNilKey indicates a nil *signature.Key passed to Sign.
	ErrNilKey = errors.New("chainpq/adapters/stellar: nil chainpq key")

	// ErrInvalidInput models the host's single failure mode: CAP-0087 reports
	// every rejection as a Crypto/InvalidInput trap. Each input VerifySig rejects
	// wraps it, together with a more specific error the host does not expose.
	ErrInvalidInput = errors.New("chainpq/adapters/stellar: host trap Crypto/InvalidInput")

	// ErrInvalidPubKey indicates a public key of the wrong length for the scheme.
	ErrInvalidPubKey = errors.New("invalid ml-dsa public key length")

	// ErrInvalidSignature indicates a signature of the wrong length for the scheme.
	ErrInvalidSignature = errors.New("invalid ml-dsa signature length")

	// ErrContextTooLong indicates a context longer than MaxContextSize.
	ErrContextTooLong = errors.New("ml-dsa context too long")
)

// HostFunction describes one CAP-0087 host function.
type HostFunction struct {
	// Name is the function's name in the Soroban environment interface.
	Name string

	// Module and Export are the short names a contract's Wasm import uses.
	Module, Export string

	// PublicKeySize and SignatureSize are the exact input lengths, in bytes, the
	// function requires.
	PublicKeySize, SignatureSize int
}

// HostFunctionFor returns the CAP-0087 host function that verifies scheme, or a
// wrapped chainpq.ErrUnsupportedScheme if there is none.
func HostFunctionFor(scheme derivation.Scheme) (HostFunction, error) {
	switch scheme {
	case derivation.MLDSA44:
		return HostFunction{"verify_sig_ml_dsa_44", "c", "A", 1312, 2420}, nil
	case derivation.MLDSA65:
		return HostFunction{"verify_sig_ml_dsa_65", "c", "B", 1952, 3309}, nil
	case derivation.MLDSA87:
		return HostFunction{"verify_sig_ml_dsa_87", "c", "C", 2592, 4627}, nil
	default:
		return HostFunction{}, fmt.Errorf("%w: no CAP-0087 host function for %s", chainpq.ErrUnsupportedScheme, scheme)
	}
}

// Sign signs the full msg under context with key, producing a signature the host
// function for key.Scheme() accepts. context may be nil for the empty FIPS 204
// default; the contract must pass the same bytes. It returns ErrNilKey for a nil
// key and a wrapped ErrContextTooLong for a context over MaxContextSize.
func Sign(key *signature.Key, msg, context []byte) ([]byte, error) {
	if key == nil {
		return nil, ErrNilKey
	}
	if err := checkContext(context); err != nil {
		return nil, fmt.Errorf("chainpq/adapters/stellar: sign: %w", err)
	}
	sig, err := key.Sign(msg, &signature.Options{Context: string(context)})
	if err != nil {
		return nil, fmt.Errorf("chainpq/adapters/stellar: sign: %w", err)
	}
	return sig, nil
}

// VerifySig models the CAP-0087 host function for scheme, with the host's
// argument order. It returns nil where the host returns Void. Where the host
// traps it returns an error wrapping ErrInvalidInput and one of ErrInvalidPubKey,
// ErrInvalidSignature, ErrContextTooLong, or chainpq.ErrVerification.
//
// Conditions with no host equivalent do not wrap ErrInvalidInput: an unsupported
// scheme (chainpq.ErrUnsupportedScheme) and an unavailable crypto/mldsa backend
// (chainpq.ErrMLDSAUnavailable).
func VerifySig(scheme derivation.Scheme, publicKey, msg, sig, context []byte) error {
	fn, err := HostFunctionFor(scheme)
	if err != nil {
		return err
	}
	if err := checkInputs(fn, publicKey, sig, context); err != nil {
		return fmt.Errorf("%w: %s: %w", ErrInvalidInput, fn.Name, err)
	}
	err = signature.Verify(scheme, publicKey, msg, sig, &signature.Options{Context: string(context)})
	if errors.Is(err, chainpq.ErrVerification) {
		return fmt.Errorf("%w: %s: %w", ErrInvalidInput, fn.Name, err)
	}
	return err
}

// checkInputs applies the host's length checks in the host's order.
func checkInputs(fn HostFunction, publicKey, sig, context []byte) error {
	if len(publicKey) != fn.PublicKeySize {
		return fmt.Errorf("%w: want %d bytes, got %d", ErrInvalidPubKey, fn.PublicKeySize, len(publicKey))
	}
	if len(sig) != fn.SignatureSize {
		return fmt.Errorf("%w: want %d bytes, got %d", ErrInvalidSignature, fn.SignatureSize, len(sig))
	}
	return checkContext(context)
}

func checkContext(context []byte) error {
	if len(context) > MaxContextSize {
		return fmt.Errorf("%w: at most %d bytes, got %d", ErrContextTooLong, MaxContextSize, len(context))
	}
	return nil
}
