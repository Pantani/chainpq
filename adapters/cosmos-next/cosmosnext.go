// Package cosmosnext is a SECOND, version-pinned copy of the chainpq ML-DSA-65
// Cosmos bridge, kept in its own Go module so that it can pin a DIFFERENT
// cosmos-sdk release than adapters/cosmos when releases diverge. Both modules
// currently pin v0.55.2, the latest release that exposes crypto/keys/mldsa65;
// cross-version parity between v0.55.1 and v0.55.2 was established and recorded
// in docs/COMPATIBILITY.md before this module was bumped.
//
// # Why this module exists (and what it does NOT prove)
//
// A go.mod pins exactly one version, so proving the ML-DSA-65 signature / key /
// address parity against two cosmos-sdk releases needs two modules. When a new
// SDK release with mldsa65 appears, adapters/cosmos will track it first while
// this module holds the previous release; CI then exercises the new cross-version
// matrix automatically. The parity tests here build against v0.55.2 and are
// exercised in CI, so the version matrix in docs/COMPATIBILITY.md is TESTED,
// not merely asserted.
//
// Honest caveat: v0.55.1 and v0.55.2 ship a byte-identical crypto/keys/mldsa65
// and the identical backend (cometbft v0.40.0 -> cloudflare/circl v1.6.3). This
// module therefore proves the adapter builds and parity holds — i.e. API /
// release stability — and is NOT an independent cipher implementation. The
// genuinely independent FIPS 204 cross-check is chainpq's Go stdlib crypto/mldsa
// versus the SDK's circl backend, which the adapters/cosmos suite asserts.
//
// The TestLinkedSDKVersion test reads the linked build info and fails unless the
// cosmos-sdk dependency really is PinnedSDKVersion, so no untested version can
// be claimed.
package cosmosnext

import (
	"errors"
	"fmt"

	sdkmldsa "github.com/cosmos/cosmos-sdk/crypto/keys/mldsa65"
)

const (
	// PubKeySize is the FIPS 204 packed ML-DSA-65 public-key length in bytes.
	PubKeySize = 1952
	// SignatureSize is the ML-DSA-65 signature length in bytes.
	SignatureSize = 3309
	// SeedSize is the ML-DSA-65 key-generation seed (xi) length in bytes.
	SeedSize = 32
	// AddressSize is the Cosmos account-address length: SHA256(pubkey)[:20].
	AddressSize = 20
	// PinnedSDKVersion is the cosmos-sdk release this module is built against.
	PinnedSDKVersion = "v0.55.2"
)

// ErrInvalidPubKey indicates a public key whose length is not PubKeySize.
var ErrInvalidPubKey = errors.New("chainpq/adapters/cosmos-next: invalid ml-dsa-65 public key length")

// ErrVerification indicates a well-formed signature that the v0.55.2 SDK
// verifier rejected. It mirrors the core chainpq signature.Verify convention: a
// nil error means the signature is valid, so a caller cannot mistake a failed
// verdict for success by checking only err.
var ErrVerification = errors.New("chainpq/adapters/cosmos-next: ml-dsa-65 signature verification failed")

// pubBytesOf returns a fresh copy of the FIPS public-key bytes of an SDK private
// key via the cryptotypes.PubKey interface (so there is no concrete-type
// assertion to defend against).
func pubBytesOf(priv sdkmldsa.PrivKey) []byte {
	b := priv.PubKey().Bytes()
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

// PubFromSeed derives the 1952-byte FIPS public key from the 32-byte xi seed
// using the v0.55.2 SDK. The returned slice is a fresh copy.
func PubFromSeed(xi []byte) ([]byte, error) {
	priv, err := sdkmldsa.GenPrivKeyFromSeed(xi)
	if err != nil {
		return nil, fmt.Errorf("chainpq/adapters/cosmos-next: derive from seed: %w", err)
	}
	// Best-effort wipe of the SDK private key's backing bytes (A5).
	defer clear(priv.Key)
	return pubBytesOf(priv), nil
}

// SignFromSeed signs msg with the v0.55.2 SDK key derived from xi and returns the
// signature together with the matching public key.
func SignFromSeed(xi, msg []byte) (sig, pub []byte, err error) {
	priv, err := sdkmldsa.GenPrivKeyFromSeed(xi)
	if err != nil {
		return nil, nil, fmt.Errorf("chainpq/adapters/cosmos-next: derive from seed: %w", err)
	}
	// Best-effort wipe of the SDK private key's backing bytes (A5).
	defer clear(priv.Key)
	sig, err = priv.Sign(msg)
	if err != nil {
		return nil, nil, fmt.Errorf("chainpq/adapters/cosmos-next: sign: %w", err)
	}
	return sig, pubBytesOf(priv), nil
}

// Verify checks sig over msg under pub with the v0.55.2 SDK verifier, following
// chainpq's core error-only convention (see signature.Verify): it returns nil
// when the signature is valid, a wrapped ErrInvalidPubKey when pub has the wrong
// length, and ErrVerification when pub is well-formed but the SDK rejects the
// signature. Returning the failed verdict as an error prevents a caller from
// accepting an invalid signature by testing only err.
func Verify(pub, msg, sig []byte) error {
	if len(pub) != PubKeySize {
		return fmt.Errorf("%w: want %d bytes, got %d", ErrInvalidPubKey, PubKeySize, len(pub))
	}
	// Reject a wrong-length signature before handing it to the SDK (A6).
	if len(sig) != SignatureSize {
		return fmt.Errorf("%w: signature is %d bytes, want %d", ErrVerification, len(sig), SignatureSize)
	}
	if !(&sdkmldsa.PubKey{Key: pub}).VerifySignature(msg, sig) {
		return ErrVerification
	}
	return nil
}

// AccountAddress derives the account address (SHA256(pub)[:20]) via the v0.55.2
// SDK's own mldsa65.PubKey.Address(). The returned slice is a fresh copy. It
// returns a wrapped ErrInvalidPubKey for a wrong-length key; the length check
// also guarantees the SDK Address() call cannot panic.
func AccountAddress(pub []byte) ([]byte, error) {
	if len(pub) != PubKeySize {
		return nil, fmt.Errorf("%w: want %d bytes, got %d", ErrInvalidPubKey, PubKeySize, len(pub))
	}
	addr := (&sdkmldsa.PubKey{Key: pub}).Address()
	out := make([]byte, len(addr))
	copy(out, addr)
	return out, nil
}
