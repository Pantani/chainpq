// Package cosmos bridges chainpq ML-DSA-65 keys and signatures to the Cosmos
// SDK's github.com/cosmos/cosmos-sdk/crypto/keys/mldsa65 types, so that a
// signature produced by chainpq can be verified by the SDK and vice versa.
//
// It is deliberately a SEPARATE Go module (adapters/cosmos) so the heavy
// cosmos-sdk dependency never enters the core chainpq module's go.mod.
//
// # What this adapter proves, and what it does NOT
//
// chainpq and the Cosmos SDK both implement ML-DSA-65 (FIPS 204), so the key
// and signature byte formats are identical: a public key is the 1952-byte
// FIPS 204 packed encoding and a signature is 3309 bytes. This adapter exploits
// that to move keys and signatures across the boundary. SIGNATURE and KEY-FORMAT
// parity is what it bridges and what the tests verify.
//
// It does NOT provide derivation parity. chainpq derives the 32-byte xi seed via
// PQHD v0.1.0 (BIP-85 over a hardened BIP-32 path); the Cosmos SDK v0.55 default
// derives ML-DSA account keys along the shared secp256k1 BIP-32 path. The SAME
// mnemonic therefore yields DIFFERENT keys in chainpq versus the SDK default.
// Do not read any function here as a claim of mnemonic-level interoperability.
//
// It also does NOT provide account addresses. The SDK's mldsa65 package is
// validator-oriented and, by its own documentation, does not implement ADR-28
// account-address derivation. Account-level addressing is out of scope here.
//
// # Secret handling
//
// SignFromSeed takes the 32-byte xi seed because chainpq intentionally never
// exports private-key bytes. The seed is the caller's to protect and wipe; this
// package keeps no copy of it beyond the SDK key it builds for the one call, and
// no error or String output carries secret material.
package cosmos

import (
	"errors"
	"fmt"

	sdkmldsa "github.com/cosmos/cosmos-sdk/crypto/keys/mldsa65"

	"github.com/Pantani/chainpq/signature"
)

const (
	// PubKeySize is the FIPS 204 packed ML-DSA-65 public-key length in bytes.
	// It matches both chainpq's signature.MLDSA65Key.PublicKey output and the
	// Cosmos SDK mldsa65.PubKey.Key encoding.
	PubKeySize = 1952

	// SignatureSize is the ML-DSA-65 signature length in bytes, identical on
	// both sides of the bridge.
	SignatureSize = 3309

	// SeedSize is the ML-DSA-65 key-generation seed (xi) length in bytes.
	SeedSize = 32
)

var (
	// ErrInvalidPubKey indicates a public key whose length is not PubKeySize.
	ErrInvalidPubKey = errors.New("chainpq/adapters/cosmos: invalid ml-dsa-65 public key length")

	// ErrNilPubKey indicates a nil *mldsa65.PubKey passed to the adapter.
	ErrNilPubKey = errors.New("chainpq/adapters/cosmos: nil cosmos public key")

	// ErrNilKey indicates a nil *signature.MLDSA65Key passed to the adapter.
	ErrNilKey = errors.New("chainpq/adapters/cosmos: nil chainpq key")
)

// ToCosmosPubKey wraps a chainpq FIPS-encoded ML-DSA-65 public key (1952 bytes)
// as a Cosmos SDK *mldsa65.PubKey. It copies the input so the returned key does
// not alias the caller's slice. It returns a wrapped ErrInvalidPubKey if the
// length is wrong.
func ToCosmosPubKey(chainpqPub []byte) (*sdkmldsa.PubKey, error) {
	if len(chainpqPub) != PubKeySize {
		return nil, fmt.Errorf("%w: want %d bytes, got %d", ErrInvalidPubKey, PubKeySize, len(chainpqPub))
	}
	key := make([]byte, len(chainpqPub))
	copy(key, chainpqPub)
	return &sdkmldsa.PubKey{Key: key}, nil
}

// PubKeyFromKey is a convenience over ToCosmosPubKey that reads the public
// key from a chainpq *signature.MLDSA65Key. It returns ErrNilKey if k is nil.
func PubKeyFromKey(k *signature.MLDSA65Key) (*sdkmldsa.PubKey, error) {
	if k == nil {
		return nil, ErrNilKey
	}
	return ToCosmosPubKey(k.PublicKey())
}

// FromCosmosPubKey returns a copy of the FIPS-encoded public-key bytes held by a
// Cosmos SDK *mldsa65.PubKey, suitable for chainpq's signature.VerifyMLDSA65. It
// returns ErrNilPubKey if pk is nil and a wrapped ErrInvalidPubKey if the stored
// length is wrong.
func FromCosmosPubKey(pk *sdkmldsa.PubKey) ([]byte, error) {
	if pk == nil {
		return nil, ErrNilPubKey
	}
	if len(pk.Key) != PubKeySize {
		return nil, fmt.Errorf("%w: want %d bytes, got %d", ErrInvalidPubKey, PubKeySize, len(pk.Key))
	}
	out := make([]byte, len(pk.Key))
	copy(out, pk.Key)
	return out, nil
}

// VerifyWithCosmos verifies a chainpq-produced ML-DSA-65 signature using the
// Cosmos SDK verifier. chainpqPub is the 1952-byte FIPS public key and sig is
// the 3309-byte signature over msg. It reports the SDK verdict and returns an
// error only when the public key cannot be converted. The empty signing context
// (FIPS 204 default) is assumed on both sides.
func VerifyWithCosmos(chainpqPub, msg, sig []byte) (bool, error) {
	pk, err := ToCosmosPubKey(chainpqPub)
	if err != nil {
		return false, err
	}
	return pk.VerifySignature(msg, sig), nil
}

// SignFromSeed produces an ML-DSA-65 signature with the Cosmos SDK key derived
// from the 32-byte xi seed, and returns the signature together with the matching
// FIPS public-key bytes. The returned signature and public key verify under
// chainpq's signature.VerifyMLDSA65, which is how the reverse (SDK-signs,
// chainpq-verifies) direction is bridged. It returns a wrapped ErrInvalidSeed
// equivalent via the SDK when the seed length is wrong.
func SignFromSeed(xi, msg []byte) (sig, pub []byte, err error) {
	priv, err := sdkmldsa.GenPrivKeyFromSeed(xi)
	if err != nil {
		return nil, nil, fmt.Errorf("chainpq/adapters/cosmos: derive cosmos key from seed: %w", err)
	}
	sig, err = priv.Sign(msg)
	if err != nil {
		return nil, nil, fmt.Errorf("chainpq/adapters/cosmos: cosmos sign: %w", err)
	}
	pub, err = FromCosmosPubKey(cosmosPubKeyOf(priv))
	if err != nil {
		return nil, nil, err
	}
	return sig, pub, nil
}

// cosmosPubKeyOf extracts the concrete *mldsa65.PubKey from an SDK private key.
// PrivKey.PubKey returns the cryptotypes.PubKey interface; for ML-DSA-65 the
// dynamic type is always *mldsa65.PubKey, so the assertion cannot fail for a key
// this package built.
func cosmosPubKeyOf(priv sdkmldsa.PrivKey) *sdkmldsa.PubKey {
	pk, _ := priv.PubKey().(*sdkmldsa.PubKey)
	return pk
}
