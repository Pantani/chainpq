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
// # Account addresses
//
// AccountAddress and Bech32Address derive the Cosmos account address of an
// ML-DSA-65 public key using the SDK's OWN code: mldsa65.PubKey.Address(), which
// returns SHA256(pubkey)[:20] (CometBFT tmhash.SumTruncated). This is the
// ed25519-style legacy address scheme, NOT the ADR-028 address.Hash(typ,key)
// double-hash: the SDK's mldsa65.PubKey.Address wires the former (its own source
// comment says it matches "the convention used by ed25519 keys"). Nothing here
// is hand-rolled; the formula is read straight off the pinned v0.55.2 source.
//
// This is DERIVATION parity only: no live Cosmos chain activates ML-DSA-65
// accounts yet, so these addresses are what the SDK WOULD produce, not addresses
// observed on any running network.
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
	sdktypes "github.com/cosmos/cosmos-sdk/types"

	"github.com/Pantani/chainpq/signature"
)

const (
	// PubKeySize is the FIPS 204 packed ML-DSA-65 public-key length in bytes.
	// It matches both chainpq's signature.Key.PublicKey output and the
	// Cosmos SDK mldsa65.PubKey.Key encoding.
	PubKeySize = 1952

	// SignatureSize is the ML-DSA-65 signature length in bytes, identical on
	// both sides of the bridge.
	SignatureSize = 3309

	// SeedSize is the ML-DSA-65 key-generation seed (xi) length in bytes.
	SeedSize = 32

	// AddressSize is the length in bytes of a Cosmos account address derived
	// from an ML-DSA-65 public key: SHA256(pubkey)[:20], the ed25519-style
	// legacy scheme returned by the SDK's mldsa65.PubKey.Address().
	AddressSize = 20
)

var (
	// ErrInvalidPubKey indicates a public key whose length is not PubKeySize.
	ErrInvalidPubKey = errors.New("chainpq/adapters/cosmos: invalid ml-dsa-65 public key length")

	// ErrNilPubKey indicates a nil *mldsa65.PubKey passed to the adapter.
	ErrNilPubKey = errors.New("chainpq/adapters/cosmos: nil cosmos public key")

	// ErrNilKey indicates a nil *signature.Key passed to the adapter.
	ErrNilKey = errors.New("chainpq/adapters/cosmos: nil chainpq key")

	// ErrEmptyHRP indicates an empty bech32 human-readable prefix.
	ErrEmptyHRP = errors.New("chainpq/adapters/cosmos: empty bech32 hrp")

	// ErrUnexpectedPubKeyType indicates the SDK private key's PubKey() was not
	// the expected *mldsa65.PubKey. It cannot happen for a key this package
	// built; the guard turns a would-be nil key into a wrapped, descriptive
	// error instead of silently discarding the type-assertion result.
	ErrUnexpectedPubKeyType = errors.New("chainpq/adapters/cosmos: unexpected cosmos public key type")

	// ErrVerification indicates a well-formed signature that the Cosmos SDK
	// verifier rejected (wrong signature, message, or key). It mirrors the core
	// chainpq signature.Verify convention: a nil error means the signature is
	// valid, and a non-nil error means it is not — so callers cannot mistake a
	// failed verdict for success by checking only err.
	ErrVerification = errors.New("chainpq/adapters/cosmos: ml-dsa-65 signature verification failed")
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
// key from a chainpq *signature.Key. It returns ErrNilKey if k is nil.
func PubKeyFromKey(k *signature.Key) (*sdkmldsa.PubKey, error) {
	if k == nil {
		return nil, ErrNilKey
	}
	return ToCosmosPubKey(k.PublicKey())
}

// FromCosmosPubKey returns a copy of the FIPS-encoded public-key bytes held by a
// Cosmos SDK *mldsa65.PubKey, suitable for chainpq's
// signature.Verify(derivation.MLDSA65, …). It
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

// AccountAddress derives the Cosmos account address of a chainpq FIPS-encoded
// ML-DSA-65 public key (1952 bytes). It returns the 20-byte address exactly as
// the Cosmos SDK computes it, via mldsa65.PubKey.Address() =
// SHA256(pubkey)[:20] (CometBFT tmhash.SumTruncated, the ed25519-style legacy
// scheme — NOT the ADR-028 address.Hash double-hash). The returned slice is a
// fresh copy. It returns a wrapped ErrInvalidPubKey for a wrong-length key; the
// length check also guarantees the SDK Address() call cannot panic.
func AccountAddress(chainpqPub []byte) ([]byte, error) {
	pk, err := ToCosmosPubKey(chainpqPub)
	if err != nil {
		return nil, err
	}
	addr := pk.Address()
	out := make([]byte, len(addr))
	copy(out, addr)
	return out, nil
}

// Bech32Address derives the account address and encodes it in bech32 under the
// human-readable prefix hrp (e.g. "cosmos" yields "cosmos1..."). It uses the
// SDK's own types.Bech32ifyAddressBytes codec. It returns ErrEmptyHRP for an
// empty prefix (the one prefix the SDK codec itself rejects); the SDK's bech32
// encoder does not otherwise validate the prefix, so no claim of HRP
// well-formedness is made here. It returns a wrapped ErrInvalidPubKey for a
// wrong-length key, and defensively wraps any error the SDK codec returns.
func Bech32Address(chainpqPub []byte, hrp string) (string, error) {
	if hrp == "" {
		return "", ErrEmptyHRP
	}
	addr, err := AccountAddress(chainpqPub)
	if err != nil {
		return "", err
	}
	s, err := sdktypes.Bech32ifyAddressBytes(hrp, addr)
	if err != nil {
		return "", fmt.Errorf("chainpq/adapters/cosmos: bech32 encode: %w", err)
	}
	return s, nil
}

// VerifyWithCosmos verifies a chainpq-produced ML-DSA-65 signature using the
// Cosmos SDK verifier. chainpqPub is the 1952-byte FIPS public key and sig is
// the 3309-byte signature over msg. The empty signing context (FIPS 204 default)
// is assumed on both sides.
//
// It follows chainpq's core error-only verification convention (see
// signature.Verify): it returns nil when the signature is valid, a wrapped
// ErrInvalidPubKey when the public key cannot be converted, and ErrVerification
// when the public key is well-formed but the SDK rejects the signature. Returning
// the failed verdict as an error — rather than as a bool beside a nil error —
// prevents a caller from accepting an invalid signature by testing only err.
func VerifyWithCosmos(chainpqPub, msg, sig []byte) error {
	pk, err := ToCosmosPubKey(chainpqPub)
	if err != nil {
		return err
	}
	// Reject a wrong-length signature before handing it to the SDK (A6): a
	// well-formed ML-DSA-65 signature is exactly SignatureSize bytes, and this
	// keeps a truncated or oversized input from reaching the SDK verifier.
	if len(sig) != SignatureSize {
		return fmt.Errorf("%w: signature is %d bytes, want %d", ErrVerification, len(sig), SignatureSize)
	}
	if !pk.VerifySignature(msg, sig) {
		return ErrVerification
	}
	return nil
}

// SignFromSeed produces an ML-DSA-65 signature with the Cosmos SDK key derived
// from the 32-byte xi seed, and returns the signature together with the matching
// FIPS public-key bytes. The returned signature and public key verify under
// chainpq's signature.Verify(derivation.MLDSA65, …), which is how the reverse (SDK-signs,
// chainpq-verifies) direction is bridged. It returns a wrapped ErrInvalidSeed
// equivalent via the SDK when the seed length is wrong.
func SignFromSeed(xi, msg []byte) (sig, pub []byte, err error) {
	priv, err := sdkmldsa.GenPrivKeyFromSeed(xi)
	if err != nil {
		return nil, nil, fmt.Errorf("chainpq/adapters/cosmos: derive cosmos key from seed: %w", err)
	}
	// Best-effort wipe of the SDK private key's backing bytes once signing and
	// public-key extraction are done (A5). PrivKey.Key is the packed FIPS 204
	// secret; it lives in a slice we can zero in place.
	defer clear(priv.Key)
	sig, err = priv.Sign(msg)
	if err != nil {
		return nil, nil, fmt.Errorf("chainpq/adapters/cosmos: cosmos sign: %w", err)
	}
	pk, err := cosmosPubKeyOf(priv)
	if err != nil {
		return nil, nil, err
	}
	pub, err = FromCosmosPubKey(pk)
	if err != nil {
		return nil, nil, err
	}
	return sig, pub, nil
}

// cosmosPubKeyOf extracts the concrete *mldsa65.PubKey from an SDK private key.
// PrivKey.PubKey returns the cryptotypes.PubKey interface; for ML-DSA-65 the
// dynamic type is always *mldsa65.PubKey, so for a key this package built the
// assertion cannot fail. The ok result is nonetheless checked so a future SDK
// change can never silently yield a nil key: a failed assertion returns a
// wrapped ErrUnexpectedPubKeyType.
func cosmosPubKeyOf(priv sdkmldsa.PrivKey) (*sdkmldsa.PubKey, error) {
	pk, ok := priv.PubKey().(*sdkmldsa.PubKey)
	if !ok {
		return nil, fmt.Errorf("%w: got %T", ErrUnexpectedPubKeyType, priv.PubKey())
	}
	return pk, nil
}
