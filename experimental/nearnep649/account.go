package nearnep649

import (
	"crypto/sha3"
	"fmt"

	"github.com/Pantani/chainpq"
)

const (
	// MLDSA65PublicKeyLen is the FIPS 204 ML-DSA-65 public key size in bytes.
	MLDSA65PublicKeyLen = 1952
	// publicKeyPrefix tags a full ML-DSA-65 public key string (NEP-645).
	publicKeyPrefix = "ml-dsa-65:"
	// keyHashPrefix tags the hashed access-key handle shown in key listings.
	keyHashPrefix = "ml-dsa-65-hash:"
	// pubKeyHashTag is NEP-645's domain-separation tag, hashed together with
	// the public key to form the on-chain handle. Hashing the key without this
	// tag does not match what NEAR stores.
	pubKeyHashTag = "near:ml-dsa-65-pubkey-hash:v1"
)

// PublicKeyString returns the NEAR string form of an ML-DSA-65 public key:
// "ml-dsa-65:" followed by the base58-encoded 1952-byte key. pub must be the
// FIPS 204 public key or it returns a wrapped chainpq.ErrInvalidPublicKey. The
// public key is not secret.
func PublicKeyString(pub []byte) (string, error) {
	if len(pub) != MLDSA65PublicKeyLen {
		return "", fmt.Errorf("%w: ml-dsa-65 public key must be %d bytes, got %d", chainpq.ErrInvalidPublicKey, MLDSA65PublicKeyLen, len(pub))
	}
	return publicKeyPrefix + base58Encode(pub), nil
}

// AccountKeyHash returns NEAR's hashed access-key handle for an ML-DSA-65 public
// key, as it appears in access-key listings: "ml-dsa-65-hash:" followed by the
// base58-encoded SHA3-256 digest of pubKeyHashTag || pub (NEP-645). This hash
// is what NEAR stores on-chain in place of the full key. pub must be the FIPS
// 204 public key or it returns a wrapped chainpq.ErrInvalidPublicKey.
func AccountKeyHash(pub []byte) (string, error) {
	if len(pub) != MLDSA65PublicKeyLen {
		return "", fmt.Errorf("%w: ml-dsa-65 public key must be %d bytes, got %d", chainpq.ErrInvalidPublicKey, MLDSA65PublicKeyLen, len(pub))
	}
	h := sha3.New256()
	_, _ = h.Write([]byte(pubKeyHashTag))
	_, _ = h.Write(pub)
	return keyHashPrefix + base58Encode(h.Sum(nil)), nil
}
