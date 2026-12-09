package suiv1853

import (
	"encoding/hex"
	"fmt"

	"golang.org/x/crypto/blake2b"

	"github.com/Pantani/chainpq"
)

const (
	// SchemeFlag is Sui's signature-scheme flag byte for ML-DSA-65, the first
	// byte hashed into both the address and a serialized signature.
	SchemeFlag = 0x07
	// PublicKeyLen is the FIPS 204 ML-DSA-65 public key size in bytes.
	PublicKeyLen = 1952
	// AddressLen is the Sui address size in bytes.
	AddressLen = 32
	// XiSeedLen is the FIPS 204 ML-DSA-65 key-generation seed (xi) length in
	// bytes, the value DeriveSeed returns and the byte length Sui stores in a
	// suiprivkey after its flag byte.
	XiSeedLen = 32
)

// Address returns the 32-byte Sui address for an ML-DSA-65 public key:
// Blake2b-256(SchemeFlag || pub). pub must be the 1952-byte FIPS 204 key or it
// returns a wrapped chainpq.ErrInvalidPublicKey. The public key and the address
// are not secret.
func Address(pub []byte) ([AddressLen]byte, error) {
	var out [AddressLen]byte
	if len(pub) != PublicKeyLen {
		return out, fmt.Errorf("%w: ml-dsa-65 public key must be %d bytes, got %d", chainpq.ErrInvalidPublicKey, PublicKeyLen, len(pub))
	}
	buf := make([]byte, 1+PublicKeyLen)
	buf[0] = SchemeFlag
	copy(buf[1:], pub)
	out = blake2b.Sum256(buf)
	return out, nil
}

// AddressHex returns the canonical Sui address string for an ML-DSA-65 public
// key: "0x" followed by the lowercase hex of the 32-byte address. pub must be
// the 1952-byte FIPS 204 key or it returns a wrapped chainpq.ErrInvalidPublicKey.
func AddressHex(pub []byte) (string, error) {
	a, err := Address(pub)
	if err != nil {
		return "", err
	}
	return "0x" + hex.EncodeToString(a[:]), nil
}
