package pqhdv010

import (
	"crypto/hmac"
	"crypto/sha3"
	"crypto/sha512"
	"fmt"
	"io"
)

// bip85Key is the fixed BIP-85 HMAC key for deriving entropy from a child
// private key. It is a protocol constant, not secret material.
const bip85Key = "bip-entropy-from-k"

// bip85Entropy computes the 64-byte BIP-85 entropy for a leaf private key k:
// HMAC-SHA512(key = "bip-entropy-from-k", message = k). The returned slice is
// secret and should be wiped after use.
func bip85Entropy(k []byte) []byte {
	mac := hmac.New(sha512.New, []byte(bip85Key))
	mac.Write(k)
	return mac.Sum(nil)
}

// expandSHAKE256 runs the BIP-85 SHAKE256 DRNG over entropy and returns the
// first n output bytes, per PQHD's normative expansion. The result is secret
// and should be wiped after use.
func expandSHAKE256(entropy []byte, n int) ([]byte, error) {
	h := sha3.NewSHAKE256()
	if _, err := h.Write(entropy); err != nil {
		return nil, fmt.Errorf("chainpq: shake256 write: %w", err)
	}
	out := make([]byte, n)
	if _, err := io.ReadFull(h, out); err != nil {
		return nil, fmt.Errorf("chainpq: shake256 read: %w", err)
	}
	return out, nil
}
