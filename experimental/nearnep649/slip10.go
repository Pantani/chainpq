package nearnep649

import (
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"

	"github.com/Pantani/chainpq/internal/wipe"
)

const (
	// curveSeed is the SLIP-0010 HMAC-SHA512 key string for ML-DSA-65, as fixed
	// by the SLIP-0010 ML-DSA extension and adopted by NEP-649. It selects the
	// NIST security level 3 parameter set and is a protocol constant, not
	// secret material.
	curveSeed = "ML-DSA-65 seed"
	// hardenedOffset is 2^31; a hardened child index is its unhardened child
	// number plus this value.
	hardenedOffset = uint32(0x80000000)
	// xiLen is the ML-DSA key-generation seed length: 32 bytes, the left half
	// of each SLIP-0010 HMAC-SHA512 output.
	xiLen = 32
	// chainCodeLen is the SLIP-0010 chain code length: the right half, 32 bytes.
	chainCodeLen = 32
)

// node is a SLIP-0010 extended key for the ML-DSA path: a 32-byte key (the
// ML-DSA key material at this level) and a 32-byte chain code. Both halves are
// secret and are wiped with zero.
type node struct {
	key       []byte
	chainCode []byte
}

// splitI splits a 64-byte HMAC-SHA512 output into a node — I_L as the key and
// I_R as the chain code — then wipes the source buffer so the halves live only
// in the returned node.
func splitI(i []byte) node {
	n := node{key: make([]byte, xiLen), chainCode: make([]byte, chainCodeLen)}
	copy(n.key, i[:xiLen])
	copy(n.chainCode, i[xiLen:])
	wipe.Bytes(i)
	return n
}

// master computes the SLIP-0010 master node for ML-DSA-65:
// I = HMAC-SHA512(key = "ML-DSA-65 seed", data = seed). Every 32-byte value is
// a valid ML-DSA seed, so unlike the elliptic-curve curves this step never
// needs to retry.
func master(seed []byte) node {
	return splitI(hmacSHA512([]byte(curveSeed), seed))
}

// deriveHardened returns the hardened child for child number index (0..2^31-1):
// I = HMAC-SHA512(key = c_par, data = 0x00 || k_par || ser32(index+2^31)).
// ML-DSA supports only hardened derivation, so the parent's private key (not a
// public key) is always hashed; the 0x00 byte pads it to 33 bytes per
// SLIP-0010.
func (n node) deriveHardened(index uint32) node {
	data := make([]byte, 1+xiLen+4)
	copy(data[1:1+xiLen], n.key)
	binary.BigEndian.PutUint32(data[1+xiLen:], index|hardenedOffset)
	child := splitI(hmacSHA512(n.chainCode, data))
	wipe.Bytes(data)
	return child
}

// zero wipes the node's key and chain code best-effort.
func (n node) zero() {
	wipe.Bytes(n.key)
	wipe.Bytes(n.chainCode)
}

// hmacSHA512 returns HMAC-SHA512(key, data). The hash.Hash Write never returns
// an error, so the result is discarded explicitly to satisfy errcheck.
func hmacSHA512(key, data []byte) []byte {
	mac := hmac.New(sha512.New, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}
