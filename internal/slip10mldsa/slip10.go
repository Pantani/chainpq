package slip10mldsa

import (
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"

	"github.com/Pantani/chainpq/internal/wipe"
)

const (
	// CurveSeed is the SLIP-0010 HMAC-SHA512 key string for ML-DSA-65, fixed by
	// the SLIP-0010 ML-DSA extension that NEP-649 and Sui both adopt. It selects
	// the NIST security level 3 parameter set and is a protocol constant, not
	// secret material.
	CurveSeed = "ML-DSA-65 seed"
	// HardenedOffset is 2^31; a hardened child index is its unhardened child
	// number plus this value.
	HardenedOffset = uint32(0x80000000)
	// XiLen is the ML-DSA key-generation seed length: 32 bytes, the left half
	// of each SLIP-0010 HMAC-SHA512 output.
	XiLen = 32
	// ChainCodeLen is the SLIP-0010 chain code length: the right half, 32 bytes.
	ChainCodeLen = 32
)

// Node is a SLIP-0010 extended key for the ML-DSA path: a 32-byte key (the
// ML-DSA key material at this level) and a 32-byte chain code. Both halves are
// secret and are wiped by Zero. The fields are unexported so the material is
// read only through Key and ChainCode, and DeriveSeed hands callers the xi
// without ever exposing a Node.
type Node struct {
	key       []byte
	chainCode []byte
}

// Key returns the node's 32-byte key: at the leaf, the FIPS 204 ML-DSA.KeyGen
// seed xi. It is secret and the caller must not log or embed it in an error.
func (n *Node) Key() []byte { return n.key }

// ChainCode returns the node's 32-byte SLIP-0010 chain code. It is secret and
// is exposed only so callers' vector tests can pin it against upstream.
func (n *Node) ChainCode() []byte { return n.chainCode }

// Zero wipes the node's key and chain code best-effort.
func (n *Node) Zero() {
	wipe.Bytes(n.key)
	wipe.Bytes(n.chainCode)
}

// splitI splits a 64-byte HMAC-SHA512 output into a node — I_L as the key and
// I_R as the chain code — then wipes the source buffer so the halves live only
// in the returned node.
func splitI(i []byte) Node {
	n := Node{key: make([]byte, XiLen), chainCode: make([]byte, ChainCodeLen)}
	copy(n.key, i[:XiLen])
	copy(n.chainCode, i[XiLen:])
	wipe.Bytes(i)
	return n
}

// master computes the SLIP-0010 master node for ML-DSA-65:
// I = HMAC-SHA512(key = "ML-DSA-65 seed", data = seed). Every 32-byte value is
// a valid ML-DSA seed, so unlike the elliptic-curve curves this step never
// needs to retry.
func master(seed []byte) Node {
	return splitI(hmacSHA512([]byte(CurveSeed), seed))
}

// deriveHardened returns the hardened child for child number index (0..2^31-1):
// I = HMAC-SHA512(key = c_par, data = 0x00 || k_par || ser32(index+2^31)).
// ML-DSA supports only hardened derivation, so the parent's private key (not a
// public key) is always hashed; the 0x00 byte pads it to 33 bytes per
// SLIP-0010.
func (n *Node) deriveHardened(index uint32) Node {
	data := make([]byte, 1+XiLen+4)
	copy(data[1:1+XiLen], n.key)
	binary.BigEndian.PutUint32(data[1+XiLen:], index|HardenedOffset)
	child := splitI(hmacSHA512(n.chainCode, data))
	wipe.Bytes(data)
	return child
}

// hmacSHA512 returns HMAC-SHA512(key, data). The hash.Hash Write never returns
// an error, so the result is discarded explicitly to satisfy errcheck.
func hmacSHA512(key, data []byte) []byte {
	mac := hmac.New(sha512.New, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}
