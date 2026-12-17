package pqhdv010

import (
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"errors"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"github.com/Pantani/chainpq/internal/wipe"
)

// This file implements the single BIP-32 operation PQHD v0.1.0 needs: hardened
// private-child derivation (CKDpriv with a hardened index). The PQHD path is
// hardened at every level, so no public-key / point arithmetic is ever
// performed; derivation reduces to HMAC-SHA512 (standard library) plus one
// scalar addition modulo the secp256k1 group order. That scalar arithmetic is
// delegated to the reviewed, dependency-light decred secp256k1 library
// (secp256k1.ModNScalar) — chainpq never hand-rolls curve or field math. See
// docs/DEPENDENCIES.md for why this replaced btcutil/hdkeychain.

const (
	// hardenedKeyStart is the BIP-32 index at which hardened keys start (2^31).
	// A logical hardened index i is derived at child number hardenedKeyStart+i.
	hardenedKeyStart uint32 = 0x80000000
	// minSeedBytes and maxSeedBytes bound a BIP-32 seed to [128, 512] bits, the
	// range mandated by BIP-32 (and enforced by hdkeychain before this change).
	minSeedBytes = 16
	maxSeedBytes = 64
)

// masterKey is the fixed BIP-32 HMAC key for master-node generation.
var masterKey = []byte("Bitcoin seed")

var (
	// errInvalidSeedLen mirrors hdkeychain: the seed is outside [128, 512] bits.
	errInvalidSeedLen = errors.New("seed length must be between 128 and 512 bits")
	// errUnusableSeed marks the <1/2^127 case where the master secret is 0 or
	// not below the group order and so is unusable per BIP-32.
	errUnusableSeed = errors.New("unusable seed")
	// errInvalidChild marks the <1/2^127 case where a child index derives an
	// unusable key, or a logical hardened index at or above 2^31.
	errInvalidChild = errors.New("the extended key at this index is invalid")
)

// extKey is the minimal hardened-only BIP-32 private extended key: a secp256k1
// private scalar and its 32-byte chain code. Both are secret; callers zero it
// with zero when done.
type extKey struct {
	key       secp256k1.ModNScalar
	chainCode []byte
}

// newMaster derives the BIP-32 master node from seed, which must be 128–512
// bits. It returns errInvalidSeedLen for an out-of-range seed and
// errUnusableSeed for the negligible-probability unusable master secret.
func newMaster(seed []byte) (*extKey, error) {
	if len(seed) < minSeedBytes || len(seed) > maxSeedBytes {
		return nil, errInvalidSeedLen
	}
	sum := hmacSHA512(masterKey, seed)
	defer wipe.Bytes(sum)
	var k secp256k1.ModNScalar
	if overflow := k.SetByteSlice(sum[:32]); overflow || k.IsZero() {
		return nil, errUnusableSeed
	}
	return &extKey{key: k, chainCode: cloneBytes(sum[32:])}, nil
}

// deriveHardened returns the hardened child for logical index (BIP-32 child
// number hardenedKeyStart+index). index must be below 2^31; otherwise, and on
// the negligible-probability unusable-key cases, it returns errInvalidChild.
//
// It wipes its own HMAC output, data buffer, and the serialized parent key
// before returning. The child scalar from combine is copied by value into the
// new extKey (see combine's residue note, N5); the transient stack copies are
// not scrubbed, only the stored extKey.key, which extKey.zero wipes.
func (k *extKey) deriveHardened(index uint32) (*extKey, error) {
	if index >= hardenedKeyStart {
		return nil, errInvalidChild
	}
	// Hardened data is 0x00 || ser256(kpar) || ser32(hardenedKeyStart+index).
	var data [37]byte
	kpar := k.key.Bytes()
	copy(data[1:33], kpar[:])
	binary.BigEndian.PutUint32(data[33:], hardenedKeyStart+index)
	sum := hmacSHA512(k.chainCode, data[:])
	defer func() {
		wipe.Bytes(sum)
		wipe.Bytes(data[:])
		wipe.Bytes(kpar[:])
	}()

	child, err := combine(sum[:32], &k.key)
	if err != nil {
		return nil, err
	}
	return &extKey{key: child, chainCode: cloneBytes(sum[32:])}, nil
}

// combine computes the BIP-32 private child scalar (parse256(il) + kpar) mod n.
// It returns errInvalidChild when il is not below the group order n or the
// resulting scalar is zero — the two cases BIP-32 marks unusable.
//
// Residue note (N5): the child scalar is returned BY VALUE, so a copy lives in
// this frame and in every caller frame up to the extKey that stores it. Only
// ilNum is zeroed here; the returned value's stack copies are not, and Go may
// leave the bytes in those frames until they are overwritten. The authoritative
// live copy is the one in extKey.key, which extKey.zero wipes. Best-effort
// wiping (see docs/SECURITY.md) does not claim to scrub transient stack copies.
func combine(il []byte, kpar *secp256k1.ModNScalar) (secp256k1.ModNScalar, error) {
	var ilNum, child secp256k1.ModNScalar
	// ilNum holds the IL half (and, after Add, the child scalar): wipe it on
	// every return so the secret does not linger in this stack slot.
	defer ilNum.Zero()
	if overflow := ilNum.SetByteSlice(il); overflow {
		return child, errInvalidChild
	}
	child = *ilNum.Add(kpar)
	if child.IsZero() {
		return child, errInvalidChild
	}
	return child, nil
}

// bytes returns the leaf secp256k1 private key as 32 big-endian bytes, matching
// the serialization PQHD v0.1.0 feeds into BIP-85. The slice is secret.
func (k *extKey) bytes() []byte {
	b := k.key.Bytes()
	return b[:]
}

// zero wipes the node's secret scalar and chain code best-effort.
func (k *extKey) zero() {
	k.key.Zero()
	wipe.Bytes(k.chainCode)
}

// hmacSHA512 returns HMAC-SHA512(key, data).
func hmacSHA512(key, data []byte) []byte {
	mac := hmac.New(sha512.New, key)
	_, _ = mac.Write(data)
	return mac.Sum(nil)
}

// cloneBytes returns a copy of b so the source buffer can be wiped independently.
func cloneBytes(b []byte) []byte {
	out := make([]byte, len(b))
	copy(out, b)
	return out
}
