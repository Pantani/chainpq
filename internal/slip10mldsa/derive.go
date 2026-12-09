package slip10mldsa

import (
	"fmt"

	"github.com/Pantani/chainpq"
)

const (
	// SeedMinLen is the lower bound of the SLIP-0010 / BIP-32 binary seed
	// length (128 bits).
	SeedMinLen = 16
	// SeedMaxLen is the upper bound of the SLIP-0010 / BIP-32 binary seed length
	// (512 bits). A BIP-39 seed is 64 bytes and sits at the top of this range.
	SeedMaxLen = 64
)

// DeriveSeed runs the SLIP-0010 ML-DSA-65 derivation over a BIP-39/SLIP-0010
// binary seed and returns the 32-byte xi at path. seed must be 16..64 bytes and
// every path level must be below 2^31 (hardening is applied automatically;
// ML-DSA has no unhardened derivation). The returned xi is the FIPS 204 ML-DSA
// key-generation seed and is the caller's to protect and wipe; intermediate
// nodes are wiped best-effort. This is the production entry point and never
// exposes a Node.
func DeriveSeed(seed []byte, path Path) ([]byte, error) {
	leaf, err := DerivePath(seed, path)
	if err != nil {
		return nil, err
	}
	defer leaf.Zero()
	xi := make([]byte, XiLen)
	copy(xi, leaf.key)
	return xi, nil
}

// DerivePath validates the seed length and path, computes the SLIP-0010 master
// node, and walks every hardened level, wiping each intermediate node as soon
// as its child is derived. The returned leaf Node is the caller's to Zero.
//
// It returns the Node (xi plus chain code) rather than only the xi so callers'
// vector tests can pin chain codes against upstream; production code uses
// DeriveSeed instead.
func DerivePath(seed []byte, path Path) (*Node, error) {
	if len(seed) < SeedMinLen || len(seed) > SeedMaxLen {
		return nil, fmt.Errorf("%w: seed must be %d..%d bytes, got %d", chainpq.ErrInvalidSeedLength, SeedMinLen, SeedMaxLen, len(seed))
	}
	if err := path.Validate(); err != nil {
		return nil, err
	}
	current := master(seed)
	for _, level := range path {
		child := current.deriveHardened(level)
		current.Zero()
		current = child
	}
	return &current, nil
}
