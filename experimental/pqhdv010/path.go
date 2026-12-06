package pqhdv010

import (
	"fmt"

	"github.com/Pantani/chainpq/derivation"
)

const (
	// purpose is the BIP-85 purpose level (83696968').
	purpose uint32 = 83696968
	// application is the PQHD application level (505153'), ASCII "PQS".
	application uint32 = 505153
	// pathDepth is the number of hardened levels below the master key:
	// purpose / application / coin_type / scheme / account / index.
	pathDepth = 6
)

// pathLevels returns the six unhardened levels of the PQHD path
// m/83696968'/505153'/<coin_type>'/<scheme>'/<account>'/<index>' in order. The
// caller is responsible for hardening each level; params must already be valid.
func pathLevels(params derivation.Params) [pathDepth]uint32 {
	return [pathDepth]uint32{
		purpose,
		application,
		params.CoinType,
		uint32(params.Scheme),
		params.Account,
		params.Index,
	}
}

// deriveHardenedPath walks master down every PQHD level, hardening each, and
// returns the leaf extended key. It propagates errInvalidChild (and never skips
// to another index) when BIP-32 reports an unusable child. Each intermediate
// node is zeroed as soon as its child is derived; master is left for the caller
// to zero and the returned leaf is the caller's to zero.
func deriveHardenedPath(master *extKey, params derivation.Params) (*extKey, error) {
	levels := pathLevels(params)
	node := master
	for i, level := range levels {
		child, err := node.deriveHardened(level)
		if err != nil {
			// Wipe the current intermediate before unwinding: an error at a
			// later level must not leave a derived secret node un-zeroed. The
			// caller-owned master is left for the caller to wipe.
			if node != master {
				node.zero()
			}
			return nil, fmt.Errorf("chainpq: derive path level %d: %w", i, err)
		}
		if node != master {
			node.zero()
		}
		node = child
	}
	return node, nil
}
