// Package derivation is the public, non-experimental surface for chainpq key
// derivation. It defines the signature Scheme registry and the Params that
// select a PQHD derivation path, together with their validation.
//
// This package deliberately contains no cryptography and no secret material: it
// only validates the scope (coin type, scheme, account, index) chosen by the
// caller. The actual PQHD v0.1.0 derivation — which is a draft and therefore
// experimental — lives in github.com/Pantani/chainpq/experimental/pqhdv010 and
// consumes a validated Params value.
package derivation

import (
	"fmt"

	"github.com/Pantani/chainpq"
)

// maxHardenedIndex is the exclusive upper bound for every hardened path level.
// PQHD hardens all levels, so coin_type, account, and index must each lie in
// [0, 2^31). It equals BIP-32's hardened-key offset.
const maxHardenedIndex uint32 = 1 << 31

// Params selects a single PQHD derivation scope. Scheme fixes the signature
// algorithm (and the registry index in the path); CoinType is a SLIP-44 coin
// type; Account and Index are the BIP-44 account and key index. Every field
// maps to a hardened path level and so must be in [0, 2^31); call Validate
// before use. Params carries no secret material.
type Params struct {
	CoinType uint32
	Scheme   Scheme
	Account  uint32
	Index    uint32
}

// Validate reports whether p is a usable derivation scope. It returns
// chainpq.ErrUnsupportedScheme for a scheme this build cannot derive and
// chainpq.ErrInvalidIndex for any level outside [0, 2^31). It never mutates p
// and never advances an index on failure.
func (p Params) Validate() error {
	if !p.Scheme.Valid() {
		return fmt.Errorf("%w: %d", chainpq.ErrUnsupportedScheme, uint32(p.Scheme))
	}
	if err := validateLevel("coin_type", p.CoinType); err != nil {
		return err
	}
	if err := validateLevel("account", p.Account); err != nil {
		return err
	}
	return validateLevel("index", p.Index)
}

// validateLevel wraps chainpq.ErrInvalidIndex when v cannot be a hardened path
// level. The level name is non-secret context; the value is a caller-supplied
// index, never key material.
func validateLevel(name string, v uint32) error {
	if v >= maxHardenedIndex {
		return fmt.Errorf("%w: %s %d is not below 2^31", chainpq.ErrInvalidIndex, name, v)
	}
	return nil
}
