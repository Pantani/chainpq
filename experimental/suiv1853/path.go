package suiv1853

import (
	"fmt"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/internal/slip10mldsa"
)

const (
	// suiPurpose is the purpose level (94') Sui uses to distinguish ML-DSA-65
	// from its other key schemes.
	suiPurpose uint32 = 94
	// SuiCoinType is the SLIP-44 coin type for Sui (784').
	SuiCoinType uint32 = 784
	// suiPathLen is the fixed number of levels in a Sui ML-DSA-65 path:
	// purpose / coin_type / account / change / index, all hardened.
	suiPathLen = 5
)

// Path is a SLIP-0010 ML-DSA-65 derivation path: a sequence of unhardened child
// numbers (each below 2^31) that the derivation hardens at every level. It is
// the shared slip10mldsa.Path.
type Path = slip10mldsa.Path

// SuiAccountPath returns Sui's ML-DSA-65 derivation path
// m/94'/784'/account'/change'/index'.
func SuiAccountPath(account, change, index uint32) Path {
	return Path{suiPurpose, SuiCoinType, account, change, index}
}

// DefaultPath returns Sui's default ML-DSA-65 path m/94'/784'/0'/0'/0', the one
// the Sui CLI uses when no path is given.
func DefaultPath() Path {
	return SuiAccountPath(0, 0, 0)
}

// ParsePath parses and validates a Sui ML-DSA-65 path string such as
// "m/94'/784'/0'/0'/0'". Every level must be hardened, and the path must match
// Sui's shape (see ValidatePath). It wraps chainpq.ErrInvalidIndex on any
// malformed or non-conforming input.
func ParsePath(s string) (Path, error) {
	p, err := slip10mldsa.ParsePath(s)
	if err != nil {
		return nil, err
	}
	if err := ValidatePath(p); err != nil {
		return nil, err
	}
	return p, nil
}

// ValidatePath reports whether p is a valid Sui ML-DSA-65 path: exactly five
// levels, purpose 94', coin type 784', and every child number below 2^31 (each
// level is hardened by the derivation). It wraps chainpq.ErrInvalidIndex. This
// mirrors Sui's own derivation-path check.
func ValidatePath(p Path) error {
	if len(p) != suiPathLen {
		return fmt.Errorf("%w: sui path must have %d levels, got %d", chainpq.ErrInvalidIndex, suiPathLen, len(p))
	}
	if p[0] != suiPurpose {
		return fmt.Errorf("%w: sui purpose must be %d, got %d", chainpq.ErrInvalidIndex, suiPurpose, p[0])
	}
	if p[1] != SuiCoinType {
		return fmt.Errorf("%w: sui coin type must be %d, got %d", chainpq.ErrInvalidIndex, SuiCoinType, p[1])
	}
	return p.Validate()
}
