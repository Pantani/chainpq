package nearnep649

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/Pantani/chainpq"
)

const (
	// nearPurpose is the BIP-44 purpose level (44') NEAR uses for its default
	// path, matching its ed25519 convention.
	nearPurpose uint32 = 44
	// NEARCoinType is the SLIP-44 coin type for NEAR (397').
	NEARCoinType uint32 = 397
	// maxIndex is the largest child number before the hardened bit (2^31-1).
	// Every ML-DSA level is hardened, so a Path stores unhardened child numbers
	// and a value above this is rejected.
	maxIndex = hardenedOffset - 1
)

// Path is a sequence of SLIP-0010 child numbers, each below 2^31. Every level
// of an ML-DSA path is hardened, so Path stores the unhardened child numbers
// and the derivation hardens each level; a value of 2^31 or more is invalid.
type Path []uint32

// NEARAccountPath returns NEAR's default ML-DSA-65 derivation path
// m/44'/397'/account', the path a NEAR wallet uses for account number account.
func NEARAccountPath(account uint32) Path {
	return Path{nearPurpose, NEARCoinType, account}
}

// validate reports the first level that is 2^31 or larger, wrapping
// chainpq.ErrInvalidIndex. The index is a path position and is not secret.
func (p Path) validate() error {
	for i, level := range p {
		if level > maxIndex {
			return fmt.Errorf("%w: level %d is hardened or out of range", chainpq.ErrInvalidIndex, i)
		}
	}
	return nil
}

// ParsePath parses a hardened SLIP-0010 path such as "m/44'/397'/0'". Every
// level must carry a hardened marker ("'" or "h"); an unhardened level is
// rejected because ML-DSA supports only hardened derivation. It wraps
// chainpq.ErrInvalidIndex on any malformed input.
func ParsePath(s string) (Path, error) {
	fields := strings.Split(s, "/")
	if fields[0] != "m" {
		return nil, fmt.Errorf("%w: path must start with m", chainpq.ErrInvalidIndex)
	}
	path := make(Path, 0, len(fields)-1)
	for _, f := range fields[1:] {
		level, err := parseHardenedLevel(f)
		if err != nil {
			return nil, err
		}
		path = append(path, level)
	}
	return path, nil
}

// parseHardenedLevel parses one hardened path level, returning the unhardened
// child number. It requires a trailing "'" or "h" and a value in 0..2^31-1.
func parseHardenedLevel(f string) (uint32, error) {
	if !strings.HasSuffix(f, "'") && !strings.HasSuffix(f, "h") {
		return 0, fmt.Errorf("%w: level %q is not hardened", chainpq.ErrInvalidIndex, f)
	}
	n, err := strconv.ParseUint(f[:len(f)-1], 10, 32)
	if err != nil || n > uint64(maxIndex) {
		return 0, fmt.Errorf("%w: level %q out of range", chainpq.ErrInvalidIndex, f)
	}
	return uint32(n), nil
}
