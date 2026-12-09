package nearnep649

import "github.com/Pantani/chainpq/internal/slip10mldsa"

const (
	// nearPurpose is the BIP-44 purpose level (44') NEAR uses for its default
	// path, matching its ed25519 convention.
	nearPurpose uint32 = 44
	// NEARCoinType is the SLIP-44 coin type for NEAR (397').
	NEARCoinType uint32 = 397
)

// Path is a SLIP-0010 ML-DSA-65 derivation path: a sequence of unhardened child
// numbers (each below 2^31) that the derivation hardens at every level. It is
// the shared slip10mldsa.Path; NEAR and Sui differ only in which path they
// build, not in how the tree is walked.
type Path = slip10mldsa.Path

// NEARAccountPath returns NEAR's default ML-DSA-65 derivation path
// m/44'/397'/account', the path a NEAR wallet uses for account number account.
func NEARAccountPath(account uint32) Path {
	return Path{nearPurpose, NEARCoinType, account}
}

// ParsePath parses a hardened SLIP-0010 path such as "m/44'/397'/0'". Every
// level must carry a hardened marker ("'" or "h"); it wraps
// chainpq.ErrInvalidIndex on malformed input. It is the shared
// slip10mldsa.ParsePath.
func ParsePath(s string) (Path, error) {
	return slip10mldsa.ParsePath(s)
}
