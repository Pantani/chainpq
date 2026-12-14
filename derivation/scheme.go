package derivation

import "fmt"

// Scheme is a PQHD signature-scheme registry index. It is the value placed at
// the scheme level of a derivation path and selects the key-generation
// algorithm. The type is a plain registry index so that ML-DSA siblings and
// future families can be added without an API change, but only schemes reported
// by Valid are derivable in this build.
type Scheme uint32

// The ML-DSA family of PQHD registry indices (FIPS 204). All three are marked
// active in the pinned PQHD v0.1.0 registry and share a 32-byte xi registry
// output, so they differ only in security category and the resulting key and
// signature sizes.
const (
	// MLDSA44 is PQHD registry index 200, ML-DSA-44 (security category 2). Among
	// the Ethereum post-quantum precompile drafts it is covered by EIP-8355 (all
	// three parameter sets); EIP-8051 covers only ML-DSA-65/87 and excludes
	// ML-DSA-44.
	MLDSA44 Scheme = 200

	// MLDSA65 is PQHD registry index 201, ML-DSA-65 (security category 3). It is
	// the chainpq default and the level adopted by the cosmos-sdk PQHD work.
	MLDSA65 Scheme = 201

	// MLDSA87 is PQHD registry index 202, ML-DSA-87 (security category 5), the
	// highest-strength ML-DSA parameter set.
	MLDSA87 Scheme = 202
)

// Valid reports whether s is a scheme this build can derive. The three active
// ML-DSA parameter sets (200, 201, 202) are supported; every other index —
// including the reserved FN-DSA entries and any SLH-DSA index with no Go stdlib
// backend — is not.
func (s Scheme) Valid() bool {
	switch s {
	case MLDSA44, MLDSA65, MLDSA87:
		return true
	default:
		return false
	}
}

// String returns a human-readable name for s, or a Scheme(N) form for an
// unsupported index. It exposes no secret material.
func (s Scheme) String() string {
	switch s {
	case MLDSA44:
		return "ML-DSA-44"
	case MLDSA65:
		return "ML-DSA-65"
	case MLDSA87:
		return "ML-DSA-87"
	default:
		return fmt.Sprintf("Scheme(%d)", uint32(s))
	}
}
