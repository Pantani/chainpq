package derivation

import "fmt"

// Scheme is a PQHD signature-scheme registry index. It is the value placed at
// the scheme level of a derivation path and selects the key-generation
// algorithm. The type is intentionally open (a plain registry index) so future
// ML-DSA siblings — 200 (ML-DSA-44) and 202 (ML-DSA-87) — can be added without
// an API change, but only schemes reported by Valid are derivable in this
// build.
type Scheme uint32

// MLDSA65 is PQHD registry index 201, ML-DSA-65 (FIPS 204, security category
// 3), the only scheme supported by the chainpq MVP. Its registry output is a
// 32-byte xi.
const MLDSA65 Scheme = 201

// Valid reports whether s is a scheme this build can derive. Only MLDSA65 is
// supported in the MVP; the sibling indices remain reserved.
func (s Scheme) Valid() bool {
	return s == MLDSA65
}

// String returns a human-readable name for s, or a Scheme(N) form for an
// unsupported index. It exposes no secret material.
func (s Scheme) String() string {
	switch s {
	case MLDSA65:
		return "ML-DSA-65"
	default:
		return fmt.Sprintf("Scheme(%d)", uint32(s))
	}
}
