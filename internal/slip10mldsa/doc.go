// Package slip10mldsa is the shared SLIP-0010 HMAC-SHA512 key-derivation core
// for ML-DSA-65, used by every chainpq scheme that follows the SLIP-0010
// ML-DSA extension: NEAR's NEP-649 (experimental/nearnep649) and Sui's native
// ML-DSA-65 keys (experimental/suiv1853). It holds only the curve-independent
// walk — master node, hardened child derivation, path parsing, and the
// seed-to-xi helper — and is deliberately free of any scheme-specific purpose,
// coin type, key encoding, or address format, which stay in the caller.
//
// # What it computes
//
// The SLIP-0010 master node is I = HMAC-SHA512(key = "ML-DSA-65 seed", data =
// seed); the left 32 bytes are the node key, the right 32 bytes the chain code.
// ML-DSA has no unhardened (public) derivation, so every child is hardened:
// I = HMAC-SHA512(key = c_par, data = 0x00 || k_par || ser32(index + 2^31)).
// Every 32-byte value is a valid ML-DSA key-generation seed, so no step can
// fail or retry. The leaf's 32-byte key is the FIPS 204 ML-DSA.KeyGen seed xi.
//
// This matches the "ML-DSA-65 seed" SLIP-0010 extension that both NEP-649 and
// Sui's fastcrypto implementation adopt; see the callers' testdata PROVENANCE
// files for the pinned upstream revisions and vectors.
//
// # API shape
//
// DeriveSeed is the production entry point: it returns only the 32-byte xi and
// never exposes a node. DerivePath returns a Node (xi plus chain code) and
// exists so the callers' vector tests can pin chain codes against upstream; it
// is in-module (internal/) test surface, not a public API.
//
// # Secret handling
//
// The seed, every node key, every chain code, and the returned xi are secret.
// Intermediate nodes are wiped best-effort as soon as their child is derived;
// the returned xi (DeriveSeed) or Node (DerivePath) is the caller's to protect
// and zero. As elsewhere in chainpq, Go's garbage collector may copy backing
// arrays, so wiping is best-effort. No value here is ever logged, formatted, or
// placed in an error.
//
// # Dependencies
//
// Standard library only: crypto/hmac and crypto/sha512 for the walk, plus
// chainpq's internal/wipe. No third-party dependency.
package slip10mldsa
