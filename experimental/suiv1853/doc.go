// Package suiv1853 derives Sui's native ML-DSA-65 (FIPS 204) keys from a BIP-39
// mnemonic and computes the matching Sui address, following the derivation Sui
// ships in its release mainnet-v1.85.3. It is a separate capability that sits
// BESIDE the PQHD path (experimental/pqhdv010) and NEAR's NEP-649 path
// (experimental/nearnep649), and never alters either. The three share only the
// SLIP-0010 ML-DSA-65 walk in internal/slip10mldsa; they differ in purpose,
// coin type, and key/address encoding.
//
// # Why the version in the name
//
// Sui's ML-DSA-65 derivation follows the SLIP-0010 ML-DSA extension, which is
// an unmerged draft (satoshilabs/slips PR #1968). Rather than name the package
// after an unstable SLIP number, it carries the pinned upstream revision:
// MystenLabs/sui release mainnet-v1.85.3 and the MystenLabs/fastcrypto revision
// that release pins (see testdata/sui-mainnet-v1.85.3/PROVENANCE.json). Keys
// are not guaranteed stable if a later Sui release changes the scheme.
//
// # Experimental
//
// Sui enabled ML-DSA-65 verification in the mainnet-v1.85.x line, but this
// package is derivation and address computation only — NOT a transaction
// builder, NOT on-chain activation tracking, and NOT a claim of real-funds
// readiness. Everything here stays EXPERIMENTAL and under chainpq's hard gate
// (a stable PQHD v1.0, an independent audit, and dropping EXPERIMENTAL) and
// must not protect real assets.
//
// The evidence is upstream vector agreement: Sui's own CLI keystore vectors
// (mnemonic -> private key -> address) and the fastcrypto SLIP-0010 vectors
// both reproduce here. There is no cross-check against a live Sui wallet, and
// no upstream vector uses a non-empty BIP-39 passphrase.
//
// # Procedure
//
// DeriveKey reproduces Sui's scheme for ML-DSA-65:
//
//  1. Require a valid BIP-39 mnemonic (12, 15, 18, 21, or 24 words).
//  2. Derive the 64-byte BIP-39 seed (PBKDF2-HMAC-SHA512, 2048 iters) via the
//     mnemonic package. Sui's CLI always uses an empty passphrase.
//  3. Walk the SLIP-0010 ML-DSA-65 tree (HMAC key string "ML-DSA-65 seed")
//     along Sui's path m/94'/784'/account'/change'/index', hardened at every
//     level, via internal/slip10mldsa.
//  4. The leaf's 32-byte key is xi, fed directly to ML-DSA.KeyGen (FIPS 204)
//     through the signature backend.
//
// # Address
//
// Address returns Sui's 32-byte address: Blake2b-256(flag || public_key),
// where flag is the ML-DSA-65 signature-scheme flag 0x07 and public_key is the
// 1952-byte FIPS 204 key. AddressHex renders it as the canonical 0x-prefixed
// lowercase hex string.
//
// # No private-key serialization
//
// chainpq never serializes secret key material, so this package has no Sui
// "suiprivkey" bech32 encoder: that string embeds the 32-byte seed. The vector
// test decodes the upstream suiprivkey itself and compares the payload to the
// derived xi, rather than this package producing one.
//
// # Secret handling
//
// The BIP-39 seed, the SLIP-0010 nodes, and the returned xi are secret and are
// wiped best-effort. The returned signature key is the caller's to protect.
// Public keys and addresses are not secret. No secret is ever logged, returned
// in an error, or serialized.
//
// # Dependencies
//
// chainpq's own mnemonic, signature, and internal/slip10mldsa packages, plus
// golang.org/x/crypto/blake2b (already a chainpq dependency) for the address
// hash. No new third-party dependency is introduced.
package suiv1853
