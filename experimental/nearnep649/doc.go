// Package nearnep649 derives ML-DSA-65 (FIPS 204) keys from a BIP-39 mnemonic
// following NEP-649, the wallet standard NEAR adopted for ML-DSA-65 key
// derivation. It is a separate capability that sits BESIDE the PQHD path
// (experimental/pqhdv010) and never alters it.
//
// # Experimental
//
// This package tracks NEAR's wallet standard NEP-649 ("ML-DSA-65 key derivation
// from BIP-39 mnemonics", now Final), which adopts the SLIP-0010 extension to
// ML-DSA and NEP-645's on-chain key representation (also Final). The package
// name carries the NEP number so callers see which standard is pinned. The
// upstream NEP being Final does not lift chainpq's own status: everything here
// stays EXPERIMENTAL and under chainpq's hard gate (a stable PQHD v1.0, an
// independent audit, and dropping EXPERIMENTAL) and must not protect real
// assets.
//
// This is derivation only — implementing the NEP-649 scheme and checking it
// against the official vectors — NOT on-chain activation and NOT a claim of
// real-funds readiness. The evidence is NEP-649 vector agreement, not a
// cross-check against a live NEAR wallet: the official vectors start from raw
// seeds and no published NEAR-wallet mnemonic -> ML-DSA-65 vector exists yet.
//
// # Different from PQHD
//
// NEP-649 chose SLIP-0010 HMAC-SHA512 (HMAC key string "ML-DSA-65 seed"),
// whereas PQHD v0.1.0 uses a BIP-85 / SHAKE256 path. The two are independent
// schemes: the SAME BIP-39 mnemonic yields DIFFERENT keys on the NEAR path and
// on the PQHD path. They agree only in that each ends by feeding a 32-byte xi
// to ML-DSA.KeyGen, so a key from either path cross-verifies at the xi level
// once the xi is fixed.
//
// # Procedure
//
// DeriveKey reproduces the NEP-649 / SLIP-0010 scheme for ML-DSA-65:
//
//  1. Require a valid BIP-39 mnemonic (12, 15, 18, 21, or 24 words).
//  2. Derive the 64-byte BIP-39 seed (PBKDF2-HMAC-SHA512, 2048 iters) via the
//     mnemonic package.
//  3. Compute the SLIP-0010 master node: I = HMAC-SHA512(key = "ML-DSA-65
//     seed", data = seed); the left half is the 32-byte key, the right half is
//     the chain code.
//  4. Walk NEAR's default path m/44'/397'/account', hardened at every level.
//     ML-DSA has no unhardened (public) derivation, so each child is
//     I = HMAC-SHA512(key = c_par, data = 0x00 || k_par || ser32(index+2^31)).
//     Every 32-byte value is a valid ML-DSA seed, so no step can fail or retry.
//  5. The leaf's 32-byte key is xi, fed directly to ML-DSA.KeyGen (FIPS 204)
//     through the signature backend.
//
// # NEAR key representation (NEP-645)
//
// A NEAR ML-DSA-65 public key renders as "ml-dsa-65:" followed by the
// base58-encoded 1952-byte key (PublicKeyString). NEAR does not store the full
// key on-chain; access-key listings show "ml-dsa-65-hash:" followed by the
// base58-encoded SHA3-256 digest of the domain tag "near:ml-dsa-65-pubkey-
// hash:v1" concatenated with the 1952-byte public key (AccountKeyHash).
//
// # Secret handling
//
// The BIP-39 seed, every SLIP-0010 node key and chain code, and the returned
// xi are secret. Intermediate buffers are wiped best-effort; as elsewhere in
// chainpq, Go's garbage collector may copy backing arrays and the immutable
// phrase and passphrase strings cannot be wiped. The returned xi and
// signature key are the caller's to protect. Public keys and the NEAR string
// forms are not secret.
//
// # Dependencies
//
// The derivation is standard-library only: SLIP-0010 is crypto/hmac plus
// crypto/sha512, the NEAR key hash is crypto/sha3, and base58 is a local,
// non-cryptographic encoder. It uses chainpq's own mnemonic and signature
// packages for the BIP-39 seed and ML-DSA key generation; no new third-party
// dependency is introduced.
package nearnep649
