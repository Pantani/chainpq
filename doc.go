// Package chainpq is an EXPERIMENTAL post-quantum wallet library for deriving
// and using ML-DSA (ML-DSA-44/65/87, FIPS 204) signing keys from BIP-39
// mnemonics via the draft PQHD v0.1.0 derivation scheme.
//
// # Status: experimental — not for production funds
//
// This library is an interoperability laboratory. The PQHD derivation scheme it
// targets is a draft (v0.1.0) that may still change, and the code has not been
// independently audited. Do NOT use it to protect real funds, production keys,
// or any value-bearing material.
//
// The ML-DSA primitive chainpq calls runs inside the CMVP-validated Go
// Cryptographic Module (FIPS 140-3 certificate #5581, covering ML-DSA and
// ML-KEM) when built with GOFIPS140=v1.26.0 on an officially certified
// toolchain (Go 1.27.5 / 1.28+; chainpq requires Go 1.27+ because the
// crypto/mldsa stdlib package was added in Go 1.27, and an earlier 1.27.x
// selects the validated module as in-process, not certified). That
// validation covers the PRIMITIVE only —
// chainpq's own derivation, wallet, and secret handling are neither
// FIPS-validated nor independently audited. Using a standard-library
// cryptographic primitive does not make the surrounding system validated or
// audited.
//
// The root package intentionally holds only the stable, exported sentinel
// errors that the functional packages (mnemonic, derivation, signature, wallet
// and the blockchain adapters) return and that callers branch on with
// errors.Is. No secret material (mnemonic, passphrase, seed, or private key) is
// ever placed in an error value, log, or string rendering anywhere in this
// library.
package chainpq
