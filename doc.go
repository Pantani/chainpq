// Package chainpq is an EXPERIMENTAL post-quantum wallet library for deriving
// and using ML-DSA (ML-DSA-44/65/87, FIPS 204) signing keys from BIP-39
// mnemonics via the draft PQHD v0.1.0 derivation scheme.
//
// # Status: experimental — not for production funds
//
// This library is an interoperability laboratory. The PQHD derivation scheme it
// targets is a draft (v0.1.0) that may still change, and the code has not been
// independently audited. Do NOT use it to protect real funds, production keys,
// or any value-bearing material. It is neither FIPS-certified nor audited, and
// using a standard-library primitive does not make the whole system validated.
//
// The root package intentionally holds only the stable, exported sentinel
// errors that the functional packages (mnemonic, derivation, signature, wallet
// and the blockchain adapters) return and that callers branch on with
// errors.Is. No secret material (mnemonic, passphrase, seed, or private key) is
// ever placed in an error value, log, or string rendering anywhere in this
// library.
package chainpq
