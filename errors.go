package chainpq

import "errors"

// Sentinel errors exported from the root package give the functional packages
// (mnemonic, derivation, the experimental derivation packages, signature,
// wallet, adapters) a stable set of
// conditions that callers can branch on with errors.Is. They are deliberately
// coarse: wrap them with fmt.Errorf("...: %w", ErrX) to add context, and never
// embed secret material (mnemonic, passphrase, seed, or private key) in the
// wrapping message.
var (
	// ErrInvalidMnemonic indicates a BIP-39 mnemonic that fails wordlist,
	// length, or checksum validation.
	ErrInvalidMnemonic = errors.New("chainpq: invalid mnemonic")

	// ErrInvalidSeedLength indicates a seed whose length the consumer does not
	// accept. Two kinds of seed use it: the ML-DSA key-generation seed, where
	// every active scheme (ML-DSA-44/65/87) expects a 32-byte xi, and the
	// SLIP-0010 binary seed taken by experimental/nearnep649, which must be 16
	// to 64 bytes. Wrapping messages may state the length, never the bytes.
	ErrInvalidSeedLength = errors.New("chainpq: invalid seed length")

	// ErrInvalidIndex indicates a derivation path parameter the derivation in
	// use does not accept: a coin type, account, or index outside the range
	// permitted by the PQHD draft, or, in experimental/nearnep649, a SLIP-0010
	// path level of 2^31 or more or a path string that is malformed or carries
	// an unhardened level.
	ErrInvalidIndex = errors.New("chainpq: invalid derivation index")

	// ErrUnsupportedScheme indicates a signature scheme this build does not
	// support; the active schemes are ML-DSA-44, ML-DSA-65, and ML-DSA-87.
	ErrUnsupportedScheme = errors.New("chainpq: unsupported scheme")

	// ErrMLDSAUnavailable indicates the crypto/mldsa backend is unavailable on
	// the running toolchain, for example under FIPS 140-3 Go Cryptographic
	// Module v1.0.0, which predates ML-DSA (v1.26.0 includes it).
	ErrMLDSAUnavailable = errors.New("chainpq: ml-dsa backend unavailable")

	// ErrVerification indicates a signature that failed verification. It never
	// carries secret material or details that could aid forgery.
	ErrVerification = errors.New("chainpq: signature verification failed")

	// ErrInvalidPublicKey indicates a public key whose length does not match
	// the scheme it is presented for; for example, a NEAR ML-DSA-65 account
	// representation requires the FIPS 204 1952-byte public key. The public key
	// is not secret, so callers may add it to the wrapping context if useful.
	ErrInvalidPublicKey = errors.New("chainpq: invalid public key")

	// ErrWalletDestroyed indicates an operation on a wallet whose secret
	// material has been wiped by Destroy. Callers can branch on it with
	// errors.Is to distinguish a destroyed wallet from other failures.
	ErrWalletDestroyed = errors.New("chainpq: wallet destroyed")
)
