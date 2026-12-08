package chainpq

import "errors"

// Sentinel errors exported from the root package give the functional packages
// (mnemonic, derivation, signature, wallet, adapters) a stable set of
// conditions that callers can branch on with errors.Is. They are deliberately
// coarse: wrap them with fmt.Errorf("...: %w", ErrX) to add context, and never
// embed secret material (mnemonic, passphrase, seed, or private key) in the
// wrapping message.
var (
	// ErrInvalidMnemonic indicates a BIP-39 mnemonic that fails wordlist,
	// length, or checksum validation.
	ErrInvalidMnemonic = errors.New("chainpq: invalid mnemonic")

	// ErrInvalidSeedLength indicates a seed whose length does not match the
	// size required by the target scheme; every active ML-DSA scheme
	// (ML-DSA-44/65/87) expects a 32-byte xi seed.
	ErrInvalidSeedLength = errors.New("chainpq: invalid seed length")

	// ErrInvalidIndex indicates a derivation parameter (coin type, account, or
	// index) outside the range permitted by the PQHD draft.
	ErrInvalidIndex = errors.New("chainpq: invalid derivation index")

	// ErrUnsupportedScheme indicates a signature scheme this build does not
	// support; the active schemes are ML-DSA-44, ML-DSA-65, and ML-DSA-87.
	ErrUnsupportedScheme = errors.New("chainpq: unsupported scheme")

	// ErrMLDSAUnavailable indicates the crypto/mldsa backend is unavailable on
	// the running toolchain, for example under the FIPS 140-3 Go module.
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
