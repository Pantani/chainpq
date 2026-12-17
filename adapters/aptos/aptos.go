// Package aptos is an EXPERIMENTAL Move-verifier-module prototype that signs and
// verifies ML-DSA-65 (FIPS 204) signatures over a SHA3-256, domain-separated
// digest modeled on what an Aptos Move verifier module would check. It is
// deliberately a SEPARATE Go module (adapters/aptos) so that nothing it needs
// ever enters the core chainpq module; it depends only on the Go standard
// library (crypto/sha3) and chainpq's own signature package — it adds NO
// third-party dependency.
//
// # What this adapter is, and what it is emphatically NOT
//
// This is a VERIFIER-MODULE PROTOTYPE, not an Aptos protocol change.
//
//   - An Aptos account authenticates with ed25519, multi-ed25519, or
//     secp256k1 (single-key / multi-key) authentication keys checked by the
//     runtime. Aptos does NOT accept an ML-DSA signature as a native account
//     key type, and importing this library does not change that. ML-DSA
//     verification would only be possible INSIDE a Move module (a smart
//     contract that performs the check itself), not in native transaction
//     authentication.
//
//   - There is NO native on-chain ML-DSA verification on Aptos today. The
//     aptos_std::crypto_algebra and related modules expose BLS12-381 and
//     ed25519/secp256k1 primitives, but no ML-DSA (Dilithium) verification.
//     Verifying an ML-DSA-65 signature on-chain would require a Move module
//     performing the full FIPS 204 check within the gas budget, which no
//     deployed module provides. This package therefore verifies ENTIRELY IN
//     GO. It simulates what such a module would check (recompute the digest,
//     verify the signature); it does NOT and cannot prove anything about a
//     live Aptos network.
//
//   - The digest encoding below is a PROTOTYPE encoding. It is NOT Aptos's real
//     transaction signing message. Aptos signs the bytes
//     sha3_256("APTOS::RawTransaction") || BCS(RawTransaction) directly with
//     ed25519 (which hashes internally); it does NOT wrap that blob in an outer
//     SHA3-256 to a 32-byte digest, and the domain string is "APTOS::…", not the
//     "chainpq/aptos/op" used here. The two deviations — the chainpq domain
//     string and the outer hash — exist only to demonstrate domain separation
//     for this prototype over a fixed-size digest, and operation signatures are
//     additionally bound to the FIPS 204 context OperationContext
//     ("chainpq/aptos/op/v1"). No wallet, SDK, or Move
//     module implements this encoding. The Operation fields are serialized
//     little-endian to mirror BCS, but a real RawTransaction also carries a
//     TransactionPayload (not a hash) and is not interoperable with this.
//
//   - chainpq derives the 32-byte xi seed via PQHD v0.1.0; Aptos key derivation
//     is a different scheme entirely. No mnemonic-level interoperability with any
//     Aptos wallet is implied, and the Sender field below is an opaque 32-byte
//     account identifier, not a claim about Aptos authentication-key derivation.
//
//   - No Aptos consensus, runtime, or protocol compatibility is implied.
//
// # Transaction size (why this matters on Aptos)
//
// EstimateTxnBytes reports the raw byte count of carrying the 1952-byte public
// key and 3309-byte signature as transaction data. Unlike Solana's ~1232-byte
// packet cap, Aptos's default max_transaction_size_in_bytes gas parameter is
// 64 KiB, so the 5261-byte ML-DSA-65 artifacts DO fit within a single Aptos
// transaction (FitsInMaxTxnSize reports true for the real sizes). The point of
// the illustration is the OTHER comparison: ML-DSA-65's artifacts are ~82× the
// size of Aptos's 64-byte ed25519 signature, so they are far more expensive to
// carry and store even though they fit. These helpers are a size illustration,
// NOT a gas estimate, and MaxTransactionBytes is a configurable on-chain gas
// parameter (its documented default), not a protocol constant.
//
// # Secret handling
//
// SignOperation takes an already-constructed *signature.Key; chainpq
// never exports private-key bytes. The digest, public key, and signature this
// package handles are all PUBLIC. No error or String output carries secret
// material, and this package never logs.
package aptos

import (
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/signature"
)

const (
	// PubKeySize is the FIPS 204 packed ML-DSA-65 public-key length in bytes.
	PubKeySize = 1952

	// SignatureSize is the ML-DSA-65 signature length in bytes.
	SignatureSize = 3309

	// OperationContext is the FIPS 204 signing context that domain-separates
	// this adapter's prototype operation signatures; SignOperation and
	// VerifyOperation pass it so an operation signature never verifies under
	// the empty context or as another adapter's operation. It is well under
	// the 255-byte FIPS 204 limit.
	OperationContext = "chainpq/aptos/op/v1"

	// accountSize is the byte length of an Aptos account address (and of the
	// 32-byte payload hash). Aptos account addresses are 32-byte values.
	accountSize = 32

	// Ed25519SignatureSize is the byte length of a native Aptos ed25519
	// signature. It is the baseline the ML-DSA-65 artifacts are compared against.
	Ed25519SignatureSize = 64

	// MaxTransactionBytes is Aptos's default max_transaction_size_in_bytes gas
	// parameter (64 KiB). It is a CONFIGURABLE on-chain gas parameter, not a
	// protocol constant; it is used here only to illustrate that the ML-DSA-65
	// artifacts fit within the default limit (unlike on Solana).
	MaxTransactionBytes = 64 * 1024
)

var (
	// ErrNilKey indicates a nil *signature.Key passed to SignOperation.
	ErrNilKey = errors.New("chainpq/adapters/aptos: nil chainpq key")

	// ErrInvalidPubKey indicates a public key whose length is not PubKeySize.
	ErrInvalidPubKey = errors.New("chainpq/adapters/aptos: invalid ml-dsa-65 public key length")

	// ErrInvalidSignature indicates a signature whose length is not SignatureSize.
	ErrInvalidSignature = errors.New("chainpq/adapters/aptos: invalid ml-dsa-65 signature length")
)

// domainPrefix is SHA3-256 of the prototype domain string. It mirrors the SHAPE
// of Aptos's prefix (sha3_256 of a domain string, prepended to the serialized
// transaction), but the string is chainpq's own "chainpq/aptos/op", NOT Aptos's
// "APTOS::RawTransaction". It exists only to namespace this prototype's digest.
var domainPrefix = sha3sum([]byte("chainpq/aptos/op"))

// Operation is the minimal verifier-module operation this prototype signs over.
// Its fields mirror a subset of an Aptos RawTransaction; they are serialized
// little-endian to mirror BCS. Changing any field changes the digest, which is
// what gives domain separation and replay protection.
type Operation struct {
	// ChainID is the 1-byte Aptos chain identifier (e.g. 1 for mainnet). It is
	// the domain anchor that binds a signature to a specific network.
	ChainID uint8

	// Sender is the 32-byte account the operation acts on behalf of. It is an
	// opaque account identifier for this prototype, not a derived Aptos
	// authentication key.
	Sender [accountSize]byte

	// SequenceNum is the account sequence number, for replay protection. It is
	// encoded little-endian to mirror BCS's u64 layout.
	SequenceNum uint64

	// PayloadHash is SHA3-256 of the operation's TransactionPayload. A real
	// RawTransaction embeds the full payload; this prototype carries a fixed-size
	// hash to keep the digest a fixed size. Callers hash the payload themselves.
	PayloadHash [accountSize]byte

	// MaxGasAmount is the maximum gas units the transaction may consume.
	MaxGasAmount uint64

	// GasUnitPrice is the price per gas unit (in octas).
	GasUnitPrice uint64

	// ExpirationTimestampSecs is the Unix-second deadline after which the
	// transaction is invalid.
	ExpirationTimestampSecs uint64
}

// Digest returns the 32-byte prototype digest for op. It is computed as
// SHA3-256(domainPrefix || serialize(op)), where domainPrefix is
// SHA3-256("chainpq/aptos/op") and serialize(op) is the little-endian (BCS-style)
// field encoding. The encoding is a PROTOTYPE (see the package doc): it is not
// Aptos's real signing message. Distinct ChainID, Sender, SequenceNum,
// PayloadHash, MaxGasAmount, GasUnitPrice, or ExpirationTimestampSecs yield
// distinct digests, which is what gives domain separation.
func Digest(op Operation) []byte {
	return sha3sum(domainPrefix, serialize(op))
}

// SignOperation computes the digest for op and signs it with key under
// OperationContext. It returns the signature, the digest that was signed, and an
// error. It returns ErrNilKey if key is nil and a wrapped
// chainpq.ErrUnsupportedScheme if key is not an ML-DSA-65 key: signature.Key is
// scheme-tagged, so a key built for
// ML-DSA-44 or ML-DSA-87 is assignable here, yet this adapter's sizes and
// VerifyOperation assume ML-DSA-65. The digest is returned so a caller can log or
// compare it without recomputation; it is not secret.
func SignOperation(key *signature.Key, op Operation) (sig, digest []byte, err error) {
	if key == nil {
		return nil, nil, ErrNilKey
	}
	if key.Scheme() != derivation.MLDSA65 {
		return nil, nil, fmt.Errorf("%w: adapter requires ML-DSA-65, got %s", chainpq.ErrUnsupportedScheme, key.Scheme())
	}
	digest = Digest(op)
	sig, err = key.Sign(digest, &signature.Options{Context: OperationContext})
	if err != nil {
		return nil, nil, fmt.Errorf("chainpq/adapters/aptos: sign operation: %w", err)
	}
	return sig, digest, nil
}

// VerifyOperation simulates the check a Move verifier module would perform: it
// recomputes the digest for op and verifies sig against it under pubKey and
// OperationContext. It returns nil on success, a wrapped
// ErrInvalidPubKey or ErrInvalidSignature for malformed inputs, and
// chainpq.ErrVerification when the signature does not verify (including a bare
// digest signature or another adapter's operation). Verification happens
// ENTIRELY IN GO; it proves nothing about any live Aptos network.
func VerifyOperation(pubKey []byte, op Operation, sig []byte) error {
	if len(pubKey) != PubKeySize {
		return fmt.Errorf("%w: want %d bytes, got %d", ErrInvalidPubKey, PubKeySize, len(pubKey))
	}
	if len(sig) != SignatureSize {
		return fmt.Errorf("%w: want %d bytes, got %d", ErrInvalidSignature, SignatureSize, len(sig))
	}
	return signature.Verify(derivation.MLDSA65, pubKey, Digest(op), sig, &signature.Options{Context: OperationContext})
}

// EstimateTxnBytes returns the raw byte count of carrying a pubKeyLen-byte public
// key and a sigLen-byte signature as Aptos transaction data. It is a size
// illustration, NOT a gas estimate, and it excludes transaction framing, the
// payload, and the (nonexistent) on-chain ML-DSA verification cost. For the real
// ML-DSA-65 sizes it returns 1952 + 3309 = 5261, which is ~82× Aptos's 64-byte
// ed25519 signature. Negative inputs are treated as zero.
func EstimateTxnBytes(pubKeyLen, sigLen int) int {
	return clampNonNegative(pubKeyLen) + clampNonNegative(sigLen)
}

// FitsInMaxTxnSize reports whether a pubKeyLen-byte public key and a sigLen-byte
// signature fit together within MaxTransactionBytes (Aptos's default
// max_transaction_size_in_bytes). Unlike Solana's ~1232-byte cap, this returns
// true for the real ML-DSA-65 sizes: 5261 bytes is well under 64 KiB. It is a
// necessary (not sufficient) feasibility check — a real transaction also carries
// a header, the payload, and other authenticator data. Negative inputs are
// treated as zero.
func FitsInMaxTxnSize(pubKeyLen, sigLen int) bool {
	return EstimateTxnBytes(pubKeyLen, sigLen) <= MaxTransactionBytes
}

// clampNonNegative returns n when non-negative and 0 otherwise, so the size
// helpers never see a negative contribution.
func clampNonNegative(n int) int {
	if n < 0 {
		return 0
	}
	return n
}

// serialize encodes op little-endian in Aptos RawTransaction field order
// (sender, sequence_number, payload, max_gas_amount, gas_unit_price,
// expiration_timestamp_secs, chain_id), mirroring BCS. Every integer is
// little-endian. The result is a fixed 97 bytes.
func serialize(op Operation) []byte {
	buf := make([]byte, 0, accountSize+8+accountSize+8+8+8+1)
	buf = append(buf, op.Sender[:]...)
	buf = appendLEUint64(buf, op.SequenceNum)
	buf = append(buf, op.PayloadHash[:]...)
	buf = appendLEUint64(buf, op.MaxGasAmount)
	buf = appendLEUint64(buf, op.GasUnitPrice)
	buf = appendLEUint64(buf, op.ExpirationTimestampSecs)
	buf = append(buf, op.ChainID)
	return buf
}

// sha3sum returns the SHA3-256 (FIPS 202) hash of the concatenated chunks.
// SHA3-256 is the hash Aptos uses for its signing-message domain prefix. It is
// the NIST standard, distinct from Ethereum's legacy Keccak-256.
func sha3sum(chunks ...[]byte) []byte {
	// Write through the hash.Hash interface: (hash.Hash).Write is documented
	// never to return an error, and routing through the interface keeps gosec's
	// G104 allowlist satisfied (as x/crypto's hash.Hash-returning constructors do).
	var h hash.Hash = sha3.New256()
	for _, c := range chunks {
		h.Write(c)
	}
	return h.Sum(nil)
}

// appendLEUint64 appends v to buf as 8 little-endian bytes, mirroring BCS's u64.
func appendLEUint64(buf []byte, v uint64) []byte {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	return append(buf, b[:]...)
}
