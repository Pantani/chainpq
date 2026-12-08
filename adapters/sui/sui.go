// Package sui is an EXPERIMENTAL Move-verifier-module prototype that signs and
// verifies ML-DSA-65 (FIPS 204) signatures over a BLAKE2b-256, intent-prefixed
// digest modeled on Sui's intent-signing scheme. It is deliberately a SEPARATE
// Go module (adapters/sui) so that its blake2b dependency — BLAKE2b-256 is Sui's
// native transaction-digest hash — never enters the core chainpq module, exactly
// as the Ethereum adapter isolates keccak256 and the Substrate adapter isolates
// blake2b.
//
// # What this adapter is, and what it is emphatically NOT
//
// This is a VERIFIER-MODULE PROTOTYPE, not a Sui protocol change.
//
//   - Sui added NATIVE ML-DSA-65 account authentication (signature flag 0x07,
//     standalone and as a multisig member) on DEVNET and TESTNET as of late
//     2026 — the FIPS 204 parameter set chainpq emits. Mainnet does NOT yet
//     accept ML-DSA-65 accounts; native mainnet activation is targeted for
//     Q1 2027, subject to audits, and Sui's own guidance is that post-quantum
//     accounts do not keep funds safe at rest yet. ed25519 (pure), ECDSA
//     secp256k1, and ECDSA secp256r1 remain the mainnet account-authentication
//     schemes. Sui's separate high-value-vault track uses hash-based
//     SLH-DSA-SHA2-128s inside Move — a different scheme chainpq does not
//     implement.
//
//   - HOWEVER, THIS ADAPTER DOES NOT USE SUI'S NATIVE VERIFICATION — it
//     verifies ENTIRELY IN GO. It performs its own Go-side crypto/mldsa check
//     and does not submit to, or depend on, a live Sui network. It simulates
//     what such a Move module would check (recompute the digest, verify the
//     signature); it makes NO on-chain claim and does not construct real BCS
//     TransactionData. A real Sui interaction with chainpq keys would need
//     integration with a Sui client against the protocol's native verifier
//     (devnet/testnet today, mainnet when activated), which this adapter does
//     not do.
//
//   - The 3-byte Intent prefix (scope, version, app) IS Sui's real intent format,
//     and {0,0,0} is the documented intent for TransactionData / V0 / Sui. But
//     the payload after it is a PROTOTYPE encoding, NOT Sui's real BCS
//     TransactionData: it carries a fixed-size PayloadHash standing in for the
//     full programmable-transaction kind, and a minimal gas/epoch subset. Sui
//     signs blake2b_256(intent || BCS(TransactionData)); this prototype hashes
//     intent || serialize(Operation) with the same BLAKE2b-256, but no wallet,
//     SDK, or Move module produces or accepts this particular payload. It exists
//     only to demonstrate the intent-prefixed, domain-separated construction.
//
//   - chainpq derives the 32-byte xi seed via PQHD v0.1.0; Sui key derivation is
//     a different scheme entirely. No mnemonic-level interoperability with any
//     Sui wallet is implied, and the Sender field below is an opaque 32-byte
//     SuiAddress identifier, not a claim about Sui address derivation.
//
//   - No Sui consensus, runtime, or protocol compatibility is implied.
//
// # Transaction size (why this matters on Sui)
//
// EstimateTxnBytes reports the raw byte count of carrying the 1952-byte public
// key and 3309-byte signature as transaction data. Sui's max_tx_size_bytes
// protocol config defaults to 128 KiB, so the 5261-byte ML-DSA-65 artifacts DO
// fit within a single Sui transaction (FitsInMaxTxnSize reports true). The point
// of the illustration is the OTHER comparison: ML-DSA-65's artifacts are ~82× the
// size of Sui's 64-byte ed25519 signature, so they are far more expensive to
// carry and store even though they fit. These helpers are a size illustration,
// NOT a gas estimate, and MaxTransactionBytes is a configurable protocol config
// (its documented default), not a protocol constant.
//
// # Secret handling
//
// SignOperation takes an already-constructed *signature.MLDSA65Key; chainpq
// never exports private-key bytes. The digest, public key, and signature this
// package handles are all PUBLIC. No error or String output carries secret
// material, and this package never logs.
package sui

import (
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/blake2b"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/signature"
)

const (
	// PubKeySize is the FIPS 204 packed ML-DSA-65 public-key length in bytes.
	PubKeySize = 1952

	// SignatureSize is the ML-DSA-65 signature length in bytes.
	SignatureSize = 3309

	// addressSize is the byte length of a Sui address (and of the 32-byte
	// payload hash). Sui addresses are 32-byte values.
	addressSize = 32

	// intentSize is the byte length of Sui's intent prefix (scope, version, app).
	intentSize = 3

	// Ed25519SignatureSize is the byte length of a native Sui ed25519 signature
	// (the raw signature, excluding Sui's 1-byte scheme flag and appended public
	// key). It is the baseline the ML-DSA-65 artifacts are compared against.
	Ed25519SignatureSize = 64

	// MaxTransactionBytes is Sui's max_tx_size_bytes protocol config default
	// (128 KiB). It is a CONFIGURABLE protocol config, not a protocol constant;
	// it is used here only to illustrate that the ML-DSA-65 artifacts fit within
	// the default limit (as on Aptos, unlike on Solana).
	MaxTransactionBytes = 128 * 1024
)

// Intent prefix byte values, from Sui's intent-signing scheme. The intent is
// three bytes: scope, version, app id. {IntentScopeTransactionData,
// IntentVersionV0, IntentAppSui} = {0, 0, 0} is the intent for signing a
// TransactionData.
const (
	// IntentScopeTransactionData is the intent scope for a TransactionData.
	IntentScopeTransactionData = 0
	// IntentVersionV0 is the current intent version.
	IntentVersionV0 = 0
	// IntentAppSui is the app id for Sui.
	IntentAppSui = 0
)

var (
	// ErrNilKey indicates a nil *signature.MLDSA65Key passed to SignOperation.
	ErrNilKey = errors.New("chainpq/adapters/sui: nil chainpq key")

	// ErrInvalidPubKey indicates a public key whose length is not PubKeySize.
	ErrInvalidPubKey = errors.New("chainpq/adapters/sui: invalid ml-dsa-65 public key length")

	// ErrInvalidSignature indicates a signature whose length is not SignatureSize.
	ErrInvalidSignature = errors.New("chainpq/adapters/sui: invalid ml-dsa-65 signature length")
)

// TransactionIntent is the 3-byte intent prefix for signing a TransactionData
// ({0, 0, 0}). It is Sui's real documented intent for transactions; callers can
// build an Operation with this value as a faithful default.
var TransactionIntent = [intentSize]byte{IntentScopeTransactionData, IntentVersionV0, IntentAppSui}

// Operation is the minimal verifier-module operation this prototype signs over.
// Intent is Sui's real 3-byte intent prefix; the remaining fields mirror a
// minimal subset of a Sui TransactionData and are serialized little-endian to
// mirror BCS. Changing any field changes the digest, which is what gives domain
// separation and replay protection.
type Operation struct {
	// Intent is the 3-byte Sui intent prefix (scope, version, app). Use
	// TransactionIntent ({0,0,0}) for TransactionData / V0 / Sui.
	Intent [intentSize]byte

	// Sender is the 32-byte account the operation acts on behalf of. It is an
	// opaque SuiAddress identifier for this prototype, not a derived Sui address.
	Sender [addressSize]byte

	// GasBudget is the maximum gas (in MIST) the transaction may consume.
	GasBudget uint64

	// GasPrice is the reference gas price (in MIST) the transaction pays.
	GasPrice uint64

	// Epoch is the epoch after which the transaction expires (a minimal
	// stand-in for Sui's TransactionExpiration).
	Epoch uint64

	// PayloadHash is BLAKE2b-256 of the operation's programmable-transaction
	// kind. A real TransactionData embeds the full kind; this prototype carries a
	// fixed-size hash to keep the digest a fixed size. Callers hash it themselves.
	PayloadHash [addressSize]byte
}

// Digest returns the 32-byte prototype digest for op. It is computed as
// BLAKE2b-256(Intent || serialize(op)), mirroring Sui's
// blake2b_256(intent || BCS(TransactionData)). The payload encoding is a
// PROTOTYPE (see the package doc): it is not Sui's real BCS TransactionData.
// Distinct Intent, Sender, GasBudget, GasPrice, Epoch, or PayloadHash yield
// distinct digests, which is what gives domain separation.
func Digest(op Operation) []byte {
	sum := blake2b.Sum256(signingMessage(op))
	return sum[:]
}

// SignOperation computes the digest for op and signs it with key using the empty
// FIPS 204 context. It returns the signature, the digest that was signed, and an
// error. It returns ErrNilKey if key is nil and a wrapped
// chainpq.ErrUnsupportedScheme if key is not an ML-DSA-65 key: signature.MLDSA65Key
// is a type alias for the scheme-tagged signature.Key, so a key built for
// ML-DSA-44 or ML-DSA-87 is assignable here, yet this adapter's sizes and
// VerifyOperation assume ML-DSA-65. The digest is returned so a caller can log or
// compare it without recomputation; it is not secret.
func SignOperation(key *signature.MLDSA65Key, op Operation) (sig, digest []byte, err error) {
	if key == nil {
		return nil, nil, ErrNilKey
	}
	if key.Scheme() != derivation.MLDSA65 {
		return nil, nil, fmt.Errorf("%w: adapter requires ML-DSA-65, got %s", chainpq.ErrUnsupportedScheme, key.Scheme())
	}
	digest = Digest(op)
	sig, err = key.Sign(digest, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("chainpq/adapters/sui: sign operation: %w", err)
	}
	return sig, digest, nil
}

// VerifyOperation simulates the check a Move verifier module would perform: it
// recomputes the digest for op and verifies sig against it under pubKey, using
// the empty FIPS 204 context. It returns nil on success, a wrapped
// ErrInvalidPubKey or ErrInvalidSignature for malformed inputs, and
// chainpq.ErrVerification when the signature does not verify. Verification
// happens ENTIRELY IN GO; it proves nothing about any live Sui network.
func VerifyOperation(pubKey []byte, op Operation, sig []byte) error {
	if len(pubKey) != PubKeySize {
		return fmt.Errorf("%w: want %d bytes, got %d", ErrInvalidPubKey, PubKeySize, len(pubKey))
	}
	if len(sig) != SignatureSize {
		return fmt.Errorf("%w: want %d bytes, got %d", ErrInvalidSignature, SignatureSize, len(sig))
	}
	return signature.VerifyMLDSA65(pubKey, Digest(op), sig, nil)
}

// EstimateTxnBytes returns the raw byte count of carrying a pubKeyLen-byte public
// key and a sigLen-byte signature as Sui transaction data. It is a size
// illustration, NOT a gas estimate, and it excludes transaction framing, the
// transaction kind, and the (nonexistent) on-chain ML-DSA verification cost. For
// the real ML-DSA-65 sizes it returns 1952 + 3309 = 5261, which is ~82× Sui's
// 64-byte ed25519 signature. Negative inputs are treated as zero.
func EstimateTxnBytes(pubKeyLen, sigLen int) int {
	return clampNonNegative(pubKeyLen) + clampNonNegative(sigLen)
}

// FitsInMaxTxnSize reports whether a pubKeyLen-byte public key and a sigLen-byte
// signature fit together within MaxTransactionBytes (Sui's max_tx_size_bytes
// default). Like Aptos and unlike Solana, this returns true for the real
// ML-DSA-65 sizes: 5261 bytes is well under 128 KiB. It is a necessary (not
// sufficient) feasibility check — a real transaction also carries a header, the
// transaction kind, and other authenticator data. Negative inputs are treated
// as zero.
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

// signingMessage builds the BLAKE2b-256 input: the 3-byte Intent prefix followed
// by the little-endian (BCS-style) field encoding in TransactionData-like order
// (sender, gas_budget, gas_price, epoch, payload). The result is a fixed 91
// bytes (3 + 32 + 8 + 8 + 8 + 32).
func signingMessage(op Operation) []byte {
	buf := make([]byte, 0, intentSize+addressSize+8+8+8+addressSize)
	buf = append(buf, op.Intent[:]...)
	buf = append(buf, op.Sender[:]...)
	buf = appendLEUint64(buf, op.GasBudget)
	buf = appendLEUint64(buf, op.GasPrice)
	buf = appendLEUint64(buf, op.Epoch)
	buf = append(buf, op.PayloadHash[:]...)
	return buf
}

// appendLEUint64 appends v to buf as 8 little-endian bytes, mirroring BCS's u64.
func appendLEUint64(buf []byte, v uint64) []byte {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	return append(buf, b[:]...)
}
