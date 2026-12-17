// Package substrate is an EXPERIMENTAL prototype that signs and verifies
// ML-DSA-65 (FIPS 204) signatures over a Substrate/Polkadot-style signed
// extrinsic payload. It is deliberately a SEPARATE Go module
// (adapters/substrate) so that its blake2b dependency — blake2-256 is
// Substrate's native hash — never enters the core chainpq module, exactly as
// the Ethereum adapter isolates keccak256.
//
// # What this adapter is, and what it is emphatically NOT
//
// This is a PROTOTYPE verified ENTIRELY IN GO. It is NOT a Substrate/Polkadot
// protocol change and NOT an on-chain measurement.
//
//   - Substrate accounts authenticate with sr25519, ed25519, or ecdsa. The
//     runtime's MultiSignature enum has exactly those three variants and NO
//     ML-DSA variant. An ML-DSA signature cannot be injected into an extrinsic
//     without a runtime/type change (a new MultiSignature variant or a custom
//     SignedExtension), and importing this library does not perform one.
//
//   - There is NO native on-chain ML-DSA verification on Polkadot or Kusama
//     today. Verifying an ML-DSA-65 signature on-chain would require a runtime
//     upgrade adding a pallet/host-function, or a smart contract
//     (pallet-contracts / ink!, or the Frontier EVM). This package therefore
//     verifies ENTIRELY IN GO; it makes NO on-chain claim.
//
//   - The digest encoding below is a PROTOTYPE modeled on the real signed-
//     extension layout and the SCALE codec (little-endian fixed-width
//     integers). It is NOT a real extrinsic: it carries a fixed-size CallHash
//     instead of the full SCALE-encoded call, so it is not re-decodable by any
//     node and no node or wallet produces it. The payload stays raw for
//     fidelity; operation signatures get their domain separation from the FIPS
//     204 context OperationContext ("chainpq/substrate/op/v1") alone.
//
//   - There is NO derivation or address parity. Signer is treated as an opaque
//     32-byte account id; this package does NOT derive it from a key, does NOT
//     implement AccountId32 construction from an ML-DSA public key, and does NOT
//     encode or decode SS58 addresses.
//
//   - No Substrate/Polkadot consensus, validator, or protocol compatibility is
//     implied.
//
// # The 256-byte signed-payload rule
//
// Substrate's sp_runtime SignedPayload signs the raw payload when its SCALE
// encoding is at most 256 bytes and signs blake2_256(payload) when it is
// longer. Digest replicates that rule. NOTE the honesty caveat: because this
// prototype substitutes a fixed 32-byte CallHash for the full call, a real
// Operation's payload is always 150 bytes, so Digest always takes the raw-
// payload branch. A real extrinsic's payload embeds the full call and routinely
// exceeds 256 bytes, triggering the blake2_256 branch; that branch is retained
// here to mirror the rule faithfully and is exercised by tests over a synthetic
// long payload, not by any Operation this type can construct.
//
// # Size illustration
//
// EstimateExtrinsicBytes reports the byte footprint of carrying a public key
// and a signature in an extrinsic. For ML-DSA-65 that is 1952 + 3309 = 5261
// bytes, versus 32 + 64 = 96 bytes for sr25519 (a 32-byte public key and a
// 64-byte signature). This is NOT a weight, NOT a fee, and was NOT measured on
// any chain; it only illustrates how much larger ML-DSA's artifacts are than
// Substrate's default signature scheme.
//
// # Secret handling
//
// SignOperation takes an already-constructed *signature.Key; chainpq
// never exports private-key bytes. The payload, public key, and signature this
// package handles are all PUBLIC. No error or output carries secret material,
// and this package never logs.
package substrate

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

	// OperationContext is the FIPS 204 signing context that domain-separates
	// this adapter's prototype operation signatures; SignOperation and
	// VerifyOperation pass it so an operation signature never verifies under
	// the empty context or as another adapter's operation. The extrinsic
	// payload stays raw for fidelity, so the context alone gives the
	// separation. It is well under the 255-byte FIPS 204 limit.
	OperationContext = "chainpq/substrate/op/v1"

	// Sr25519PubKeySize is the byte length of a Substrate sr25519 public key,
	// used only by EstimateExtrinsicBytes as a size baseline for comparison.
	Sr25519PubKeySize = 32

	// Sr25519SignatureSize is the byte length of a Substrate sr25519 signature,
	// used only by EstimateExtrinsicBytes as a size baseline for comparison.
	Sr25519SignatureSize = 64

	// hashSize is the blake2-256 output length in bytes.
	hashSize = 32

	// accountIDSize is the byte length of a Substrate AccountId32 (and of the
	// genesis/block hashes), all of which are 256-bit values.
	accountIDSize = 32

	// eraSize is the fixed byte length this prototype gives the mortality Era.
	// A real SCALE Era is 1 byte (immortal) or 2 bytes (mortal); fixing it at 2
	// keeps the prototype payload a constant size.
	eraSize = 2

	// payloadSize is the exact length of every signingPayload: 32 (genesis) + 4
	// (spec) + 4 (tx) + 32 (signer) + 4 (nonce) + 8 (tip) + 2 (era) + 32 (block)
	// + 32 (call hash) = 150 bytes.
	payloadSize = accountIDSize + 4 + 4 + accountIDSize + 4 + 8 + eraSize + accountIDSize + hashSize

	// maxUnhashedPayloadSize is the sp_runtime threshold: payloads up to this
	// many bytes are signed raw, longer payloads are signed as blake2_256(payload).
	maxUnhashedPayloadSize = 256
)

var (
	// ErrNilKey indicates a nil *signature.Key passed to SignOperation.
	ErrNilKey = errors.New("chainpq/adapters/substrate: nil chainpq key")

	// ErrInvalidPubKey indicates a public key whose length is not PubKeySize.
	ErrInvalidPubKey = errors.New("chainpq/adapters/substrate: invalid ml-dsa-65 public key length")

	// ErrInvalidSignature indicates a signature whose length is not SignatureSize.
	ErrInvalidSignature = errors.New("chainpq/adapters/substrate: invalid ml-dsa-65 signature length")
)

// Operation is the minimal set of signed-extrinsic fields this prototype signs
// over, in the order of a Substrate signed payload. GenesisHash, SpecVersion,
// and TransactionVersion are the "additional signed" data that bind the
// signature to a specific chain and runtime; Signer, Nonce, Tip, MortalityEra,
// and BlockHash are the signed extensions; CallHash stands in for the call.
//
// Signer is an OPAQUE AccountId32: this prototype does not derive it from a key
// or convert it to/from an SS58 address.
type Operation struct {
	// GenesisHash is the 32-byte chain genesis hash (additional signed data).
	GenesisHash [accountIDSize]byte

	// SpecVersion is the runtime spec version (additional signed data).
	SpecVersion uint32

	// TransactionVersion is the runtime transaction version (additional signed).
	TransactionVersion uint32

	// Signer is the opaque 32-byte AccountId32 the extrinsic acts for. It is not
	// derived or SS58-encoded by this package.
	Signer [accountIDSize]byte

	// Nonce is the account nonce, for replay protection.
	Nonce uint32

	// Tip is the tip paid to the block author, in the chain's smallest unit.
	Tip uint64

	// MortalityEra is a fixed 2-byte stand-in for the SCALE-encoded Era (which
	// is really 1 byte immortal / 2 bytes mortal).
	MortalityEra [eraSize]byte

	// BlockHash is the 32-byte mortality checkpoint block hash (additional
	// signed data; the genesis hash for an immortal transaction).
	BlockHash [accountIDSize]byte

	// CallHash is blake2-256 of the SCALE-encoded call. Callers hash the call
	// themselves; this keeps the prototype payload a fixed size. It is NOT the
	// call, so the payload is not a re-decodable extrinsic.
	CallHash [hashSize]byte
}

// Digest returns the message this prototype signs for op: the SCALE-ordered
// signed payload, or blake2_256(payload) when the payload exceeds 256 bytes
// (the sp_runtime rule). With this type's fixed-size fields the payload is
// always payloadSize (150) bytes, so Digest returns the raw payload for every
// Operation; see the package doc for why the blake2_256 branch is unreachable
// from an Operation. Distinct field values yield distinct payloads, which is
// what gives domain separation.
func Digest(op Operation) []byte {
	return applyLengthRule(op.signingPayload())
}

// SignOperation computes the digest for op and signs it with key under
// OperationContext. It returns the signature, the digest that was signed,
// and an error. It returns ErrNilKey if key is nil and a wrapped
// chainpq.ErrUnsupportedScheme if key is not an ML-DSA-65 key:
// signature.Key is scheme-tagged, so a
// key built for ML-DSA-44 or ML-DSA-87 is assignable here, yet this adapter's
// sizes and VerifyOperation assume ML-DSA-65. The digest is returned so a caller
// can log or compare it without recomputation; it is PUBLIC, not secret.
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
		return nil, nil, fmt.Errorf("chainpq/adapters/substrate: sign operation: %w", err)
	}
	return sig, digest, nil
}

// VerifyOperation recomputes the digest for op and verifies sig against it under
// pubKey and OperationContext. It returns nil on success, a wrapped
// ErrInvalidPubKey or ErrInvalidSignature for malformed inputs, and
// chainpq.ErrVerification when the signature does not verify. Verification
// happens ENTIRELY IN GO; it proves nothing about any live Substrate chain.
func VerifyOperation(pubKey []byte, op Operation, sig []byte) error {
	if len(pubKey) != PubKeySize {
		return fmt.Errorf("%w: want %d bytes, got %d", ErrInvalidPubKey, PubKeySize, len(pubKey))
	}
	if len(sig) != SignatureSize {
		return fmt.Errorf("%w: want %d bytes, got %d", ErrInvalidSignature, SignatureSize, len(sig))
	}
	return signature.Verify(derivation.MLDSA65, pubKey, Digest(op), sig, &signature.Options{Context: OperationContext})
}

// EstimateExtrinsicBytes returns the byte footprint of carrying a pubKeyLen-byte
// public key and a sigLen-byte signature in an extrinsic — simply their sum.
// For ML-DSA-65 that is EstimateExtrinsicBytes(1952, 3309) = 5261 bytes, versus
// EstimateExtrinsicBytes(Sr25519PubKeySize, Sr25519SignatureSize) = 96 bytes for
// Substrate's default sr25519 scheme.
//
// This is NOT a weight, NOT a fee, and was NOT measured on any chain. It only
// illustrates how much larger ML-DSA's artifacts are than sr25519's. Negative
// inputs are treated as zero.
func EstimateExtrinsicBytes(pubKeyLen, sigLen int) uint64 {
	return clampNonNegative(pubKeyLen) + clampNonNegative(sigLen)
}

// clampNonNegative converts n to uint64, treating negative values as zero so the
// size estimate never underflows.
func clampNonNegative(n int) uint64 {
	if n < 0 {
		return 0
	}
	return uint64(n)
}

// signingPayload concatenates op's fields in signed-payload order, encoding
// every integer little-endian per the SCALE codec. The result is always
// payloadSize bytes.
func (op Operation) signingPayload() []byte {
	buf := make([]byte, 0, payloadSize)
	buf = append(buf, op.GenesisHash[:]...)
	buf = appendLEUint32(buf, op.SpecVersion)
	buf = appendLEUint32(buf, op.TransactionVersion)
	buf = append(buf, op.Signer[:]...)
	buf = appendLEUint32(buf, op.Nonce)
	buf = appendLEUint64(buf, op.Tip)
	buf = append(buf, op.MortalityEra[:]...)
	buf = append(buf, op.BlockHash[:]...)
	buf = append(buf, op.CallHash[:]...)
	return buf
}

// applyLengthRule implements the sp_runtime rule: sign the raw payload when it
// is at most maxUnhashedPayloadSize bytes, else sign blake2_256(payload). It
// returns a fresh copy of the payload in the raw case so callers never alias the
// builder's buffer.
func applyLengthRule(payload []byte) []byte {
	if len(payload) > maxUnhashedPayloadSize {
		return blake2256(payload)
	}
	out := make([]byte, len(payload))
	copy(out, payload)
	return out
}

// blake2256 returns the blake2-256 (Substrate's native hash) of data.
func blake2256(data []byte) []byte {
	sum := blake2b.Sum256(data)
	return sum[:]
}

// appendLEUint32 appends v to dst as 4 little-endian bytes (SCALE u32).
func appendLEUint32(dst []byte, v uint32) []byte {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return append(dst, b[:]...)
}

// appendLEUint64 appends v to dst as 8 little-endian bytes (SCALE u64).
func appendLEUint64(dst []byte, v uint64) []byte {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	return append(dst, b[:]...)
}
