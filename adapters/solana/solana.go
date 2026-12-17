// Package solana is an EXPERIMENTAL on-chain-program prototype that signs and
// verifies ML-DSA-65 (FIPS 204) signatures over a SHA-256, domain-separated
// digest modeled on what a Solana verifier program would check. It is
// deliberately a SEPARATE Go module (adapters/solana) so that nothing it needs
// ever enters the core chainpq module; it depends only on the Go standard
// library and chainpq's own signature package.
//
// # What this adapter is, and what it is emphatically NOT
//
// This is a VERIFIER-PROGRAM PROTOTYPE, not a Solana protocol change.
//
//   - A standard Solana account is an ed25519 public key, and transactions are
//     authenticated with ed25519 signatures checked by the runtime. Solana does
//     NOT accept an ML-DSA signature for transaction authentication, and
//     importing this library does not change that. ML-DSA account authentication
//     would require an on-chain PROGRAM (and almost certainly a program-derived
//     account acting as the authority) that performs the verification itself.
//
//   - There is NO native on-chain ML-DSA verification on Solana today. There is
//     an ed25519 and a secp256k1 verification instruction, but no ML-DSA
//     syscall, precompile, or sysvar. Verifying an ML-DSA-65 signature on-chain
//     would require a BPF/SBF program doing the full FIPS 204 check within the
//     compute-unit budget, which no deployed program provides. This package
//     therefore verifies ENTIRELY IN GO. It simulates what such a program would
//     check (recompute the digest, verify the signature); it does NOT and cannot
//     prove anything about a live Solana cluster.
//
//   - The digest encoding below is a PROTOTYPE encoding. It is NOT a ratified
//     standard and no program or wallet implements it. In particular it is NOT
//     Solana's off-chain message signing format (the "\xffsolana offchain"
//     domain), which is an ed25519 scheme. The 2-byte 0x70 0x71 envelope marker
//     here is chainpq's own; it exists only to demonstrate domain separation for
//     this prototype. Operation signatures are additionally bound to the FIPS
//     204 context OperationContext ("chainpq/solana/op/v1"), so they never
//     collide with a bare digest signature or another adapter's operations.
//
//   - chainpq derives the 32-byte xi seed via PQHD v0.1.0; Solana derivation is
//     a different scheme entirely. No mnemonic-level interoperability with any
//     Solana wallet is implied, and the Signer field below is an opaque
//     authority identifier, not a claim about SLIP-44 Solana address derivation.
//
//   - No Solana consensus, runtime, or protocol compatibility is implied.
//
// # Transaction size (why this is hard on Solana)
//
// EstimateInstructionBytes reports the raw byte count of carrying the 1952-byte
// public key and 3309-byte signature as instruction data. FitsInSingleTransaction
// compares the pubkey+signature total against MaxTransactionBytes, Solana's hard
// ~1232-byte packet limit for a whole serialized transaction. The ML-DSA-65
// artifacts (5261 bytes together) do NOT fit in a single Solana transaction, so
// a real design would have to stage them into on-chain accounts (buffer
// accounts) across multiple transactions before a verifier program could read
// them. These helpers illustrate that constraint; they are NOT a compute-unit
// (gas) estimate and exclude the cost of the (nonexistent) on-chain ML-DSA
// verification.
//
// # Secret handling
//
// SignOperation takes an already-constructed *signature.Key; chainpq
// never exports private-key bytes. The digest, public key, and signature this
// package handles are all PUBLIC. No error or String output carries secret
// material, and this package never logs.
package solana

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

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
	OperationContext = "chainpq/solana/op/v1"

	// pubkeySize is the byte length of a Solana public key (an ed25519 point).
	// The ML-DSA authority, verifying program, and cluster genesis identifier
	// are all 32-byte values in this prototype.
	pubkeySize = 32

	// MaxTransactionBytes is Solana's hard limit on the size of a single
	// serialized transaction (the IPv6-MTU-derived 1232-byte packet payload).
	// The ML-DSA-65 public key and signature together far exceed it, which is
	// why FitsInSingleTransaction reports false for the real sizes.
	MaxTransactionBytes = 1232
)

var (
	// ErrNilKey indicates a nil *signature.Key passed to SignOperation.
	ErrNilKey = errors.New("chainpq/adapters/solana: nil chainpq key")

	// ErrInvalidPubKey indicates a public key whose length is not PubKeySize.
	ErrInvalidPubKey = errors.New("chainpq/adapters/solana: invalid ml-dsa-65 public key length")

	// ErrInvalidSignature indicates a signature whose length is not SignatureSize.
	ErrInvalidSignature = errors.New("chainpq/adapters/solana: invalid ml-dsa-65 signature length")
)

// envelopePrefix is chainpq's prototype envelope marker (ASCII "pq"). It is NOT
// a Solana standard; it only namespaces this prototype's digest so it cannot
// collide with a raw hash of other data.
var envelopePrefix = []byte{0x70, 0x71}

// domainTypeHash is SHA-256 of the prototype domain type string. The domain
// binds the operation to a specific cluster and verifying program.
var domainTypeHash = sha256sum([]byte("ChainpqSolanaDomain(bytes32 genesisHash,bytes32 program)"))

// operationTypeHash is SHA-256 of the prototype Operation type string.
var operationTypeHash = sha256sum([]byte("Operation(bytes32 signer,uint64 nonce,bytes32 messageHash)"))

// Operation is the minimal verifier-program operation this prototype signs over.
// GenesisHash and Program form the domain (changing either changes the digest,
// so a signature for one cluster or program is not valid for another). Signer,
// Nonce, and MessageHash form the signed struct.
type Operation struct {
	// GenesisHash is the 32-byte genesis-block hash identifying the Solana
	// cluster (mainnet-beta, devnet, a local validator, …). It is the domain
	// anchor analogous to an EVM chain id.
	GenesisHash [pubkeySize]byte

	// Program is the 32-byte id of the verifier program that would check the
	// operation on-chain.
	Program [pubkeySize]byte

	// Signer is the 32-byte ML-DSA authority the operation acts on behalf of.
	// It is an opaque authority identifier for this prototype, not a derived
	// Solana account address.
	Signer [pubkeySize]byte

	// Nonce is a replay-protection counter (e.g. a durable nonce account's
	// value). It is encoded little-endian to match Solana's Borsh u64 layout.
	Nonce uint64

	// MessageHash is SHA-256 of the operation's message/instruction payload.
	// Callers hash the payload themselves; this keeps the digest a fixed size.
	MessageHash [32]byte
}

// Digest returns the 32-byte prototype digest for op. It is computed as
// SHA-256(envelopePrefix || domainSeparator || operationStructHash). The
// encoding is a PROTOTYPE (see the package doc): it is not a ratified standard.
// Distinct GenesisHash, Program, Signer, Nonce, or MessageHash yield distinct
// digests, which is what gives domain separation.
func Digest(op Operation) []byte {
	return sha256sum(
		envelopePrefix,
		domainSeparator(op),
		operationStructHash(op),
	)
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
		return nil, nil, fmt.Errorf("chainpq/adapters/solana: sign operation: %w", err)
	}
	return sig, digest, nil
}

// VerifyOperation simulates the check a verifier program would perform: it
// recomputes the digest for op and verifies sig against it under pubKey and
// OperationContext. It returns nil on success, a wrapped
// ErrInvalidPubKey or ErrInvalidSignature for malformed inputs, and
// chainpq.ErrVerification when the signature does not verify. Verification
// happens ENTIRELY IN GO; it proves nothing about any live Solana cluster.
func VerifyOperation(pubKey []byte, op Operation, sig []byte) error {
	if len(pubKey) != PubKeySize {
		return fmt.Errorf("%w: want %d bytes, got %d", ErrInvalidPubKey, PubKeySize, len(pubKey))
	}
	if len(sig) != SignatureSize {
		return fmt.Errorf("%w: want %d bytes, got %d", ErrInvalidSignature, SignatureSize, len(sig))
	}
	return signature.Verify(derivation.MLDSA65, pubKey, Digest(op), sig, &signature.Options{Context: OperationContext})
}

// EstimateInstructionBytes returns the raw byte count of carrying a
// pubKeyLen-byte public key and a sigLen-byte signature as Solana instruction
// data. It is a size illustration, NOT a compute-unit estimate, and it excludes
// transaction framing, account metas, and the (nonexistent) on-chain ML-DSA
// verification cost. Negative inputs are treated as zero.
func EstimateInstructionBytes(pubKeyLen, sigLen int) int {
	return clampNonNegative(pubKeyLen) + clampNonNegative(sigLen)
}

// FitsInSingleTransaction reports whether a pubKeyLen-byte public key and a
// sigLen-byte signature could be carried together in one Solana transaction,
// i.e. whether their total is at most MaxTransactionBytes. This is a necessary
// (not sufficient) condition — a real transaction also carries a header,
// account addresses, and other instruction data — so it is an upper-bound
// feasibility check. For the real ML-DSA-65 sizes it returns false, showing the
// artifacts must be staged into accounts across multiple transactions. Negative
// inputs are treated as zero.
func FitsInSingleTransaction(pubKeyLen, sigLen int) bool {
	return EstimateInstructionBytes(pubKeyLen, sigLen) <= MaxTransactionBytes
}

// clampNonNegative returns n when non-negative and 0 otherwise, so the size
// helpers never see a negative contribution.
func clampNonNegative(n int) int {
	if n < 0 {
		return 0
	}
	return n
}

// domainSeparator hashes the prototype domain (genesis hash and verifying
// program) for op.
func domainSeparator(op Operation) []byte {
	return sha256sum(
		domainTypeHash,
		op.GenesisHash[:],
		op.Program[:],
	)
}

// operationStructHash hashes the Operation struct (signer, nonce, message hash)
// for op. The nonce is encoded little-endian to match Solana's Borsh u64 layout.
func operationStructHash(op Operation) []byte {
	return sha256sum(
		operationTypeHash,
		op.Signer[:],
		leUint64(op.Nonce),
		op.MessageHash[:],
	)
}

// sha256sum returns the SHA-256 hash of the concatenated chunks. SHA-256 is the
// hash exposed to Solana programs by the sol_sha256 syscall.
func sha256sum(chunks ...[]byte) []byte {
	h := sha256.New()
	for _, c := range chunks {
		h.Write(c)
	}
	return h.Sum(nil)
}

// leUint64 encodes v as 8 little-endian bytes, matching Solana's Borsh u64.
func leUint64(v uint64) []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, v)
	return b
}
