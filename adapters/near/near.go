// Package near is an EXPERIMENTAL verifier-contract prototype that signs and
// verifies ML-DSA-65 (FIPS 204) signatures over a SHA-256, domain-separated
// digest modeled on what a NEAR WASM smart contract would check. It is
// deliberately a SEPARATE Go module (adapters/near) so that nothing it needs
// ever enters the core chainpq module; it depends only on the Go standard
// library (crypto/sha256) and chainpq's own signature package — it pulls in no
// NEAR SDK and adds no third-party dependency.
//
// # What this adapter is, and what it is emphatically NOT
//
// This is a VERIFIER-CONTRACT PROTOTYPE, not a NEAR protocol change.
//
//   - NEAR shipped NATIVE ML-DSA-65 access keys on MAINNET as of nearcore
//     v2.13 (NEP-645 Final, mid-2026): a NEAR account can now hold an access
//     key whose public-key type is ML-DSA-65 — the FIPS 204 parameter set
//     chainpq emits — and the protocol verifies its signatures natively (with
//     a 100 Ggas per-verify gas surcharge). This is a genuine convergence
//     point with chainpq's scheme; ed25519 and secp256k1 access keys remain
//     supported alongside ML-DSA-65.
//
//   - HOWEVER, THIS ADAPTER DOES NOT USE NEAR'S NATIVE VERIFICATION — it
//     verifies ENTIRELY IN GO. It performs its own Go-side crypto/mldsa check
//     and does not submit anything to, or depend on, a live NEAR network. It
//     simulates what a verifier contract would check (recompute the digest,
//     verify the signature); it makes NO on-chain claim, does not construct a
//     real Borsh-serialized NEAR Transaction, and does not derive a real NEAR
//     access-key or account id. A real NEAR interaction with chainpq keys
//     would need integration with a NEAR client against the protocol's native
//     verifier, which this adapter does not do.
//
//   - The digest encoding below is a PROTOTYPE encoding. It is NOT the SHA-256
//     hash of a real Borsh-serialized NEAR Transaction, and no wallet, contract,
//     or node implements it. NEAR's real signing hash is sha256 over the Borsh
//     serialization of the full Transaction struct; this prototype instead
//     hashes a fixed, chainpq-defined concatenation of opaque fields after a
//     chainpq domain tag, only to demonstrate domain separation.
//
//   - chainpq derives the 32-byte xi seed via PQHD v0.1.0; NEAR key derivation
//     is a different scheme entirely. No mnemonic-level interoperability with any
//     NEAR wallet is implied. The fields below are OPAQUE identifiers: account
//     ids are carried only as their SHA-256 hashes (see Operation), not as
//     derived NEAR addresses, and PublicKey is an opaque 32-byte value, not a
//     claim about NEAR access-key derivation.
//
//   - No NEAR consensus, runtime, or protocol compatibility is implied.
//
// # The ml_dsa_verify host function
//
// Separately from the digest prototype, SignMessage and MLDSAVerify model the
// ml_dsa_verify host function that NEAR contracts can call since protocol
// version 87 (nearcore 2.14.0). It is checked against nearcore's own test
// vector. There is no prototype encoding there: the message is passed whole,
// with the empty context. It is still a Go model; no contract is executed.
//
// # Why account ids are hashed
//
// NEAR account ids (e.g. "alice.near", "app.testnet") and network ids
// ("mainnet", "testnet") are variable-length strings. To keep the signed
// preimage a fixed size, this prototype carries their SHA-256 hashes
// (SignerIDHash, ReceiverIDHash, NetworkID) rather than the raw strings.
// HashAccountID and HashNetworkID build those 32-byte values. ActionsHash is
// likewise SHA-256 of the (Borsh-serialized) actions, carried as a fixed-size
// digest rather than the full action list.
//
// # Transaction size (why this matters on NEAR)
//
// EstimateActionBytes reports the raw byte count of carrying the 1952-byte
// public key and 3309-byte signature as action/argument data. NEAR's native
// ed25519 signature is Ed25519SignatureSize (64 bytes); the ML-DSA-65 artifacts
// are 5261 bytes together, roughly 82× larger. NEAR enforces a
// max_transaction_size limit on the whole Borsh-serialized transaction (a
// runtime-config value, on the order of ~1.5 MiB in recent protocol versions
// and read from the chain, not pinned here); the 5261-byte artifacts fit
// comfortably within that envelope — unlike Solana's ~1232-byte packet — but a
// contract-based verifier would still pay to carry and hash them. These helpers
// are a size illustration only; they are NOT a gas estimate and were NOT
// measured on any NEAR network.
//
// # Secret handling
//
// SignOperation takes an already-constructed *signature.Key; chainpq
// never exports private-key bytes. The digest, public key, and signature this
// package handles are all PUBLIC. No error or String output carries secret
// material, and this package never logs.
package near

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
	// VerifyOperation pass it. The host-function path (SignMessage /
	// MLDSAVerify) keeps the empty context the real ml_dsa_verify requires, so
	// a SignMessage signature never verifies as an operation signature and vice
	// versa. It is well under the 255-byte FIPS 204 limit.
	OperationContext = "chainpq/near/op/v1"

	// Ed25519SignatureSize is the length in bytes of a native NEAR ed25519
	// signature. It is the baseline EstimateActionBytes contrasts the much
	// larger ML-DSA-65 artifacts against.
	Ed25519SignatureSize = 64

	// hashSize is the byte length of every SHA-256 field in an Operation (the
	// hashed account/network ids, the opaque public key, the block hash, and the
	// actions hash are all 32-byte values in this prototype).
	hashSize = 32
)

var (
	// ErrNilKey indicates a nil *signature.Key passed to SignOperation.
	ErrNilKey = errors.New("chainpq/adapters/near: nil chainpq key")

	// ErrInvalidPubKey indicates a public key whose length is not PubKeySize.
	ErrInvalidPubKey = errors.New("chainpq/adapters/near: invalid ml-dsa-65 public key length")

	// ErrInvalidSignature indicates a signature whose length is not SignatureSize.
	ErrInvalidSignature = errors.New("chainpq/adapters/near: invalid ml-dsa-65 signature length")
)

// domainTag is chainpq's prototype domain separator (ASCII "chainpq/near/op").
// It is NOT a NEAR standard; it only namespaces this prototype's digest so it
// cannot collide with a raw hash of other data.
var domainTag = []byte("chainpq/near/op")

// Operation is the minimal NEAR transaction this prototype signs over. Every
// field is a fixed-size, opaque identifier: account ids and the network id are
// carried as their SHA-256 hashes (see HashAccountID / HashNetworkID), and the
// actions are carried as ActionsHash. Changing any field changes the digest, so
// a signature for one operation is not valid for another.
type Operation struct {
	// NetworkID is the SHA-256 of the network id string ("mainnet", "testnet",
	// …). It is the domain anchor that binds the operation to one network.
	NetworkID [hashSize]byte

	// SignerIDHash is the SHA-256 of the signer's variable-length account id.
	// Hashing keeps the signed preimage fixed-size; it is NOT a NEAR address.
	SignerIDHash [hashSize]byte

	// PublicKey is the 32-byte opaque access-key identifier the operation acts
	// under. It is NOT derived from the ML-DSA key and is NOT a NEAR access key.
	PublicKey [hashSize]byte

	// Nonce is the access-key nonce, for replay protection. It is encoded
	// little-endian to match NEAR's Borsh u64 layout.
	Nonce uint64

	// ReceiverIDHash is the SHA-256 of the receiver's variable-length account
	// id. Hashing keeps the signed preimage fixed-size; it is NOT a NEAR address.
	ReceiverIDHash [hashSize]byte

	// BlockHash is the 32-byte recent block hash NEAR transactions carry for
	// liveness/expiry. It is an opaque identifier in this prototype.
	BlockHash [hashSize]byte

	// ActionsHash is the SHA-256 of the Borsh-serialized actions. Callers hash
	// the actions themselves; this keeps the digest a fixed size.
	ActionsHash [hashSize]byte
}

// HashAccountID returns the SHA-256 of a NEAR account id string (e.g.
// "alice.near"), the 32-byte value to store in Operation.SignerIDHash or
// Operation.ReceiverIDHash. Hashing keeps the signed preimage fixed-size for an
// otherwise variable-length id; the result is NOT a NEAR address.
func HashAccountID(accountID string) [hashSize]byte {
	return sha256.Sum256([]byte(accountID))
}

// HashNetworkID returns the SHA-256 of a NEAR network id string ("mainnet",
// "testnet", …), the 32-byte value to store in Operation.NetworkID.
func HashNetworkID(networkID string) [hashSize]byte {
	return sha256.Sum256([]byte(networkID))
}

// Digest returns the 32-byte prototype digest for op. It is computed as
// SHA-256(domainTag || NetworkID || SignerIDHash || PublicKey || nonce_le64 ||
// ReceiverIDHash || BlockHash || ActionsHash), with the nonce encoded as 8
// little-endian bytes per the Borsh convention. The encoding is a PROTOTYPE
// (see the package doc): it is NOT the SHA-256 of a real Borsh-serialized NEAR
// Transaction. Distinct field values yield distinct digests, which is what
// gives domain separation.
func Digest(op Operation) []byte {
	return sha256sum(
		domainTag,
		op.NetworkID[:],
		op.SignerIDHash[:],
		op.PublicKey[:],
		leUint64(op.Nonce),
		op.ReceiverIDHash[:],
		op.BlockHash[:],
		op.ActionsHash[:],
	)
}

// SignOperation computes the digest for op and signs it with key under
// OperationContext. It returns the signature, the digest that was signed, and an
// error. It returns ErrNilKey if key is nil and a wrapped
// chainpq.ErrUnsupportedScheme if key is not an ML-DSA-65 key:
// signature.Key is scheme-tagged, so a
// key built for ML-DSA-44 or ML-DSA-87 is assignable here, yet this adapter's
// sizes and VerifyOperation assume ML-DSA-65. The digest is returned so a caller
// can log or compare it without recomputation; it is not secret.
func SignOperation(key *signature.Key, op Operation) (sig, digest []byte, err error) {
	if err := checkKey(key); err != nil {
		return nil, nil, err
	}
	digest = Digest(op)
	sig, err = key.Sign(digest, &signature.Options{Context: OperationContext})
	if err != nil {
		return nil, nil, fmt.Errorf("chainpq/adapters/near: sign operation: %w", err)
	}
	return sig, digest, nil
}

// checkKey rejects a nil key and a key that is not ML-DSA-65.
func checkKey(key *signature.Key) error {
	if key == nil {
		return ErrNilKey
	}
	if key.Scheme() != derivation.MLDSA65 {
		return fmt.Errorf("%w: adapter requires ML-DSA-65, got %s", chainpq.ErrUnsupportedScheme, key.Scheme())
	}
	return nil
}

// VerifyOperation simulates the check a WASM verifier contract would perform: it
// recomputes the digest for op and verifies sig against it under pubKey and
// OperationContext. It returns nil on success, a wrapped
// ErrInvalidPubKey or ErrInvalidSignature for malformed inputs, and
// chainpq.ErrVerification when the signature does not verify (including a
// SignMessage host-function signature over the same digest). Verification
// happens ENTIRELY IN GO; it proves nothing about any live NEAR network.
func VerifyOperation(pubKey []byte, op Operation, sig []byte) error {
	if len(pubKey) != PubKeySize {
		return fmt.Errorf("%w: want %d bytes, got %d", ErrInvalidPubKey, PubKeySize, len(pubKey))
	}
	if len(sig) != SignatureSize {
		return fmt.Errorf("%w: want %d bytes, got %d", ErrInvalidSignature, SignatureSize, len(sig))
	}
	return signature.Verify(derivation.MLDSA65, pubKey, Digest(op), sig, &signature.Options{Context: OperationContext})
}

// EstimateActionBytes returns the raw byte count of carrying a pubKeyLen-byte
// public key and a sigLen-byte signature as NEAR action/argument data. It is a
// size illustration, NOT a gas estimate, and it excludes transaction framing,
// the receiver id, and the (nonexistent) on-chain ML-DSA verification cost. For
// the real ML-DSA-65 sizes it is 1952 + 3309 = 5261 bytes, roughly 82× NEAR's
// 64-byte native ed25519 signature. Negative inputs are treated as zero.
func EstimateActionBytes(pubKeyLen, sigLen int) int {
	return clampNonNegative(pubKeyLen) + clampNonNegative(sigLen)
}

// clampNonNegative returns n when non-negative and 0 otherwise, so the size
// helper never sees a negative contribution.
func clampNonNegative(n int) int {
	if n < 0 {
		return 0
	}
	return n
}

// sha256sum returns the SHA-256 hash of the concatenated chunks. SHA-256 is the
// hash NEAR uses for its transaction hash and is available to WASM contracts via
// the env::sha256 host function.
func sha256sum(chunks ...[]byte) []byte {
	h := sha256.New()
	for _, c := range chunks {
		h.Write(c)
	}
	return h.Sum(nil)
}

// leUint64 encodes v as 8 little-endian bytes, matching NEAR's Borsh u64.
func leUint64(v uint64) []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, v)
	return b
}
