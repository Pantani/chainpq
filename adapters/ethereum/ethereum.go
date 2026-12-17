// Package ethereum is an EXPERIMENTAL smart-account prototype that signs and
// verifies ML-DSA-65 (FIPS 204) signatures over an EIP-712-style, domain-
// separated digest. It is deliberately a SEPARATE Go module (adapters/ethereum)
// so that its keccak256 dependency never enters the core chainpq module.
//
// # What this adapter is, and what it is emphatically NOT
//
// This is a SMART-ACCOUNT PROTOTYPE, not an Ethereum protocol change.
//
//   - A traditional Ethereum externally-owned account (EOA) authenticates with
//     secp256k1/ECDSA. It does NOT accept an ML-DSA signature, and importing this
//     library does not change that. ML-DSA account authentication requires a
//     smart-contract account (ERC-4337 / EIP-7702-style) that performs the
//     verification in contract logic.
//
//   - There is NO native on-chain ML-DSA verification on Ethereum today.
//     Verifying an ML-DSA-65 signature on-chain would need either a dedicated
//     precompile or an impractically expensive hand-written Solidity verifier.
//     This package therefore verifies ENTIRELY IN GO. It simulates what a
//     smart-account verifier would check (recompute the digest, verify the
//     signature); it does NOT and cannot prove anything about a live EVM.
//
//   - The digest encoding below is a PROTOTYPE encoding modeled on EIP-712. It is
//     NOT a ratified ERC and no wallet or contract implements it. It exists only
//     to demonstrate domain separation for this prototype. Operation signatures
//     are additionally bound to the FIPS 204 context OperationContext
//     ("chainpq/ethereum/op/v1"), so they never collide with a bare digest
//     signature or with another adapter's operation signatures.
//
//   - ERC-8499 is a SEPARATE scheme. It defines BIP-39-based derivation for
//     SLH-DSA (hash-based) keys using HKDF-SHA512, not ML-DSA and not PQHD. This
//     package neither implements nor claims compatibility with ERC-8499, and the
//     keys it signs with are derived by PQHD v0.1.0, a different scheme entirely.
//
//   - No Ethereum consensus, validator, or protocol compatibility is implied.
//
// # Gas
//
// EstimateCalldataGas reports a CALLDATA-ONLY upper bound for carrying the
// 1952-byte public key and 3309-byte signature as transaction input. Under
// EIP-2028 a nonzero calldata byte costs 16 gas and a zero byte costs 4; the
// estimate charges 16 for every byte, since byte values are unknown from lengths
// alone. It deliberately EXCLUDES the cost of the (nonexistent) on-chain ML-DSA
// verification opcode/precompile, so it is NOT a real total gas figure. It is an
// illustration of why ML-DSA signatures are expensive to carry on-chain.
//
// # Secret handling
//
// SignOperation takes an already-constructed *signature.Key; chainpq
// never exports private-key bytes. The digest, public key, and signature this
// package handles are all PUBLIC. No error or String output carries secret
// material, and this package never logs.
package ethereum

import (
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/sha3"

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
	// this adapter's prototype operation signatures. SignOperation and
	// VerifyOperation pass it so a signature made here never verifies under
	// the empty context, and a bare signature over the same digest (or an
	// operation signature from another adapter, which uses a different
	// context string) never verifies as an ethereum operation. It is well
	// under the 255-byte FIPS 204 limit.
	OperationContext = "chainpq/ethereum/op/v1"

	// addressSize is the byte length of an Ethereum address.
	addressSize = 20

	// wordSize is the 32-byte ABI word used for every encoded field.
	wordSize = 32

	// calldataGasPerNonzeroByte is the EIP-2028 cost of one nonzero calldata
	// byte. It is used as a conservative upper bound: from byte LENGTHS alone we
	// cannot know which bytes are zero (which would cost 4 under EIP-2028), so we
	// charge the nonzero rate for every byte.
	calldataGasPerNonzeroByte = 16
)

var (
	// ErrNilKey indicates a nil *signature.Key passed to SignOperation.
	ErrNilKey = errors.New("chainpq/adapters/ethereum: nil chainpq key")

	// ErrInvalidPubKey indicates a public key whose length is not PubKeySize.
	ErrInvalidPubKey = errors.New("chainpq/adapters/ethereum: invalid ml-dsa-65 public key length")

	// ErrInvalidSignature indicates a signature whose length is not SignatureSize.
	ErrInvalidSignature = errors.New("chainpq/adapters/ethereum: invalid ml-dsa-65 signature length")
)

// domainTypeHash is keccak256 of the prototype EIP-712 domain type string. The
// domain binds the operation to a specific chain and verifying contract.
var domainTypeHash = keccak256([]byte("EIP712Domain(uint256 chainId,address verifyingContract)"))

// operationTypeHash is keccak256 of the prototype Operation type string.
var operationTypeHash = keccak256([]byte("Operation(address sender,uint256 nonce,bytes32 callDataHash)"))

// Operation is the minimal smart-account operation this prototype signs over.
// ChainID and VerifyingContract form the EIP-712-style domain (changing either
// changes the digest, so a signature for one chain or contract is not valid for
// another). Sender, Nonce, and CallDataHash form the signed struct.
type Operation struct {
	// ChainID is the EIP-155 chain identifier the operation targets.
	ChainID uint64

	// VerifyingContract is the smart-account contract that would verify the
	// operation on-chain, as a 20-byte address.
	VerifyingContract [addressSize]byte

	// Sender is the account the operation acts on behalf of.
	Sender [addressSize]byte

	// Nonce is the account nonce, for replay protection.
	Nonce uint64

	// CallDataHash is keccak256 of the operation's calldata. Callers hash the
	// calldata themselves; this keeps the digest a fixed size.
	CallDataHash [32]byte
}

// Digest returns the 32-byte EIP-712-style digest for op. It is computed as
// keccak256(0x1901 || domainSeparator || operationStructHash), the standard
// EIP-712 envelope. The encoding is a PROTOTYPE (see the package doc): it is not
// a ratified ERC. Distinct ChainID, VerifyingContract, Sender, Nonce, or
// CallDataHash yield distinct digests, which is what gives domain separation.
func Digest(op Operation) []byte {
	return keccak256(
		[]byte{0x19, 0x01},
		domainSeparator(op),
		operationStructHash(op),
	)
}

// SignOperation computes the digest for op and signs it with key under the
// OperationContext domain-separation context. It returns the signature, the digest that was signed, and an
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
		return nil, nil, fmt.Errorf("chainpq/adapters/ethereum: sign operation: %w", err)
	}
	return sig, digest, nil
}

// VerifyOperation simulates the check a smart-account contract verifier would
// perform: it recomputes the digest for op and verifies sig against it under
// pubKey. It returns nil on success, a wrapped
// ErrInvalidPubKey or ErrInvalidSignature for malformed inputs, and
// chainpq.ErrVerification when the signature does not verify. Verification
// happens ENTIRELY IN GO; it proves nothing about any live EVM. It verifies
// under OperationContext, so a bare signature over the same digest — or an
// operation signature from another adapter — is rejected.
func VerifyOperation(pubKey []byte, op Operation, sig []byte) error {
	if len(pubKey) != PubKeySize {
		return fmt.Errorf("%w: want %d bytes, got %d", ErrInvalidPubKey, PubKeySize, len(pubKey))
	}
	if len(sig) != SignatureSize {
		return fmt.Errorf("%w: want %d bytes, got %d", ErrInvalidSignature, SignatureSize, len(sig))
	}
	return signature.Verify(derivation.MLDSA65, pubKey, Digest(op), sig, &signature.Options{Context: OperationContext})
}

// EstimateCalldataGas returns a CALLDATA-ONLY upper-bound gas estimate for
// carrying a pubKeyLen-byte public key and a sigLen-byte signature as Ethereum
// transaction input. Per EIP-2028 each nonzero calldata byte costs 16 gas and
// each zero byte costs 4; the estimate charges the 16-gas nonzero rate for every
// byte, which bounds the calldata cost from above because byte values are
// unknown from lengths alone.
//
// This EXCLUDES the cost of the (nonexistent) on-chain ML-DSA verification
// opcode/precompile and all other execution cost. It is NOT a real total gas
// figure; it only illustrates the calldata burden of ML-DSA's large artifacts.
// Negative inputs are treated as zero.
func EstimateCalldataGas(pubKeyLen, sigLen int) uint64 {
	total := clampNonNegative(pubKeyLen) + clampNonNegative(sigLen)
	return total * calldataGasPerNonzeroByte
}

// clampNonNegative converts n to uint64, treating negative values as zero so the
// gas estimate never underflows.
func clampNonNegative(n int) uint64 {
	if n < 0 {
		return 0
	}
	return uint64(n)
}

// domainSeparator hashes the EIP-712-style domain (chain id and verifying
// contract) for op.
func domainSeparator(op Operation) []byte {
	return keccak256(
		domainTypeHash,
		leftPadUint64(op.ChainID),
		leftPadAddress(op.VerifyingContract),
	)
}

// operationStructHash hashes the Operation struct (sender, nonce, calldata hash)
// for op.
func operationStructHash(op Operation) []byte {
	return keccak256(
		operationTypeHash,
		leftPadAddress(op.Sender),
		leftPadUint64(op.Nonce),
		op.CallDataHash[:],
	)
}

// keccak256 returns the Keccak-256 (Ethereum, legacy) hash of the concatenated
// chunks. Keccak-256 is the pre-standardization variant Ethereum uses; it is not
// NIST SHA3-256.
func keccak256(chunks ...[]byte) []byte {
	h := sha3.NewLegacyKeccak256()
	for _, c := range chunks {
		h.Write(c)
	}
	return h.Sum(nil)
}

// leftPadUint64 encodes v as a 32-byte big-endian ABI word (uint256).
func leftPadUint64(v uint64) []byte {
	word := make([]byte, wordSize)
	binary.BigEndian.PutUint64(word[wordSize-8:], v)
	return word
}

// leftPadAddress encodes a 20-byte address as a 32-byte ABI word, left-padded
// with zeros as Solidity's abi.encode does for address.
func leftPadAddress(addr [addressSize]byte) []byte {
	word := make([]byte, wordSize)
	copy(word[wordSize-addressSize:], addr[:])
	return word
}
