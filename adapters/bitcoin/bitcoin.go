// Package bitcoin is a PURELY ILLUSTRATIVE prototype that signs and verifies
// ML-DSA-65 (FIPS 204) signatures over a domain-separated digest modeled on a
// Bitcoin spend authorization. It is deliberately a SEPARATE Go module
// (adapters/bitcoin) and depends only on the Go standard library
// (crypto/sha256) and chainpq's own signature package: it pulls in NO Bitcoin
// library and adds NO third-party dependency, so the core chainpq module is
// untouched.
//
// # What this adapter is, and what it is emphatically NOT
//
// This is a PURELY ILLUSTRATIVE prototype. Bitcoin has NO way to verify an
// ML-DSA signature today, and nothing in this package changes that.
//
//   - Bitcoin Script is deliberately limited. It has opcodes for ECDSA
//     (OP_CHECKSIG, secp256k1) and, since Taproot, for BIP-340 Schnorr, but it
//     has NO opcode, precompile, or soft-fork feature that can verify an ML-DSA
//     signature. On-chain ML-DSA verification would require a NEW opcode
//     introduced by a soft fork (a hypothetical OP_CHECKMLDSA) or a covenant
//     construction that does not exist on any Bitcoin network. Importing this
//     library deploys no such thing.
//
//   - Because there is no verifier, the output of this adapter CANNOT be spent
//     on mainnet, testnet, signet, or any other Bitcoin network. There is no
//     address, no scriptPubKey, and no wallet that accepts it.
//
//   - Verification here happens ENTIRELY IN GO. VerifyOperation recomputes the
//     digest and calls signature.Verify(derivation.MLDSA65, …). It simulates the check a
//     hypothetical on-chain verifier would perform; it proves NOTHING about any
//     live Bitcoin network and makes NO on-chain claim.
//
//   - The digest encoding below is a PROTOTYPE. It is NOT a real Bitcoin
//     sighash: it is neither a legacy (BIP-143 predecessor) sighash, nor a
//     SegwitV0 BIP-143 sighash, nor a Taproot BIP-341 sighash. No node, wallet,
//     or standard produces or consumes it. It reuses only the BIP-340 tagged-
//     hash CONSTRUCTION (see below) for clean domain separation; it does not
//     reproduce any ratified sighash algorithm. Operation signatures are
//     additionally bound to the FIPS 204 context OperationContext
//     ("chainpq/bitcoin/op/v1").
//
//   - chainpq derives the 32-byte xi seed via PQHD v0.1.0; Bitcoin key
//     derivation (BIP-32/44/84/86) is a different scheme entirely. No
//     mnemonic-level interoperability with any Bitcoin wallet is implied, and
//     the Operation fields below are OPAQUE identifiers, not a claim about
//     Bitcoin address or output-script derivation.
//
//   - No Bitcoin consensus, policy, or protocol compatibility is implied.
//
// # The tagged-hash construction (this part IS real)
//
// The one piece this prototype borrows faithfully from Bitcoin is the BIP-340
// tagged-hash construction used throughout Taproot:
//
//	tagged(tag, m) = SHA256( SHA256(tag) || SHA256(tag) || m )
//
// Prefixing the message with SHA256(tag) twice domain-separates the hash so a
// digest for one tag can never collide with a raw SHA-256 or with another tag's
// digest. chainpq uses its OWN tag string, OpTag = "chainpq/bitcoin/op"; this is
// NOT one of Bitcoin's real tags ("TapSighash", "TapLeaf", "BIP0340/challenge",
// …), so the construction is genuine but the tag — and therefore the whole
// digest — is a chainpq prototype, not a Bitcoin sighash.
//
// # Exact digest encoding (PROTOTYPE — not a real sighash)
//
// The preimage concatenates the Operation fields in field order, with every
// integer encoded LITTLE-ENDIAN per Bitcoin's integer convention:
//
//	preimage =  NetworkMagic         //  4 bytes (raw)
//	         || PrevTxID             // 32 bytes (raw, internal byte order)
//	         || u32_le(PrevVout)     //  4 bytes
//	         || ScriptHash           // 32 bytes (raw)
//	         || u64_le(Amount)       //  8 bytes (satoshis)
//	         || u32_le(Sequence)     //  4 bytes
//	         || u32_le(LockTime)     //  4 bytes
//	                                 // = 88 bytes total
//
//	digest   =  tagged("chainpq/bitcoin/op", preimage)   // 32 bytes
//
// # Size illustration
//
// EstimateWitnessBytes reports the byte footprint of carrying a public key and
// a signature in a transaction witness. For ML-DSA-65 that is 1952 + 3309 =
// 5261 bytes, versus a 64-byte BIP-340 Schnorr signature (a typical Taproot
// key-path spend) or an ~71–72-byte ECDSA signature. For context, Bitcoin Core
// policy caps a standard transaction at MaxStandardTxWeight (400,000 weight
// units) and consensus caps a block at MaxBlockWeight (4,000,000 weight units).
// The number is a RAW BYTE COUNT only: it is NOT a weight, NOT a virtual size,
// NOT a fee, and was NOT measured on any Bitcoin network. It only illustrates
// how much larger ML-DSA's artifacts are than Bitcoin's native signatures.
//
// # Secret handling
//
// SignOperation takes an already-constructed *signature.Key; chainpq
// never exports private-key bytes. The digest, public key, and signature this
// package handles are all PUBLIC. No error or String output carries secret
// material, and this package never logs.
package bitcoin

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
	OperationContext = "chainpq/bitcoin/op/v1"

	// SchnorrSignatureSize is the byte length of a BIP-340 Schnorr signature (a
	// typical Taproot key-path spend). It is used only by EstimateWitnessBytes
	// as a size baseline; a Bitcoin ECDSA signature is ~71–72 bytes.
	SchnorrSignatureSize = 64

	// MaxStandardTxWeight is Bitcoin Core's MAX_STANDARD_TX_WEIGHT policy limit
	// on a single standard transaction, in weight units. It is documented here
	// only as context for the size illustration; this package computes no weight.
	MaxStandardTxWeight = 400000

	// MaxBlockWeight is the consensus block weight limit, in weight units,
	// documented only as context for the size illustration.
	MaxBlockWeight = 4000000

	// magicSize is the byte length of a Bitcoin network magic value.
	magicSize = 4

	// hashSize is the byte length of a Bitcoin txid / script hash (256-bit).
	hashSize = 32

	// preimageSize is the exact length of every digest preimage: 4 (magic) + 32
	// (prev txid) + 4 (prev vout) + 32 (script hash) + 8 (amount) + 4 (sequence)
	// + 4 (lock time) = 88 bytes.
	preimageSize = magicSize + hashSize + 4 + hashSize + 8 + 4 + 4
)

// OpTag is chainpq's BIP-340 tagged-hash tag for a Bitcoin prototype operation.
// It is NOT one of Bitcoin's real tags (TapSighash, TapLeaf, …): it exists only
// to domain-separate this prototype's digest.
const OpTag = "chainpq/bitcoin/op"

var (
	// ErrNilKey indicates a nil *signature.Key passed to SignOperation.
	ErrNilKey = errors.New("chainpq/adapters/bitcoin: nil chainpq key")

	// ErrInvalidPubKey indicates a public key whose length is not PubKeySize.
	ErrInvalidPubKey = errors.New("chainpq/adapters/bitcoin: invalid ml-dsa-65 public key length")

	// ErrInvalidSignature indicates a signature whose length is not SignatureSize.
	ErrInvalidSignature = errors.New("chainpq/adapters/bitcoin: invalid ml-dsa-65 signature length")
)

// tagHash is SHA256(OpTag), precomputed once. The BIP-340 tagged hash prefixes
// the message with this value twice: tagged(m) = SHA256(tagHash || tagHash || m).
var tagHash = sha256.Sum256([]byte(OpTag))

// Operation is the minimal spend authorization this prototype signs over. Every
// field is an OPAQUE identifier for the prototype: none is derived from a key or
// decoded from a real Bitcoin address or script. NetworkMagic and the outpoint
// (PrevTxID, PrevVout) bind the authorization to a chain and a specific coin;
// ScriptHash, Amount, Sequence, and LockTime describe the spend. Changing any
// field changes the digest.
type Operation struct {
	// NetworkMagic is the 4-byte network magic (e.g. mainnet f9 be b4 d9). It is
	// the domain anchor that binds the authorization to one Bitcoin network.
	NetworkMagic [magicSize]byte

	// PrevTxID is the 32-byte transaction id of the output being spent, in
	// internal byte order (this prototype does not reverse it for display).
	PrevTxID [hashSize]byte

	// PrevVout is the index of the output being spent within PrevTxID.
	PrevVout uint32

	// ScriptHash is a 32-byte stand-in for the output script being authorized
	// (e.g. a hash of the scriptPubKey). It is opaque: this package neither
	// builds nor parses real Bitcoin scripts.
	ScriptHash [hashSize]byte

	// Amount is the value of the output being spent, in satoshis.
	Amount uint64

	// Sequence is the input nSequence field (e.g. 0xffffffff for final).
	Sequence uint32

	// LockTime is the transaction nLockTime (a block height or Unix time).
	LockTime uint32
}

// Digest returns the 32-byte prototype digest for op, computed as the BIP-340
// tagged hash tagged(OpTag, preimage) over the little-endian field preimage (see
// the package doc). The encoding is a PROTOTYPE: it is NOT a real Bitcoin
// sighash. Distinct field values yield distinct digests, which is what gives
// domain separation.
func Digest(op Operation) []byte {
	return taggedHash(op.preimage())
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
		return nil, nil, fmt.Errorf("chainpq/adapters/bitcoin: sign operation: %w", err)
	}
	return sig, digest, nil
}

// VerifyOperation simulates the check a hypothetical on-chain verifier would
// perform: it recomputes the digest for op and verifies sig against it under
// pubKey and OperationContext. It returns nil on success, a wrapped
// ErrInvalidPubKey or ErrInvalidSignature for malformed inputs, and
// chainpq.ErrVerification when the signature does not verify. Verification
// happens ENTIRELY IN GO; it proves nothing about any live Bitcoin network.
func VerifyOperation(pubKey []byte, op Operation, sig []byte) error {
	if len(pubKey) != PubKeySize {
		return fmt.Errorf("%w: want %d bytes, got %d", ErrInvalidPubKey, PubKeySize, len(pubKey))
	}
	if len(sig) != SignatureSize {
		return fmt.Errorf("%w: want %d bytes, got %d", ErrInvalidSignature, SignatureSize, len(sig))
	}
	return signature.Verify(derivation.MLDSA65, pubKey, Digest(op), sig, &signature.Options{Context: OperationContext})
}

// EstimateWitnessBytes returns the byte footprint of carrying a pubKeyLen-byte
// public key and a sigLen-byte signature in a transaction witness — simply their
// sum. For ML-DSA-65 that is EstimateWitnessBytes(1952, 3309) = 5261 bytes,
// versus 64 bytes for a BIP-340 Schnorr signature.
//
// This is a RAW BYTE COUNT only: it is NOT a weight, NOT a virtual size, NOT a
// fee, and was NOT measured on any Bitcoin network. It only illustrates how much
// larger ML-DSA's artifacts are than Bitcoin's native signatures. Negative
// inputs are treated as zero.
func EstimateWitnessBytes(pubKeyLen, sigLen int) int {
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

// preimage concatenates op's fields in field order, encoding every integer
// little-endian per Bitcoin's convention. The result is always preimageSize
// (88) bytes.
func (op Operation) preimage() []byte {
	buf := make([]byte, 0, preimageSize)
	buf = append(buf, op.NetworkMagic[:]...)
	buf = append(buf, op.PrevTxID[:]...)
	buf = appendLEUint32(buf, op.PrevVout)
	buf = append(buf, op.ScriptHash[:]...)
	buf = appendLEUint64(buf, op.Amount)
	buf = appendLEUint32(buf, op.Sequence)
	buf = appendLEUint32(buf, op.LockTime)
	return buf
}

// taggedHash returns the BIP-340 tagged hash of m under OpTag:
// SHA256(tagHash || tagHash || m), where tagHash = SHA256(OpTag).
func taggedHash(m []byte) []byte {
	h := sha256.New()
	h.Write(tagHash[:])
	h.Write(tagHash[:])
	h.Write(m)
	return h.Sum(nil)
}

// appendLEUint32 appends v to dst as 4 little-endian bytes.
func appendLEUint32(dst []byte, v uint32) []byte {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return append(dst, b[:]...)
}

// appendLEUint64 appends v to dst as 8 little-endian bytes (satoshi amount).
func appendLEUint64(dst []byte, v uint64) []byte {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	return append(dst, b[:]...)
}
