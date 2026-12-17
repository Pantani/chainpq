package sui

// Multisig layers the chain-agnostic chainpq k-of-n primitive
// (github.com/Pantani/chainpq/multisig) onto the Sui verifier-module prototype:
// several ML-DSA-65 members jointly authorize one Operation, and a threshold of
// their signatures over the operation's digest is checked ENTIRELY IN GO,
// simulating what a Move module would check. Everything the package doc says
// about the single-key adapter applies here too — Sui has native ML-DSA-65
// account authentication (signature flag 0x07) on mainnet since 2026-12-09
// (protocol version 145), standalone and in its upgraded multisig format,
// but this adapter still verifies off-chain in Go and makes no on-chain
// claim.
//
// # No aggregation, and size
//
// ML-DSA has no signature aggregation, so a k-of-n multisig carries k full
// 3309-byte signatures plus every member's 1952-byte public key in the multisig
// descriptor. EstimateMultisigTxnBytes illustrates how quickly that grows
// relative to Sui's 64-byte ed25519 signature.
//
// # Address
//
// MultisigAddress derives a 32-byte identifier from the multisig descriptor
// with BLAKE2b-256. It is a PROTOTYPE under a chainpq-specific domain tag —
// deliberately NOT Sui's
// real weighted-multisig address scheme (0x03 flag, per-member weights, u16
// threshold) — so it can never be mistaken for an address a Sui wallet would
// produce. Like the single-key adapter's Sender, it is an opaque identifier.
// For Sui's REAL upgraded-multisig address and signature encoding, use
// MultisigPublicKey in native_multisig.go.

import (
	"errors"

	"golang.org/x/crypto/blake2b"

	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/multisig"
	"github.com/Pantani/chainpq/signature"
)

// ErrNilMultisig indicates a nil *multisig.PubKey passed to the adapter.
var ErrNilMultisig = errors.New("chainpq/adapters/sui: nil multisig public key")

// multisigAddressDomain separates the prototype multisig-address hash from any
// real Sui domain, so MultisigAddress output never collides with a genuine Sui
// address derivation.
var multisigAddressDomain = []byte("chainpq-sui-multisig-prototype-v1")

// NewMultisig builds an ML-DSA-65 k-of-n multisig public key for the Sui
// prototype from member FIPS-encoded public keys, using the chainpq core
// multisig primitive. Every member is ML-DSA-65 (the only scheme this adapter
// bridges). It returns the core primitive's validation errors
// (multisig.ErrNoMembers, ErrInvalidThreshold, ErrDuplicateMember,
// ErrInvalidMember) — member order is preserved and fixes the multisig address.
func NewMultisig(threshold int, memberPubKeys [][]byte) (*multisig.PubKey, error) {
	members := make([]multisig.Member, len(memberPubKeys))
	for i, pub := range memberPubKeys {
		members[i] = multisig.Member{Scheme: derivation.MLDSA65, PublicKey: pub}
	}
	return multisig.New(threshold, members)
}

// SignOperationMember produces one member's contribution to a Sui multisig: it
// signs Digest(op) with key under OperationContext (via SignOperation) and returns the member's
// public key paired with the signature, ready to pass to AssembleMultisig or
// VerifyOperationMultisigParts. It returns ErrNilKey for a nil key and a wrapped
// chainpq.ErrUnsupportedScheme if key is not ML-DSA-65.
func SignOperationMember(key *signature.Key, op Operation) (multisig.PartialSignature, error) {
	sig, _, err := SignOperation(key, op)
	if err != nil {
		return multisig.PartialSignature{}, err
	}
	return multisig.PartialSignature{PublicKey: key.PublicKey(), Signature: sig}, nil
}

// AssembleMultisig gathers member contributions into a multisig signature over
// op, tying the core primitive's assembly to this adapter so callers need not
// import the multisig package directly. It returns the core primitive's assembly
// errors (multisig.ErrUnknownMember, ErrDuplicateMember, ErrInvalidSignature).
func AssembleMultisig(mpk *multisig.PubKey, parts []multisig.PartialSignature) (*multisig.Signature, error) {
	if mpk == nil {
		return nil, ErrNilMultisig
	}
	return multisig.Assemble(mpk, parts)
}

// VerifyOperationMultisig simulates the check a Move verifier module would
// perform for a k-of-n multisig: it recomputes Digest(op) and verifies that sig
// meets mpk's threshold of valid member signatures over it, under
// OperationContext. It returns ErrNilMultisig for a nil key, multisig.ErrThresholdNotMet
// when too few members signed, and a wrapped chainpq.ErrVerification when a
// member signature fails. Verification happens ENTIRELY IN GO.
func VerifyOperationMultisig(mpk *multisig.PubKey, op Operation, sig *multisig.Signature) error {
	if mpk == nil {
		return ErrNilMultisig
	}
	return multisig.Verify(mpk, Digest(op), &signature.Options{Context: OperationContext}, sig)
}

// VerifyOperationMultisigParts is the one-shot form of AssembleMultisig followed
// by VerifyOperationMultisig: it assembles parts and verifies them against op in
// one call.
func VerifyOperationMultisigParts(mpk *multisig.PubKey, op Operation, parts []multisig.PartialSignature) error {
	if mpk == nil {
		return ErrNilMultisig
	}
	return multisig.VerifyParts(mpk, Digest(op), &signature.Options{Context: OperationContext}, parts)
}

// MultisigAddress derives the 32-byte PROTOTYPE multisig address as
// BLAKE2b-256(domain || mpk.Bytes()), where the domain tag marks it as a
// chainpq prototype, not Sui's real weighted-multisig address scheme. It is
// deterministic and order-sensitive (the member order baked into mpk.Bytes
// changes it). It returns ErrNilMultisig for a nil key.
func MultisigAddress(mpk *multisig.PubKey) ([addressSize]byte, error) {
	var out [addressSize]byte
	if mpk == nil {
		return out, ErrNilMultisig
	}
	desc := mpk.Bytes()
	buf := make([]byte, 0, len(multisigAddressDomain)+len(desc))
	buf = append(buf, multisigAddressDomain...)
	buf = append(buf, desc...)
	sum := blake2b.Sum256(buf)
	copy(out[:], sum[:])
	return out, nil
}

// EstimateMultisigTxnBytes returns the raw byte count a k-of-n ML-DSA-65 multisig
// adds to a Sui transaction: every member's public key carried in the multisig
// descriptor (members × PubKeySize) plus one signature per signer (signers ×
// SignatureSize). For a 2-of-3 multisig that is 3×1952 + 2×3309 = 12474 bytes —
// a vivid illustration of the no-aggregation cost. It is a size illustration,
// NOT a gas estimate, and negative inputs are treated as zero.
func EstimateMultisigTxnBytes(members, signers int) int {
	return clampNonNegative(members)*PubKeySize + clampNonNegative(signers)*SignatureSize
}

// MultisigFitsInMaxTxnSize reports whether a members/signers multisig fits within
// MaxTransactionBytes (Sui's max_tx_size_bytes default). It is a necessary, not
// sufficient, feasibility check; negative inputs are treated as zero.
func MultisigFitsInMaxTxnSize(members, signers int) bool {
	return EstimateMultisigTxnBytes(members, signers) <= MaxTransactionBytes
}
