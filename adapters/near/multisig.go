package near

// Multisig layers the chain-agnostic chainpq k-of-n primitive
// (github.com/Pantani/chainpq/multisig) onto the NEAR verifier-contract
// prototype: several ML-DSA-65 members jointly authorize one Operation, and a
// threshold of their signatures over the operation's digest is checked ENTIRELY
// IN GO, simulating what a WASM verifier contract would check. Everything the
// package doc says about the single-key adapter applies here too — NEAR now
// has native ML-DSA-65 access keys on mainnet (NEP-645 Final, nearcore 2.13),
// but this adapter still verifies off-chain in Go and makes no on-chain claim.
//
// # No aggregation, and size
//
// ML-DSA has no signature aggregation, so a k-of-n multisig carries k full
// 3309-byte signatures plus every member's 1952-byte public key in the multisig
// descriptor. EstimateMultisigActionBytes illustrates how quickly that grows
// relative to NEAR's 64-byte ed25519 signature.
//
// # Account id
//
// MultisigAccountIDHash derives a 32-byte identifier from the multisig
// descriptor with SHA-256 (NEAR's hash, exposed to contracts via env::sha256)
// under a chainpq-specific domain prefix. It is deliberately NOT a NEAR account
// id or access key — NEAR account ids are variable-length strings and this
// adapter only ever carries their SHA-256 hashes (see HashAccountID). The value
// is the opaque, fixed-size id a prototype verifier contract could store for the
// multisig, in the same form as Operation.SignerIDHash; it can never be mistaken
// for an address a NEAR wallet would produce.

import (
	"errors"

	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/multisig"
	"github.com/Pantani/chainpq/signature"
)

// ErrNilMultisig indicates a nil *multisig.PubKey passed to the adapter.
var ErrNilMultisig = errors.New("chainpq/adapters/near: nil multisig public key")

// multisigAccountDomain separates the prototype multisig-account hash from any
// real NEAR domain, so MultisigAccountIDHash output never collides with a
// genuine account-id hash or key derivation.
var multisigAccountDomain = []byte("chainpq/near/multisig")

// NewMultisig builds an ML-DSA-65 k-of-n multisig public key for the NEAR
// prototype from member FIPS-encoded public keys, using the chainpq core
// multisig primitive. Every member is ML-DSA-65 (the only scheme this adapter
// bridges). It returns the core primitive's validation errors
// (multisig.ErrNoMembers, ErrInvalidThreshold, ErrDuplicateMember,
// ErrInvalidMember) — member order is preserved and fixes the account-id hash.
func NewMultisig(threshold int, memberPubKeys [][]byte) (*multisig.PubKey, error) {
	members := make([]multisig.Member, len(memberPubKeys))
	for i, pub := range memberPubKeys {
		members[i] = multisig.Member{Scheme: derivation.MLDSA65, PublicKey: pub}
	}
	return multisig.New(threshold, members)
}

// SignOperationMember produces one member's contribution to a NEAR multisig: it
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

// VerifyOperationMultisig simulates the check a WASM verifier contract would
// perform for a k-of-n multisig: it recomputes Digest(op) and verifies that sig
// meets mpk's threshold of valid member signatures over it, under
// OperationContext. It returns ErrNilMultisig for a nil key,
// multisig.ErrThresholdNotMet when too few members signed, and a wrapped
// chainpq.ErrVerification when a member signature fails. Verification happens
// ENTIRELY IN GO.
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

// MultisigAccountIDHash derives the 32-byte PROTOTYPE account-id hash as
// SHA-256(domain || mpk.Bytes()), where the domain tag marks it as a chainpq
// prototype, not a real NEAR account id or access key. It is deterministic and
// order-sensitive (the member order baked into mpk.Bytes changes it). It returns
// ErrNilMultisig for a nil key.
func MultisigAccountIDHash(mpk *multisig.PubKey) ([hashSize]byte, error) {
	var out [hashSize]byte
	if mpk == nil {
		return out, ErrNilMultisig
	}
	copy(out[:], sha256sum(multisigAccountDomain, mpk.Bytes()))
	return out, nil
}

// EstimateMultisigActionBytes returns the raw byte count a k-of-n ML-DSA-65
// multisig adds to a NEAR transaction: every member's public key carried in the
// multisig descriptor (members × PubKeySize) plus one signature per signer
// (signers × SignatureSize). For a 2-of-3 multisig that is 3×1952 + 2×3309 =
// 12474 bytes — a vivid illustration of the no-aggregation cost. It is a size
// illustration, NOT a gas estimate, and negative inputs are treated as zero.
func EstimateMultisigActionBytes(members, signers int) int {
	return clampNonNegative(members)*PubKeySize + clampNonNegative(signers)*SignatureSize
}

// MultisigFitsInMaxTxnSize reports whether a members/signers multisig fits within
// maxTxnBytes. Unlike a chain with a pinned limit, NEAR's max_transaction_size is
// a runtime-config value (on the order of ~1.5 MiB in recent protocol versions)
// that a caller reads from the chain, so it is passed in rather than hard-coded
// here. It is a necessary, not sufficient, feasibility check; negative inputs are
// treated as zero.
func MultisigFitsInMaxTxnSize(members, signers, maxTxnBytes int) bool {
	return EstimateMultisigActionBytes(members, signers) <= clampNonNegative(maxTxnBytes)
}
