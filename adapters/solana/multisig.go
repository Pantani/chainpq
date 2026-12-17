package solana

// Multisig layers the chain-agnostic chainpq k-of-n primitive
// (github.com/Pantani/chainpq/multisig) onto the Solana verifier-program
// prototype: several ML-DSA-65 members jointly authorize one Operation, and a
// threshold of their signatures over the operation's digest is checked ENTIRELY
// IN GO, simulating what an on-chain verifier program would check. Everything
// the package doc says about the single-key adapter applies here too — there is
// no native on-chain ML-DSA verification on Solana, and this proves nothing
// about a live cluster.
//
// # No aggregation, and why multisig cannot ride in one transaction
//
// ML-DSA has no signature aggregation, so a k-of-n multisig carries k full
// 3309-byte signatures plus every member's 1952-byte public key in the multisig
// descriptor. On Solana this collides with the hard ~1232-byte packet limit
// (MaxTransactionBytes): even a 1-of-1 multisig is 1952 + 3309 = 5261 bytes,
// already ~4× a single transaction, so MultisigFitsInSingleTransaction is false
// for every real member/signer count. A real design must stage the artifacts
// into on-chain buffer accounts across several transactions before a verifier
// program could read them; MinTransactionsForMultisig reports how many packets
// that staging would take. These helpers illustrate the constraint; they are
// NOT a compute-unit estimate.
//
// # Authority
//
// MultisigAuthority derives a 32-byte PROTOTYPE authority identifier from the
// multisig descriptor with SHA-256 (the hash Solana exposes to programs via the
// sol_sha256 syscall) under a chainpq-specific domain prefix. It is the opaque
// authority a prototype verifier program would act on behalf of, in the same
// form as Operation.Signer. It is deliberately NOT a real Solana account, PDA,
// or ed25519 key, so it can never be mistaken for an address a Solana wallet
// would produce.

import (
	"errors"

	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/multisig"
	"github.com/Pantani/chainpq/signature"
)

// ErrNilMultisig indicates a nil *multisig.PubKey passed to the adapter.
var ErrNilMultisig = errors.New("chainpq/adapters/solana: nil multisig public key")

// multisigAuthorityDomain separates the prototype multisig-authority hash from
// any real Solana domain, so MultisigAuthority output never collides with a
// genuine account or key derivation.
var multisigAuthorityDomain = []byte("chainpq/solana/multisig")

// NewMultisig builds an ML-DSA-65 k-of-n multisig public key for the Solana
// prototype from member FIPS-encoded public keys, using the chainpq core
// multisig primitive. Every member is ML-DSA-65 (the only scheme this adapter
// bridges). It returns the core primitive's validation errors
// (multisig.ErrNoMembers, ErrInvalidThreshold, ErrDuplicateMember,
// ErrInvalidMember) — member order is preserved and fixes the authority id.
func NewMultisig(threshold int, memberPubKeys [][]byte) (*multisig.PubKey, error) {
	members := make([]multisig.Member, len(memberPubKeys))
	for i, pub := range memberPubKeys {
		members[i] = multisig.Member{Scheme: derivation.MLDSA65, PublicKey: pub}
	}
	return multisig.New(threshold, members)
}

// SignOperationMember produces one member's contribution to a Solana multisig:
// it signs Digest(op) with key under OperationContext (via SignOperation) and returns the member's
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

// VerifyOperationMultisig simulates the check an on-chain verifier program would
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

// MultisigAuthority derives the 32-byte PROTOTYPE authority id as
// SHA-256(domain || mpk.Bytes()), where the domain tag marks it as a chainpq
// prototype, not a real Solana account, PDA, or ed25519 key. It is deterministic
// and order-sensitive (the member order baked into mpk.Bytes changes it). It
// returns ErrNilMultisig for a nil key.
func MultisigAuthority(mpk *multisig.PubKey) ([pubkeySize]byte, error) {
	var out [pubkeySize]byte
	if mpk == nil {
		return out, ErrNilMultisig
	}
	copy(out[:], sha256sum(multisigAuthorityDomain, mpk.Bytes()))
	return out, nil
}

// EstimateMultisigInstructionBytes returns the raw byte count a k-of-n ML-DSA-65
// multisig adds as Solana instruction data: every member's public key carried in
// the multisig descriptor (members × PubKeySize) plus one signature per signer
// (signers × SignatureSize). For a 2-of-3 multisig that is 3×1952 + 2×3309 =
// 12474 bytes. It is a size illustration, NOT a compute-unit estimate, and
// negative inputs are treated as zero.
func EstimateMultisigInstructionBytes(members, signers int) int {
	return clampNonNegative(members)*PubKeySize + clampNonNegative(signers)*SignatureSize
}

// MultisigFitsInSingleTransaction reports whether a members/signers multisig's
// public keys and signatures could be carried together in one Solana transaction
// (total at most MaxTransactionBytes). It is false for every real member/signer
// count: even a 1-of-1 is 5261 bytes against the ~1232-byte packet limit. A zero
// count trivially "fits" (nothing to carry). It is an upper-bound feasibility
// check; negative inputs are treated as zero.
func MultisigFitsInSingleTransaction(members, signers int) bool {
	return EstimateMultisigInstructionBytes(members, signers) <= MaxTransactionBytes
}

// MinTransactionsForMultisig reports the minimum number of ~1232-byte Solana
// packets the multisig's artifacts must be staged across (ceil of the byte total
// over MaxTransactionBytes), making the no-aggregation staging cost concrete: a
// 2-of-3 multisig's 12474 bytes need 11 transactions. It counts only the
// pubkey/signature payload, not transaction framing, so it is a lower bound on
// the real staging cost. Zero bytes need zero transactions; negative inputs are
// treated as zero.
func MinTransactionsForMultisig(members, signers int) int {
	n := EstimateMultisigInstructionBytes(members, signers)
	if n == 0 {
		return 0
	}
	return (n + MaxTransactionBytes - 1) / MaxTransactionBytes
}
