package cosmos

// Multisig bridges chainpq ML-DSA-65 members to the Cosmos SDK's NATIVE
// threshold multisig (github.com/cosmos/cosmos-sdk/crypto/keys/multisig,
// cosmos.crypto.multisig.LegacyAminoPubKey). The SDK's multisig is generic over
// cryptotypes.PubKey and the pinned v0.55.2 fork already registers
// *mldsa65.PubKey in the amino and proto codecs and accounts for it in the
// ante-handler gas consumer, so no SDK change is needed: this file is pure
// wiring over the SDK's own code.
//
// # No aggregation
//
// ML-DSA (FIPS 204) has no native signature aggregation. A chainpq multisig is
// therefore a k-of-n COLLECTION of independent ML-DSA-65 signatures, exactly as
// the SDK models it: the assembled blob holds one 3309-byte signature per
// signer, so its size grows linearly with the number of signers.
//
// # Signing context and message
//
// Every member signs the SAME msg with the empty FIPS 204 context (the chainpq
// default and what the SDK's mldsa65.PubKey.VerifySignature uses), so a member
// signature produced by SignFromSeed or chainpq's signature.Key.Sign(msg, nil)
// verifies here. msg is treated as the already-computed sign bytes; the sign
// mode tag on each part is an SDK routing detail (see multisigSignMode).
//
// # Multisig address
//
// A multisig account address uses the same truncated-SHA256 hash family as the
// single-key path but a different preimage. The SDK derives it as
// LegacyAminoPubKey.Address() = AddressHash(m.Bytes()) = SHA256(amino-bytes)[:20]
// (CometBFT tmhash.SumTruncated), computed here via the SDK's own code. There is
// no RIPEMD160 step: the single-key path hashes the raw ML-DSA-65 pubkey, while
// the multisig path hashes m.Bytes() (the legacy-amino encoding of the
// LegacyAminoPubKey: threshold + ordered members). So it depends on the member
// set AND their order, and NewMultisigPubKey preserves the caller's order.

import (
	"errors"
	"fmt"

	kmultisig "github.com/cosmos/cosmos-sdk/crypto/keys/multisig"
	cryptotypes "github.com/cosmos/cosmos-sdk/crypto/types"
	multisigtypes "github.com/cosmos/cosmos-sdk/crypto/types/multisig"
	sdktypes "github.com/cosmos/cosmos-sdk/types"
	"github.com/cosmos/cosmos-sdk/types/tx/signing"
)

// multisigSignMode is the sign-mode tag attached to every member signature.
// VerifyMultisignature routes each member through getSignBytes(mode); this
// adapter signs raw msg bytes, so the mode is a fixed, non-semantic tag and the
// getSignBytes closure returns msg for it. SIGN_MODE_DIRECT is used only as a
// stable, valid enum value, not as a claim that msg is a SignDoc.
const multisigSignMode = signing.SignMode_SIGN_MODE_DIRECT

var (
	// ErrNoMembers indicates an empty member set passed to NewMultisigPubKey.
	ErrNoMembers = errors.New("chainpq/adapters/cosmos: multisig needs at least one member")

	// ErrInvalidThreshold indicates a threshold outside the inclusive range
	// [1, len(members)].
	ErrInvalidThreshold = errors.New("chainpq/adapters/cosmos: invalid multisig threshold")

	// ErrDuplicateMember indicates the same member public key appears more than
	// once in a multisig member set.
	ErrDuplicateMember = errors.New("chainpq/adapters/cosmos: duplicate multisig member")

	// ErrNilMultisigPubKey indicates a nil *LegacyAminoPubKey passed to the
	// adapter.
	ErrNilMultisigPubKey = errors.New("chainpq/adapters/cosmos: nil multisig public key")

	// ErrUnknownMember indicates a signature was offered for a public key that
	// is not a member of the multisig.
	ErrUnknownMember = errors.New("chainpq/adapters/cosmos: signature from non-member public key")

	// ErrInvalidSignatureLength indicates a signature whose length is not
	// SignatureSize.
	ErrInvalidSignatureLength = errors.New("chainpq/adapters/cosmos: invalid ml-dsa-65 signature length")

	// ErrMultisigVerification indicates the assembled k-of-n signature did not
	// verify (too few signers, a bad member signature, or a malformed blob). It
	// wraps the SDK verdict; the error never carries secret material.
	ErrMultisigVerification = errors.New("chainpq/adapters/cosmos: multisig verification failed")
)

// MultisigSignature pairs a member's chainpq FIPS-encoded ML-DSA-65 public key
// (1952 bytes) with that member's 3309-byte signature over the shared message.
// It names the signer by public key rather than by index so callers never have
// to track the multisig's internal ordering.
type MultisigSignature struct {
	// PubKey is the member's FIPS-encoded ML-DSA-65 public key (PubKeySize).
	PubKey []byte
	// Signature is that member's ML-DSA-65 signature over the message
	// (SignatureSize).
	Signature []byte
}

// NewMultisigPubKey builds a Cosmos SDK threshold multisig public key
// (*multisig.LegacyAminoPubKey) from an ordered set of chainpq FIPS-encoded
// ML-DSA-65 member public keys and a k-of-n threshold.
//
// memberPubs must be non-empty, each PubKeySize bytes, and distinct; threshold
// must be in the inclusive range [1, len(memberPubs)]. The member order is
// preserved because it (together with the member set) determines the multisig
// address. It returns ErrNoMembers, ErrInvalidThreshold, ErrDuplicateMember, or
// a wrapped ErrInvalidPubKey on bad input; these checks mean the SDK
// constructor, which panics on threshold/length violations, is only ever called
// with valid arguments.
func NewMultisigPubKey(threshold int, memberPubs [][]byte) (*kmultisig.LegacyAminoPubKey, error) {
	if len(memberPubs) == 0 {
		return nil, ErrNoMembers
	}
	if threshold < 1 || threshold > len(memberPubs) {
		return nil, fmt.Errorf("%w: want 1..%d, got %d", ErrInvalidThreshold, len(memberPubs), threshold)
	}
	keys, err := convertMembers(memberPubs)
	if err != nil {
		return nil, err
	}
	return kmultisig.NewLegacyAminoPubKey(threshold, keys), nil
}

// convertMembers validates and converts an ordered set of chainpq FIPS-encoded
// ML-DSA-65 public keys into the SDK's cryptotypes.PubKey slice, rejecting
// duplicates (by key value) and wrong-length keys. A map keyed by the key bytes
// detects duplicates in one pass.
func convertMembers(memberPubs [][]byte) ([]cryptotypes.PubKey, error) {
	keys := make([]cryptotypes.PubKey, len(memberPubs))
	seen := make(map[string]int, len(memberPubs))
	for i, pub := range memberPubs {
		if j, dup := seen[string(pub)]; dup {
			return nil, fmt.Errorf("%w: members %d and %d are identical", ErrDuplicateMember, j, i)
		}
		pk, err := ToCosmosPubKey(pub)
		if err != nil {
			return nil, fmt.Errorf("member %d: %w", i, err)
		}
		seen[string(pub)] = i
		keys[i] = pk
	}
	return keys, nil
}

// MultisigAccountAddress returns the 20-byte Cosmos account address of a
// threshold multisig, computed by the SDK's own LegacyAminoPubKey.Address()
// (AddressHash over the legacy-amino encoding = SHA256(amino-bytes)[:20], the
// same truncated-SHA256 family as the single-key path but over a different
// preimage). The returned slice is a fresh copy. It returns ErrNilMultisigPubKey
// if mpk is nil.
func MultisigAccountAddress(mpk *kmultisig.LegacyAminoPubKey) ([]byte, error) {
	if mpk == nil {
		return nil, ErrNilMultisigPubKey
	}
	addr := mpk.Address()
	out := make([]byte, len(addr))
	copy(out, addr)
	return out, nil
}

// MultisigBech32Address derives the multisig account address and encodes it in
// bech32 under the human-readable prefix hrp (e.g. "cosmos" yields
// "cosmos1..."), using the SDK's own types.Bech32ifyAddressBytes codec. It
// returns ErrNilMultisigPubKey for a nil key and ErrEmptyHRP for an empty
// prefix.
func MultisigBech32Address(mpk *kmultisig.LegacyAminoPubKey, hrp string) (string, error) {
	if hrp == "" {
		return "", ErrEmptyHRP
	}
	addr, err := MultisigAccountAddress(mpk)
	if err != nil {
		return "", err
	}
	s, err := sdktypes.Bech32ifyAddressBytes(hrp, addr)
	if err != nil {
		return "", fmt.Errorf("chainpq/adapters/cosmos: bech32 encode: %w", err)
	}
	return s, nil
}

// AssembleMultisig gathers member signatures into the SDK's MultiSignatureData
// (a compact bit array of which members signed, plus their signatures in member
// order), ready for VerifyMultisig or for inclusion in a transaction. Each part
// must name a member of mpk by its public key and carry a SignatureSize-byte
// signature; parts may be given in any order and need not be complete (fewer
// than threshold parts assemble fine but will fail verification). Signature
// bytes are copied so the result does not alias the caller's slices.
//
// It returns ErrNilMultisigPubKey, a wrapped ErrInvalidPubKey or
// ErrInvalidSignatureLength for a malformed part, ErrDuplicateMember if two
// parts name the same member, and ErrUnknownMember if a part names a public key
// that is not in the multisig.
func AssembleMultisig(mpk *kmultisig.LegacyAminoPubKey, parts []MultisigSignature) (*signing.MultiSignatureData, error) {
	if mpk == nil {
		return nil, ErrNilMultisigPubKey
	}
	keys := mpk.GetPubKeys()
	md := multisigtypes.NewMultisig(len(keys))
	seen := make([]bool, len(keys))
	for i, part := range parts {
		if err := addMultisigPart(md, keys, seen, i, part); err != nil {
			return nil, err
		}
	}
	return md, nil
}

// addMultisigPart validates one member part and inserts it into md at the
// member's slot. seen tracks which member slots are already filled so a part
// that names the same member twice is rejected. It returns the assembly
// sentinels documented on AssembleMultisig.
func addMultisigPart(md *signing.MultiSignatureData, keys []cryptotypes.PubKey, seen []bool, i int, part MultisigSignature) error {
	pk, err := ToCosmosPubKey(part.PubKey)
	if err != nil {
		return fmt.Errorf("part %d: %w", i, err)
	}
	if len(part.Signature) != SignatureSize {
		return fmt.Errorf("%w: part %d: want %d bytes, got %d", ErrInvalidSignatureLength, i, SignatureSize, len(part.Signature))
	}
	idx := memberIndex(pk, keys)
	if idx == -1 {
		return fmt.Errorf("%w: part %d", ErrUnknownMember, i)
	}
	if seen[idx] {
		return fmt.Errorf("%w: part %d names member %d twice", ErrDuplicateMember, i, idx)
	}
	seen[idx] = true
	sig := make([]byte, len(part.Signature))
	copy(sig, part.Signature)
	ssd := &signing.SingleSignatureData{SignMode: multisigSignMode, Signature: sig}
	if err := multisigtypes.AddSignatureFromPubKey(md, ssd, pk, keys); err != nil {
		// memberIndex already proved membership, so this cannot be the
		// not-found path; surface anything unexpected without leaking state.
		return fmt.Errorf("%w: part %d: %w", ErrUnknownMember, i, err)
	}
	return nil
}

// VerifyMultisig reports whether sigData satisfies the k-of-n threshold of mpk
// over msg, using the SDK's own LegacyAminoPubKey.VerifyMultisignature. Each set
// member signature is checked with the member's mldsa65.PubKey.VerifySignature
// (empty FIPS 204 context) over msg. It returns nil on success and a wrapped
// ErrMultisigVerification otherwise (too few signers, a bad member signature, a
// bit-array/signature-count mismatch, and so on). The error never carries
// secret material.
//
// It delegates element validation to the SDK and does not itself pre-check the
// signature count or the type/length of each element. The SDK reads only the
// elements at set bit positions, so a sigData with extra or malformed trailing
// elements can still verify when the bit-indexed members verify (this cannot
// forge a result — the threshold still needs valid member signatures — but it
// does accept malformed data). To reject malformed parts up front, verify
// untrusted input through VerifyMultisigParts (or AssembleMultisig), which
// checks each part's length before assembly.
func VerifyMultisig(mpk *kmultisig.LegacyAminoPubKey, msg []byte, sigData *signing.MultiSignatureData) error {
	if mpk == nil {
		return ErrNilMultisigPubKey
	}
	if sigData == nil {
		return fmt.Errorf("%w: nil signature data", ErrMultisigVerification)
	}
	getSignBytes := func(signing.SignMode) ([]byte, error) { return msg, nil }
	if err := mpk.VerifyMultisignature(getSignBytes, sigData); err != nil {
		return fmt.Errorf("%w: %w", ErrMultisigVerification, err)
	}
	return nil
}

// VerifyMultisigParts is the one-shot form of AssembleMultisig followed by
// VerifyMultisig: it assembles the given member signatures and reports whether
// they satisfy the threshold of mpk over msg. It returns the assembly errors of
// AssembleMultisig or a wrapped ErrMultisigVerification.
func VerifyMultisigParts(mpk *kmultisig.LegacyAminoPubKey, msg []byte, parts []MultisigSignature) error {
	md, err := AssembleMultisig(mpk, parts)
	if err != nil {
		return err
	}
	return VerifyMultisig(mpk, msg, md)
}

// memberIndex returns the index of pk in keys, or -1 if absent. It mirrors the
// SDK's unexported getIndex (equality by public-key value) so AssembleMultisig
// can detect non-members and duplicates before delegating to the SDK.
func memberIndex(pk cryptotypes.PubKey, keys []cryptotypes.PubKey) int {
	for i := range keys {
		if pk.Equals(keys[i]) {
			return i
		}
	}
	return -1
}
