package sui

// Native-format upgraded multisig (N3). This file emits Sui's REAL upgraded
// multisig artifacts (signature-scheme flag 0x03), in which ML-DSA-65 is a
// first-class member scheme on mainnet since protocol 145. It is distinct from
// the illustrative prototype in multisig.go (which hashes the chain-agnostic
// chainpq k-of-n descriptor under a chainpq domain tag). As with the rest of the
// adapter, verification happens ENTIRELY IN GO and makes no on-chain claim.
//
// # Byte layout (pinned to MystenLabs/sui mainnet-v1.85.3)
//
// Three distinct small integers identify ML-DSA-65; they are NOT interchangeable:
//
//   - the SignatureScheme flag byte 0x07 — used in the address preimage and the
//     per-member flag||pubkey framing;
//   - the PublicKey BCS enum variant index 0x05 — the ULEB128 tag before a
//     member public key inside a BCS-encoded MultiSigPublicKey;
//   - the CompressedSignature BCS enum variant index 0x05 — the ULEB128 tag
//     before a member signature inside a BCS-encoded MultiSig.
//
// MultiSigPublicKey BCS:
//
//	ULEB128(len pk_map) || for each (pk, weight) in order:
//	    0x05 || pk[1952]            (BCS(PublicKey::MLDSA65), fixed array, no len prefix)
//	    || weight(u8)
//	|| threshold(u16, little-endian)
//
// MultiSig BCS (sigs ordered by ascending member index):
//
//	ULEB128(len sigs) || for each sig: 0x05 || sig[3309]
//	|| bitmap(u16, little-endian)
//	|| BCS(MultiSigPublicKey)
//
// On-wire upgraded-multisig signature = 0x03 || BCS(MultiSig) (the MultiSig flag
// byte concatenated with the BCS bytes; there is NO GenericSignature enum tag).
//
// Multisig address = Blake2b-256(
//	0x03 || threshold(u16 LE) || for each (pk, weight): 0x07 || pk[1952] || weight(u8) ).
//
// # Secret handling
//
// Member public keys, signatures, weights, the threshold, the bitmap, the
// descriptor, the envelope, and the address are all PUBLIC. No secret material
// is handled, no error carries secret bytes, and this file never logs.

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"

	"golang.org/x/crypto/blake2b"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/multisig"
	"github.com/Pantani/chainpq/signature"
)

// ErrTooManyMembers indicates more than MaxMultisigMembers members were passed
// to NewMultisigPublicKey; Sui's upgraded multisig bitmap is a u16 capped at ten
// positions.
var ErrTooManyMembers = errors.New("chainpq/adapters/sui: too many multisig members")

const (
	// MaxMultisigMembers is Sui's MAX_SIGNER_IN_MULTISIG: a multisig public key
	// may have at most ten members, so the position bitmap fits in a u16.
	MaxMultisigMembers = 10

	// MultisigSchemeFlag is Sui's signature-scheme flag byte for the upgraded
	// multisig (0x03), the first byte of both the address preimage and the
	// on-wire signature.
	MultisigSchemeFlag = 0x03

	// pkEnumTagMLDSA65 is the BCS enum variant index of PublicKey::MLDSA65.
	pkEnumTagMLDSA65 = 0x05
	// sigEnumTagMLDSA65 is the BCS enum variant index of CompressedSignature::MLDSA65.
	sigEnumTagMLDSA65 = 0x05
)

// MultisigMember is one member of a Sui upgraded multisig: an ML-DSA-65 public
// key and its voting weight. Weight must be non-zero.
type MultisigMember struct {
	// PublicKey is the member's 1952-byte FIPS 204 ML-DSA-65 public key.
	PublicKey []byte
	// Weight is the member's voting weight (u8); a signature by this member
	// contributes Weight toward the threshold. It must be non-zero.
	Weight uint8
}

// MultisigPublicKey is a Sui upgraded multisig public key: an ordered list of
// weighted ML-DSA-65 members and a u16 threshold. Member order is significant —
// it fixes the bitmap positions and the address. Build one with
// NewMultisigPublicKey.
type MultisigPublicKey struct {
	members   []MultisigMember
	threshold uint16
}

// NewMultisigPublicKey validates and builds a Sui upgraded multisig public key.
// It requires 1..MaxMultisigMembers members, each a distinct 1952-byte ML-DSA-65
// key with a non-zero weight, and a threshold in 1..sum(weights). It returns a
// wrapped multisig.ErrNoMembers, ErrTooManyMembers, multisig.ErrInvalidMember,
// multisig.ErrDuplicateMember, or multisig.ErrInvalidThreshold.
func NewMultisigPublicKey(threshold uint16, members []MultisigMember) (*MultisigPublicKey, error) {
	if len(members) == 0 {
		return nil, multisig.ErrNoMembers
	}
	if len(members) > MaxMultisigMembers {
		return nil, fmt.Errorf("%w: %d members, max %d", ErrTooManyMembers, len(members), MaxMultisigMembers)
	}
	total, err := validateMembers(members)
	if err != nil {
		return nil, err
	}
	if err := validateThreshold(threshold, total); err != nil {
		return nil, err
	}
	return &MultisigPublicKey{members: cloneMembers(members), threshold: threshold}, nil
}

// validateThreshold rejects a zero threshold or one exceeding the summed weight.
func validateThreshold(threshold uint16, total uint32) error {
	if threshold == 0 || uint32(threshold) > total {
		return fmt.Errorf("%w: threshold %d, sum of weights %d", multisig.ErrInvalidThreshold, threshold, total)
	}
	return nil
}

// cloneMembers deep-copies the member list so a caller cannot mutate the stored
// public keys after construction.
func cloneMembers(members []MultisigMember) []MultisigMember {
	cp := make([]MultisigMember, len(members))
	for i, m := range members {
		cp[i] = MultisigMember{PublicKey: append([]byte(nil), m.PublicKey...), Weight: m.Weight}
	}
	return cp
}

// validateMembers checks each member's key length, non-zero weight, and
// uniqueness, returning the summed weight. Duplicate detection is by public-key
// bytes.
func validateMembers(members []MultisigMember) (uint32, error) {
	var total uint32
	seen := make(map[string]struct{}, len(members))
	for i, m := range members {
		if len(m.PublicKey) != PubKeySize {
			return 0, fmt.Errorf("%w: member %d public key is %d bytes, want %d", multisig.ErrInvalidMember, i, len(m.PublicKey), PubKeySize)
		}
		if m.Weight == 0 {
			return 0, fmt.Errorf("%w: member %d has zero weight", multisig.ErrInvalidMember, i)
		}
		key := string(m.PublicKey)
		if _, dup := seen[key]; dup {
			return 0, fmt.Errorf("%w: member %d", multisig.ErrDuplicateMember, i)
		}
		seen[key] = struct{}{}
		total += uint32(m.Weight)
	}
	return total, nil
}

// Threshold returns the multisig's u16 threshold.
func (m *MultisigPublicKey) Threshold() uint16 { return m.threshold }

// Len returns the number of members.
func (m *MultisigPublicKey) Len() int { return len(m.members) }

// Bytes returns the canonical BCS encoding of the Sui MultiSigPublicKey:
// ULEB128(len) || per member (0x05 || pubkey || weight) || threshold(u16 LE).
// The encoding is deterministic and order-sensitive.
func (m *MultisigPublicKey) Bytes() []byte {
	buf := make([]byte, 0, 2+len(m.members)*(1+PubKeySize+1)+2)
	buf = appendULEB128(buf, uint64(len(m.members)))
	for _, mem := range m.members {
		buf = append(buf, pkEnumTagMLDSA65)
		buf = append(buf, mem.PublicKey...)
		buf = append(buf, mem.Weight)
	}
	return binary.LittleEndian.AppendUint16(buf, m.threshold)
}

// Address returns the 32-byte Sui upgraded-multisig address:
// Blake2b-256(0x03 || threshold(u16 LE) || per member (0x07 || pubkey || weight)).
// Note the per-member leading byte is the scheme flag 0x07, not the BCS enum tag.
func (m *MultisigPublicKey) Address() ([addressSize]byte, error) {
	if m == nil {
		return [addressSize]byte{}, ErrNilMultisig
	}
	buf := make([]byte, 0, 1+2+len(m.members)*(1+PubKeySize+1))
	buf = append(buf, MultisigSchemeFlag)
	buf = binary.LittleEndian.AppendUint16(buf, m.threshold)
	for _, mem := range m.members {
		buf = append(buf, SchemeFlagMLDSA65)
		buf = append(buf, mem.PublicKey...)
		buf = append(buf, mem.Weight)
	}
	return blake2b.Sum256(buf), nil
}

// AddressHex returns the "0x"-prefixed lowercase-hex upgraded-multisig address.
func (m *MultisigPublicKey) AddressHex() (string, error) {
	a, err := m.Address()
	if err != nil {
		return "", err
	}
	return "0x" + hex.EncodeToString(a[:]), nil
}

// SignTransactionMember produces one member's contribution to a Sui upgraded
// multisig: it signs TransactionDigest(txDataBCS) with key (empty FIPS 204
// context, hedged signing) and returns the member's public key paired with the
// raw signature. It returns ErrNilKey for a nil key and a wrapped
// chainpq.ErrUnsupportedScheme if key is not ML-DSA-65.
func SignTransactionMember(key *signature.Key, txDataBCS []byte) (multisig.PartialSignature, error) {
	if key == nil {
		return multisig.PartialSignature{}, ErrNilKey
	}
	if key.Scheme() != derivation.MLDSA65 {
		return multisig.PartialSignature{}, fmt.Errorf("%w: adapter requires ML-DSA-65, got %s", chainpq.ErrUnsupportedScheme, key.Scheme())
	}
	digest := TransactionDigest(txDataBCS)
	sig, err := key.Sign(digest[:], nil)
	if err != nil {
		return multisig.PartialSignature{}, fmt.Errorf("chainpq/adapters/sui: sign multisig member: %w", err)
	}
	return multisig.PartialSignature{PublicKey: key.PublicKey(), Signature: sig}, nil
}

// AssembleSignature packs member contributions into the on-wire Sui upgraded
// multisig signature, 0x03 || BCS(MultiSig). Each part's public key must match a
// member (by bytes); signatures are ordered by ascending member index and the
// bitmap records which members signed. It validates lengths and membership but
// does NOT verify the signatures (use VerifyTransaction). It returns a wrapped
// multisig.ErrUnknownMember, ErrDuplicateMember, or ErrInvalidSignature.
func (m *MultisigPublicKey) AssembleSignature(parts []multisig.PartialSignature) ([]byte, error) {
	if m == nil {
		return nil, ErrNilMultisig
	}
	ordered, bitmap, err := m.orderParts(parts)
	if err != nil {
		return nil, err
	}
	inner := make([]byte, 0, 2+len(ordered)*(1+SignatureSize)+2+len(m.members)*(1+PubKeySize+1)+2)
	inner = appendULEB128(inner, uint64(len(ordered)))
	for _, sig := range ordered {
		inner = append(inner, sigEnumTagMLDSA65)
		inner = append(inner, sig...)
	}
	inner = binary.LittleEndian.AppendUint16(inner, bitmap)
	inner = append(inner, m.Bytes()...)
	return append([]byte{MultisigSchemeFlag}, inner...), nil
}

// orderParts validates parts against the member set and returns their signatures
// ordered by ascending member index plus the position bitmap. Each part must
// name a distinct member and carry a SignatureSize signature.
func (m *MultisigPublicKey) orderParts(parts []multisig.PartialSignature) ([][]byte, uint16, error) {
	ordered := make([][]byte, len(m.members))
	var bitmap uint16
	for _, p := range parts {
		idx := m.indexOf(p.PublicKey)
		if idx < 0 {
			return nil, 0, fmt.Errorf("%w: public key not a member", multisig.ErrUnknownMember)
		}
		if ordered[idx] != nil {
			return nil, 0, fmt.Errorf("%w: member %d signed twice", multisig.ErrDuplicateMember, idx)
		}
		if len(p.Signature) != SignatureSize {
			return nil, 0, fmt.Errorf("%w: member %d signature is %d bytes, want %d", multisig.ErrInvalidSignature, idx, len(p.Signature), SignatureSize)
		}
		ordered[idx] = p.Signature
		bitmap |= 1 << uint(idx)
	}
	return compact(ordered), bitmap, nil
}

// indexOf returns the member index whose public key equals pub, or -1.
func (m *MultisigPublicKey) indexOf(pub []byte) int {
	for i, mem := range m.members {
		if bytes.Equal(mem.PublicKey, pub) {
			return i
		}
	}
	return -1
}

// compact drops the nil slots from an index-aligned signature list, preserving
// ascending order.
func compact(ordered [][]byte) [][]byte {
	out := make([][]byte, 0, len(ordered))
	for _, s := range ordered {
		if s != nil {
			out = append(out, s)
		}
	}
	return out
}

// VerifyTransaction simulates the check a Sui verifier performs on an upgraded
// multisig signature: it parses 0x03 || BCS(MultiSig), confirms the embedded
// MultiSigPublicKey matches m, recomputes the digest over txDataBCS, verifies
// each member signature under its public key, and accepts when the summed weight
// of valid signatures reaches the threshold. It returns a wrapped
// multisig.ErrMalformed for a malformed envelope, chainpq.ErrVerification when a
// member signature fails, and multisig.ErrThresholdNotMet when too little weight
// signed. Verification happens ENTIRELY IN GO.
func (m *MultisigPublicKey) VerifyTransaction(txDataBCS, multisigSig []byte) error {
	if m == nil {
		return ErrNilMultisig
	}
	sigs, indices, err := m.parseAndIndex(multisigSig)
	if err != nil {
		return err
	}
	weight, err := m.sumVerifiedWeight(TransactionDigest(txDataBCS), indices, sigs)
	if err != nil {
		return err
	}
	if weight < uint32(m.threshold) {
		return fmt.Errorf("%w: weight %d < threshold %d", multisig.ErrThresholdNotMet, weight, m.threshold)
	}
	return nil
}

// parseAndIndex parses the multisig envelope and resolves the bitmap to member
// indices, checking that the signature count matches the number of set bitmap
// positions. It returns a wrapped multisig.ErrMalformed on any mismatch.
func (m *MultisigPublicKey) parseAndIndex(multisigSig []byte) (sigs [][]byte, indices []int, err error) {
	sigs, bitmap, err := m.parseSignature(multisigSig)
	if err != nil {
		return nil, nil, err
	}
	indices, err = bitmapIndices(bitmap, len(m.members))
	if err != nil {
		return nil, nil, err
	}
	if len(indices) != len(sigs) {
		return nil, nil, fmt.Errorf("%w: %d signatures for %d bitmap positions", multisig.ErrMalformed, len(sigs), len(indices))
	}
	return sigs, indices, nil
}

// sumVerifiedWeight verifies each member signature over digest, in bitmap order,
// and returns the summed weight of the signing members. It returns a wrapped
// chainpq.ErrVerification on the first signature that does not verify.
func (m *MultisigPublicKey) sumVerifiedWeight(digest [addressSize]byte, indices []int, sigs [][]byte) (uint32, error) {
	var weight uint32
	for i, idx := range indices {
		mem := m.members[idx]
		if err := signature.Verify(derivation.MLDSA65, mem.PublicKey, digest[:], sigs[i], nil); err != nil {
			return 0, fmt.Errorf("member %d: %w", idx, err)
		}
		weight += uint32(mem.Weight)
	}
	return weight, nil
}

// parseSignature splits 0x03 || BCS(MultiSig) into the member signatures and the
// bitmap, confirming the leading flag and that the embedded MultiSigPublicKey
// bytes equal m.Bytes(). It returns a wrapped multisig.ErrMalformed on any
// structural mismatch.
func (m *MultisigPublicKey) parseSignature(sig []byte) ([][]byte, uint16, error) {
	if len(sig) == 0 || sig[0] != MultisigSchemeFlag {
		return nil, 0, fmt.Errorf("%w: missing or wrong multisig flag byte", multisig.ErrMalformed)
	}
	r := &reader{buf: sig[1:]}
	sigs, bitmap, err := r.multiSigBody()
	if err != nil {
		return nil, 0, err
	}
	if !bytes.Equal(r.rest(), m.Bytes()) {
		return nil, 0, fmt.Errorf("%w: embedded multisig public key does not match", multisig.ErrMalformed)
	}
	return sigs, bitmap, nil
}

// multiSigBody reads the sigs vector and the bitmap of a BCS MultiSig, leaving
// the cursor at the embedded MultiSigPublicKey. The signature count is bounded
// to MaxMultisigMembers.
func (r *reader) multiSigBody() ([][]byte, uint16, error) {
	count, err := r.uleb128()
	if err != nil {
		return nil, 0, err
	}
	if count == 0 || count > MaxMultisigMembers {
		return nil, 0, fmt.Errorf("%w: signature count %d out of range", multisig.ErrMalformed, count)
	}
	sigs, err := r.signatures(int(count))
	if err != nil {
		return nil, 0, err
	}
	bitmap, err := r.u16()
	if err != nil {
		return nil, 0, err
	}
	return sigs, bitmap, nil
}

// bitmapIndices returns the set bit positions of bitmap in ascending order,
// rejecting any position at or beyond n (the member count).
func bitmapIndices(bitmap uint16, n int) ([]int, error) {
	out := make([]int, 0, n)
	for i := 0; i < 16; i++ {
		if bitmap&(1<<uint(i)) == 0 {
			continue
		}
		if i >= n {
			return nil, fmt.Errorf("%w: bitmap position %d beyond %d members", multisig.ErrMalformed, i, n)
		}
		out = append(out, i)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: empty bitmap", multisig.ErrMalformed)
	}
	return out, nil
}

// appendULEB128 appends v to buf as unsigned LEB128.
func appendULEB128(buf []byte, v uint64) []byte {
	for v >= 0x80 {
		buf = append(buf, byte(v)|0x80)
		v >>= 7
	}
	return append(buf, byte(v))
}

// reader is a minimal cursor over multisig signature bytes with bounds checks.
type reader struct {
	buf []byte
	pos int
}

// uleb128 reads a canonical unsigned LEB128 value, bounded to a u16's worth of
// bytes. BCS requires the minimal-length encoding, so a multi-byte value that
// ends in a zero group (e.g. 0x81 0x00, which would otherwise decode to 1) is
// rejected — Sui rejects it, and accepting it would let two byte forms map to
// the same signature.
func (r *reader) uleb128() (uint64, error) {
	var v uint64
	for shift := uint(0); shift < 21; shift += 7 {
		if r.pos >= len(r.buf) {
			return 0, fmt.Errorf("%w: truncated uleb128", multisig.ErrMalformed)
		}
		b := r.buf[r.pos]
		r.pos++
		if b >= 0x80 {
			v |= uint64(b&0x7f) << shift
			continue
		}
		if err := canonicalTerminal(b, shift); err != nil {
			return 0, err
		}
		return v | uint64(b)<<shift, nil
	}
	return 0, fmt.Errorf("%w: oversized uleb128", multisig.ErrMalformed)
}

// canonicalTerminal rejects a terminal ULEB128 group that encodes a redundant
// zero after a continuation byte (shift > 0), which BCS forbids.
func canonicalTerminal(b byte, shift uint) error {
	if shift > 0 && b == 0 {
		return fmt.Errorf("%w: non-canonical uleb128", multisig.ErrMalformed)
	}
	return nil
}

// signatures reads count fixed-length CompressedSignature::MLDSA65 entries
// (0x05 tag || SignatureSize bytes).
func (r *reader) signatures(count int) ([][]byte, error) {
	out := make([][]byte, 0, count)
	for i := 0; i < count; i++ {
		if r.pos >= len(r.buf) || r.buf[r.pos] != sigEnumTagMLDSA65 {
			return nil, fmt.Errorf("%w: signature %d missing enum tag", multisig.ErrMalformed, i)
		}
		r.pos++
		if r.pos+SignatureSize > len(r.buf) {
			return nil, fmt.Errorf("%w: signature %d truncated", multisig.ErrMalformed, i)
		}
		// Copy, so a parsed member signature does not alias the caller's
		// envelope buffer (A9).
		out = append(out, bytes.Clone(r.buf[r.pos:r.pos+SignatureSize]))
		r.pos += SignatureSize
	}
	return out, nil
}

// u16 reads a little-endian uint16.
func (r *reader) u16() (uint16, error) {
	if r.pos+2 > len(r.buf) {
		return 0, fmt.Errorf("%w: truncated bitmap", multisig.ErrMalformed)
	}
	v := binary.LittleEndian.Uint16(r.buf[r.pos : r.pos+2])
	r.pos += 2
	return v, nil
}

// rest returns the unread remainder.
func (r *reader) rest() []byte { return r.buf[r.pos:] }
