package multisig

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"

	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/signature"
)

// encodingVersion is the first byte of every canonical Bytes encoding produced
// by this package. It lets the wire format evolve without silently
// misinterpreting an old blob; Parse rejects any other version.
const encodingVersion = 0x01

// minMemberRecord and minSignerRecord are the smallest byte lengths a single
// member or signer record can occupy in a canonical encoding: a 4-byte scheme
// (or signer index) plus a 4-byte length prefix, with a zero-length key or
// signature. readMembers and readSigners use them to reject a count that cannot
// possibly fit in the remaining bytes before allocating, so a crafted blob with
// a huge count cannot drive an unbounded pre-allocation (memory-amplification
// DoS): without the check a ~9-byte blob declaring count 0xFFFFFFFF would
// request tens of gigabytes before the first short read is detected.
const (
	minMemberRecord = 8
	minSignerRecord = 8
)

var (
	// ErrNoMembers indicates an empty member set passed to New.
	ErrNoMembers = errors.New("chainpq/multisig: at least one member is required")

	// ErrInvalidThreshold indicates a threshold outside the inclusive range
	// [1, len(members)].
	ErrInvalidThreshold = errors.New("chainpq/multisig: invalid threshold")

	// ErrInvalidMember indicates a member whose public key length does not match
	// its scheme.
	ErrInvalidMember = errors.New("chainpq/multisig: invalid member public key")

	// ErrDuplicateMember indicates the same member public key appears more than
	// once in a member set.
	ErrDuplicateMember = errors.New("chainpq/multisig: duplicate member")

	// ErrUnknownMember indicates a partial signature offered for a public key
	// that is not a member of the multisig.
	ErrUnknownMember = errors.New("chainpq/multisig: signature from non-member public key")

	// ErrInvalidSignature indicates a structurally invalid assembled signature:
	// a member signature of the wrong length, or a signer index that is out of
	// range, duplicated, or out of ascending order.
	ErrInvalidSignature = errors.New("chainpq/multisig: invalid multisig signature structure")

	// ErrThresholdNotMet indicates fewer distinct members signed than the
	// threshold requires. It is distinct from chainpq.ErrVerification, which
	// signals a member signature that failed the cryptographic check, so callers
	// can tell "not enough signers" from "a signature was bad".
	ErrThresholdNotMet = errors.New("chainpq/multisig: threshold not met")

	// ErrMalformed indicates a byte slice that is not a valid canonical encoding
	// produced by this package.
	ErrMalformed = errors.New("chainpq/multisig: malformed encoding")
)

// Member is one participant in a multisig: a chainpq signature scheme and the
// FIPS-encoded ML-DSA public key for that scheme.
type Member struct {
	// Scheme is the member's ML-DSA parameter set.
	Scheme derivation.Scheme
	// PublicKey is the FIPS-encoded public key, whose length must match Scheme.
	PublicKey []byte
}

// clone returns a deep copy of the member so stored and returned members never
// alias a caller's slice.
func (m Member) clone() Member {
	pub := make([]byte, len(m.PublicKey))
	copy(pub, m.PublicKey)
	return Member{Scheme: m.Scheme, PublicKey: pub}
}

// PubKey is a k-of-n multisig public key: an ordered, distinct set of members
// and the threshold number of them that must sign. It is immutable after New;
// its member order fixes the canonical Bytes encoding.
type PubKey struct {
	threshold int
	members   []Member
}

// New builds a k-of-n multisig public key from an ordered member set. members
// must be non-empty, each with a public key whose length matches its scheme,
// and distinct by public-key bytes; threshold must be in the inclusive range
// [1, len(members)]. Member order is preserved because it determines the
// canonical encoding and any address derived from it. It returns ErrNoMembers,
// ErrInvalidThreshold, ErrDuplicateMember, ErrInvalidMember, or a wrapped
// chainpq.ErrUnsupportedScheme.
func New(threshold int, members []Member) (*PubKey, error) {
	if len(members) == 0 {
		return nil, ErrNoMembers
	}
	if threshold < 1 || threshold > len(members) {
		return nil, fmt.Errorf("%w: want 1..%d, got %d", ErrInvalidThreshold, len(members), threshold)
	}
	stored, err := validateMembers(members)
	if err != nil {
		return nil, err
	}
	return &PubKey{threshold: threshold, members: stored}, nil
}

// validateMembers checks each member's scheme and public-key length and rejects
// duplicates (by public-key bytes), returning defensive copies in order. It
// returns ErrInvalidMember, ErrDuplicateMember, or a wrapped
// chainpq.ErrUnsupportedScheme.
func validateMembers(members []Member) ([]Member, error) {
	stored := make([]Member, len(members))
	seen := make(map[string]int, len(members))
	for i, m := range members {
		want, _, err := signature.Sizes(m.Scheme)
		if err != nil {
			return nil, fmt.Errorf("member %d: %w", i, err)
		}
		if len(m.PublicKey) != want {
			return nil, fmt.Errorf("%w: member %d: %s wants %d bytes, got %d", ErrInvalidMember, i, m.Scheme, want, len(m.PublicKey))
		}
		if j, dup := seen[string(m.PublicKey)]; dup {
			return nil, fmt.Errorf("%w: members %d and %d are identical", ErrDuplicateMember, j, i)
		}
		seen[string(m.PublicKey)] = i
		stored[i] = m.clone()
	}
	return stored, nil
}

// Threshold reports how many distinct members must sign for a valid multisig.
func (p *PubKey) Threshold() int { return p.threshold }

// Len reports the number of members (the n in k-of-n).
func (p *PubKey) Len() int { return len(p.members) }

// Members returns a deep copy of the ordered member set; mutating it does not
// affect the PubKey.
func (p *PubKey) Members() []Member {
	out := make([]Member, len(p.members))
	for i, m := range p.members {
		out[i] = m.clone()
	}
	return out
}

// memberIndex returns the index of the member whose public key equals pub, or
// -1 if pub is not a member.
func (p *PubKey) memberIndex(pub []byte) int {
	for i := range p.members {
		if bytes.Equal(p.members[i].PublicKey, pub) {
			return i
		}
	}
	return -1
}

// Bytes returns the canonical encoding of the multisig public key: a version
// byte, the threshold and member count, then each member's scheme and
// length-prefixed public key in member order. The encoding is deterministic and
// order-sensitive, so an adapter can hash it into a chain-specific address or
// digest. ParsePubKey is its inverse.
func (p *PubKey) Bytes() []byte {
	var b []byte
	b = append(b, encodingVersion)
	b = appendLen(b, p.threshold)
	b = appendLen(b, len(p.members))
	for _, m := range p.members {
		b = binary.BigEndian.AppendUint32(b, uint32(m.Scheme))
		b = appendLen(b, len(m.PublicKey))
		b = append(b, m.PublicKey...)
	}
	return b
}

// ParsePubKey decodes a canonical encoding produced by PubKey.Bytes back into a
// PubKey, applying the same validation as New (so a decoded key is always
// well-formed). It returns a wrapped ErrMalformed for a truncated or
// ill-structured blob, or the New errors for a decoded but invalid key.
func ParsePubKey(b []byte) (*PubKey, error) {
	r := reader{buf: b}
	if err := r.expectVersion(); err != nil {
		return nil, err
	}
	threshold, err := r.u32()
	if err != nil {
		return nil, err
	}
	count, err := r.u32()
	if err != nil {
		return nil, err
	}
	members, err := readMembers(&r, count)
	if err != nil {
		return nil, err
	}
	if !r.empty() {
		return nil, fmt.Errorf("%w: trailing bytes", ErrMalformed)
	}
	return New(int(threshold), members)
}

// readMembers decodes count member records (scheme + length-prefixed public
// key) from r. It returns a wrapped ErrMalformed on a short or ill-formed blob.
func readMembers(r *reader, count uint32) ([]Member, error) {
	// int(count) is exact on the 64-bit targets chainpq supports (a uint32
	// always fits), matching the int(n) idiom lenPrefixed already uses; comparing
	// against remaining()/minMemberRecord (a non-negative int) avoids an
	// int->uint64 conversion while bounding the pre-allocation to the input size.
	if int(count) > r.remaining()/minMemberRecord {
		return nil, fmt.Errorf("%w: member count %d exceeds remaining bytes", ErrMalformed, count)
	}
	members := make([]Member, 0, count)
	for i := uint32(0); i < count; i++ {
		scheme, err := r.u32()
		if err != nil {
			return nil, err
		}
		pub, err := r.lenPrefixed()
		if err != nil {
			return nil, err
		}
		members = append(members, Member{Scheme: derivation.Scheme(scheme), PublicKey: pub})
	}
	return members, nil
}

// reader is a bounds-checked cursor over a canonical encoding. Every read
// returns ErrMalformed rather than panicking on a short buffer.
type reader struct {
	buf []byte
	pos int
}

// expectVersion reads and checks the leading version byte, returning a wrapped
// ErrMalformed on a short buffer or an unknown version.
func (r *reader) expectVersion() error {
	v, err := r.byte()
	if err != nil {
		return err
	}
	if v != encodingVersion {
		return fmt.Errorf("%w: bad version byte", ErrMalformed)
	}
	return nil
}

func (r *reader) byte() (byte, error) {
	if r.pos+1 > len(r.buf) {
		return 0, fmt.Errorf("%w: short read", ErrMalformed)
	}
	v := r.buf[r.pos]
	r.pos++
	return v, nil
}

func (r *reader) u32() (uint32, error) {
	if r.pos+4 > len(r.buf) {
		return 0, fmt.Errorf("%w: short read", ErrMalformed)
	}
	v := binary.BigEndian.Uint32(r.buf[r.pos:])
	r.pos += 4
	return v, nil
}

func (r *reader) lenPrefixed() ([]byte, error) {
	n, err := r.u32()
	if err != nil {
		return nil, err
	}
	if r.pos+int(n) > len(r.buf) || int(n) < 0 {
		return nil, fmt.Errorf("%w: length %d overruns buffer", ErrMalformed, n)
	}
	out := make([]byte, n)
	copy(out, r.buf[r.pos:r.pos+int(n)])
	r.pos += int(n)
	return out, nil
}

func (r *reader) empty() bool { return r.pos == len(r.buf) }

// remaining reports the number of unread bytes left in the buffer. It bounds
// the pre-allocation of a count-prefixed collection (see readMembers and
// readSigners) so an attacker-controlled count cannot drive an unbounded
// allocation before the records themselves are read and validated.
func (r *reader) remaining() int { return len(r.buf) - r.pos }

// appendLen appends a non-negative length n as a big-endian uint32. The range
// check makes the conversion provably in-range; it is unreachable in practice
// because every length written here is a small, validated count or a fixed
// ML-DSA key/signature size (all far below MaxUint32), never attacker-controlled.
func appendLen(b []byte, n int) []byte {
	if n < 0 || n > math.MaxUint32 {
		panic("chainpq/multisig: length does not fit in uint32")
	}
	return binary.BigEndian.AppendUint32(b, uint32(n))
}
