package multisig

import (
	"fmt"
	"sort"

	"github.com/Pantani/chainpq/signature"
)

// PartialSignature is one member's contribution: the member's public key (which
// identifies the member within a PubKey) and that member's ML-DSA signature
// over the shared message.
type PartialSignature struct {
	// PublicKey identifies the signing member by its FIPS-encoded public key.
	PublicKey []byte
	// Signature is that member's ML-DSA signature, whose length must match the
	// member's scheme.
	Signature []byte
}

// Signature is an assembled k-of-n multisig signature: the indices of the
// members that signed (ascending and distinct) and their signatures in the same
// order. It is produced by Assemble or ParseSignature and consumed by Verify.
type Signature struct {
	signers []int
	sigs    [][]byte
}

// Signers returns a copy of the ascending member indices that signed.
func (s *Signature) Signers() []int {
	out := make([]int, len(s.signers))
	copy(out, s.signers)
	return out
}

// Len reports how many members signed.
func (s *Signature) Len() int { return len(s.signers) }

// Assemble gathers member signatures into a Signature. Each part must name a
// member of pub by its public key and carry a signature whose length matches
// that member's scheme; parts may be given in any order and need not reach the
// threshold (an incomplete set assembles but fails Verify). Signature bytes are
// copied. It returns ErrUnknownMember, ErrDuplicateMember, or ErrInvalidSignature.
func Assemble(pub *PubKey, parts []PartialSignature) (*Signature, error) {
	seen := make([]bool, len(pub.members))
	collected := make(map[int][]byte, len(parts))
	for i, part := range parts {
		idx, sig, err := resolvePart(pub, i, part)
		if err != nil {
			return nil, err
		}
		if seen[idx] {
			return nil, fmt.Errorf("%w: part %d names member %d twice", ErrDuplicateMember, i, idx)
		}
		seen[idx] = true
		collected[idx] = sig
	}
	return signatureFromMap(collected), nil
}

// resolvePart validates one part against pub and returns the member index it
// belongs to and a private copy of its signature. It returns ErrUnknownMember
// for a non-member public key, a wrapped chainpq.ErrUnsupportedScheme for a bad
// member scheme, or ErrInvalidSignature for a wrong-length signature.
func resolvePart(pub *PubKey, i int, part PartialSignature) (int, []byte, error) {
	idx := pub.memberIndex(part.PublicKey)
	if idx == -1 {
		return 0, nil, fmt.Errorf("%w: part %d", ErrUnknownMember, i)
	}
	_, want, err := signature.Sizes(pub.members[idx].Scheme)
	if err != nil {
		return 0, nil, fmt.Errorf("part %d: %w", i, err)
	}
	if len(part.Signature) != want {
		return 0, nil, fmt.Errorf("%w: part %d: %s wants %d bytes, got %d", ErrInvalidSignature, i, pub.members[idx].Scheme, want, len(part.Signature))
	}
	sig := make([]byte, len(part.Signature))
	copy(sig, part.Signature)
	return idx, sig, nil
}

// signatureFromMap turns an index->signature map into a Signature with signers
// in ascending index order.
func signatureFromMap(collected map[int][]byte) *Signature {
	signers := make([]int, 0, len(collected))
	for idx := range collected {
		signers = append(signers, idx)
	}
	sort.Ints(signers)
	sigs := make([][]byte, len(signers))
	for i, idx := range signers {
		sigs[i] = collected[idx]
	}
	return &Signature{signers: signers, sigs: sigs}
}

// Verify reports whether sig satisfies the k-of-n threshold of pub over message
// using opts for the signing context (opts may be nil for the empty FIPS 204
// context). Every member signature present in sig must verify AND the count of
// signers must be at least the threshold. It returns ErrInvalidSignature for a
// structurally invalid sig, ErrThresholdNotMet when too few members signed, and
// a wrapped chainpq.ErrVerification when a member signature fails the
// cryptographic check (or chainpq.ErrMLDSAUnavailable if the backend is
// missing). No error carries key material.
func Verify(pub *PubKey, message []byte, opts *signature.Options, sig *Signature) error {
	if sig == nil {
		return fmt.Errorf("%w: nil signature", ErrInvalidSignature)
	}
	if err := sig.validateStructure(len(pub.members)); err != nil {
		return err
	}
	if len(sig.signers) < pub.threshold {
		return fmt.Errorf("%w: have %d, need %d", ErrThresholdNotMet, len(sig.signers), pub.threshold)
	}
	for i, idx := range sig.signers {
		m := pub.members[idx]
		if err := signature.Verify(m.Scheme, m.PublicKey, message, sig.sigs[i], opts); err != nil {
			return fmt.Errorf("member %d: %w", idx, err)
		}
	}
	return nil
}

// VerifyParts is the one-shot form of Assemble followed by Verify: it assembles
// the parts and reports whether they satisfy the threshold of pub over message.
// It returns the assembly errors of Assemble or the verification errors of
// Verify.
func VerifyParts(pub *PubKey, message []byte, opts *signature.Options, parts []PartialSignature) error {
	sig, err := Assemble(pub, parts)
	if err != nil {
		return err
	}
	return Verify(pub, message, opts, sig)
}

// validateStructure checks that signers are ascending, distinct, in range for a
// set of n members, and parallel to sigs. It guards against a hand-built or
// decoded Signature with inconsistent fields.
func (s *Signature) validateStructure(n int) error {
	if len(s.signers) != len(s.sigs) {
		return fmt.Errorf("%w: %d signers but %d signatures", ErrInvalidSignature, len(s.signers), len(s.sigs))
	}
	prev := -1
	for _, idx := range s.signers {
		if idx <= prev {
			return fmt.Errorf("%w: signer indices not strictly ascending", ErrInvalidSignature)
		}
		if idx < 0 || idx >= n {
			return fmt.Errorf("%w: signer index %d out of range [0,%d)", ErrInvalidSignature, idx, n)
		}
		prev = idx
	}
	return nil
}

// Bytes returns the canonical encoding of the assembled signature: a version
// byte, the signer count, then each signer's member index and length-prefixed
// signature in ascending index order. ParseSignature is its inverse.
func (s *Signature) Bytes() []byte {
	var b []byte
	b = append(b, encodingVersion)
	b = appendLen(b, len(s.signers))
	for i, idx := range s.signers {
		b = appendLen(b, idx)
		b = appendLen(b, len(s.sigs[i]))
		b = append(b, s.sigs[i]...)
	}
	return b
}

// ParseSignature decodes a canonical encoding produced by Signature.Bytes. It
// validates the version and that signer indices are strictly ascending (so the
// blob is canonical), but does not know the member count; Verify checks each
// index against its PubKey. It returns a wrapped ErrMalformed for a truncated or
// non-canonical blob.
func ParseSignature(b []byte) (*Signature, error) {
	r := reader{buf: b}
	if err := r.expectVersion(); err != nil {
		return nil, err
	}
	count, err := r.u32()
	if err != nil {
		return nil, err
	}
	signers, sigs, err := readSigners(&r, count)
	if err != nil {
		return nil, err
	}
	if !r.empty() {
		return nil, fmt.Errorf("%w: trailing bytes", ErrMalformed)
	}
	return &Signature{signers: signers, sigs: sigs}, nil
}

// readSigners decodes count (index, length-prefixed signature) records from r,
// enforcing strictly ascending indices so the blob is canonical. It returns a
// wrapped ErrMalformed on a short or non-canonical blob.
func readSigners(r *reader, count uint32) ([]int, [][]byte, error) {
	// int(count) is exact on chainpq's 64-bit targets (a uint32 always fits) and
	// mirrors lenPrefixed's int(n) idiom; comparing against the non-negative
	// remaining()/minSignerRecord avoids an int->uint64 conversion while bounding
	// the pre-allocation to the input size.
	if int(count) > r.remaining()/minSignerRecord {
		return nil, nil, fmt.Errorf("%w: signer count %d exceeds remaining bytes", ErrMalformed, count)
	}
	signers := make([]int, 0, count)
	sigs := make([][]byte, 0, count)
	prev := -1
	for i := uint32(0); i < count; i++ {
		idx, err := r.u32()
		if err != nil {
			return nil, nil, err
		}
		if int(idx) <= prev {
			return nil, nil, fmt.Errorf("%w: signer indices not strictly ascending", ErrMalformed)
		}
		prev = int(idx)
		sig, err := r.lenPrefixed()
		if err != nil {
			return nil, nil, err
		}
		signers = append(signers, int(idx))
		sigs = append(sigs, sig)
	}
	return signers, sigs, nil
}
