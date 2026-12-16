package multisig

import (
	"encoding/binary"
	"errors"
	"math"
	"runtime"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/derivation"
)

// assertBoundedAlloc runs fn and fails if it allocated more than a generous
// cap. It guards the count-prefix bounds checks in the parsers: a crafted blob
// declaring a huge member/signer count must be rejected before it can drive an
// unbounded pre-allocation. The real post-fix cost is a few bytes; the cap sits
// far below the gigabytes the unbounded make would have requested, so it is a
// stable regression guard rather than a tight allocation assertion.
func assertBoundedAlloc(t *testing.T, fn func()) {
	t.Helper()
	const limit = 16 << 20 // 16 MiB
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	fn()
	runtime.ReadMemStats(&m1)
	if used := m1.TotalAlloc - m0.TotalAlloc; used > limit {
		t.Fatalf("parsing allocated %d bytes, want <= %d (unbounded count pre-allocation?)", used, limit)
	}
}

// TestParsePubKeyRejectsHugeMemberCount pins the memory-amplification guard: a
// tiny blob declaring member count 0xFFFFFFFF must be rejected as malformed
// without a giant pre-allocation. Before the bounds check this drove a request
// for tens of gigabytes (make([]Member, 0, count)) from ~9 input bytes.
func TestParsePubKeyRejectsHugeMemberCount(t *testing.T) {
	// version, threshold=1, member count=0xFFFFFFFF, and no member bytes.
	b := []byte{encodingVersion, 0x00, 0x00, 0x00, 0x01, 0xFF, 0xFF, 0xFF, 0xFF}
	assertBoundedAlloc(t, func() {
		if _, err := ParsePubKey(b); !errors.Is(err, ErrMalformed) {
			t.Fatalf("want ErrMalformed, got %v", err)
		}
	})
}

// TestParseSignatureRejectsHugeSignerCount is the Signature-parser counterpart:
// a huge declared signer count must be rejected before allocating the signer
// and signature slices.
func TestParseSignatureRejectsHugeSignerCount(t *testing.T) {
	// version, signer count=0xFFFFFFFF, and no signer bytes.
	b := []byte{encodingVersion, 0xFF, 0xFF, 0xFF, 0xFF}
	assertBoundedAlloc(t, func() {
		if _, err := ParseSignature(b); !errors.Is(err, ErrMalformed) {
			t.Fatalf("want ErrMalformed, got %v", err)
		}
	})
}

// TestParsersRejectHugeCountsOn32Bit pins the bounds checks where int has 32
// bits: a count or length above MaxInt32 must not turn negative, and adding one
// to the cursor must not overflow, so neither can pass as small. On 64-bit
// targets these inputs were always rejected; CI also runs this package with
// GOARCH=386, where the previous int conversions let them through and panicked.
func TestParsersRejectHugeCountsOn32Bit(t *testing.T) {
	for _, n := range []uint32{math.MaxInt32, math.MaxInt32 + 1, math.MaxUint32} {
		if countFits(n, 64) {
			t.Fatalf("countFits(%d) with 64 bytes left: want false", n)
		}
		pub := binary.BigEndian.AppendUint32([]byte{encodingVersion, 0, 0, 0, 1}, n)
		if _, err := ParsePubKey(pub); !errors.Is(err, ErrMalformed) {
			t.Fatalf("ParsePubKey count %d: err = %v, want ErrMalformed", n, err)
		}
		sig := binary.BigEndian.AppendUint32([]byte{encodingVersion}, n)
		if _, err := ParseSignature(sig); !errors.Is(err, ErrMalformed) {
			t.Fatalf("ParseSignature count %d: err = %v, want ErrMalformed", n, err)
		}
		// One signer at index 0 whose signature length is n.
		rec := binary.BigEndian.AppendUint32([]byte{encodingVersion, 0, 0, 0, 1, 0, 0, 0, 0}, n)
		if _, err := ParseSignature(rec); !errors.Is(err, ErrMalformed) {
			t.Fatalf("ParseSignature length %d: err = %v, want ErrMalformed", n, err)
		}
	}
	if !countFits(8, 64) || countFits(9, 64) {
		t.Fatal("countFits is off by one at the exact boundary")
	}
}

// This file covers the defensive and otherwise-unreachable branches of the
// multisig internals that the public-API and fuzz tests cannot drive: the
// appendLen range panic, the structural guard on a hand-built Signature, and
// the member-scheme guard inside Assemble. They are reached by constructing the
// unexported types directly, which only an in-package test can do.

// TestAppendLenRange pins the uint32 range guard in appendLen. Lengths written
// by this package are always small validated counts or fixed ML-DSA key/sig
// sizes, so the panic is unreachable in production, but asserting both
// boundaries keeps the guard honest against a mutated comparison.
func TestAppendLenRange(t *testing.T) {
	// int64 literals keep math.MaxUint32(+1) from overflowing an int constant on
	// a 32-bit builder; the values fit a 64-bit int at runtime where it matters.
	t.Run("in range does not panic", func(t *testing.T) {
		for _, n := range []int64{0, 1, math.MaxInt} {
			n = min(n, math.MaxUint32) // the largest length int can hold here
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("appendLen(%d) panicked: %v", n, r)
					}
				}()
				_ = appendLen(nil, int(n))
			}()
		}
	})
	t.Run("out of range panics", func(t *testing.T) {
		for _, n := range []int64{-1, math.MaxUint32 + 1} {
			if int64(int(n)) != n {
				continue // not representable where int has 32 bits
			}
			func() {
				defer func() {
					if r := recover(); r == nil {
						t.Fatalf("appendLen(%d) did not panic", n)
					}
				}()
				_ = appendLen(nil, int(n))
			}()
		}
	})
}

// TestParsersRejectDeepTruncation covers the inner short-read branches that are
// only reachable after the count bound passes: a declared count that fits in the
// remaining bytes, but a record whose length prefix consumes enough bytes to
// starve a later record's scheme/index or length field. Each blob is sized so
// the count check (count <= remaining/8) passes, then fails deeper in the loop.
func TestParsersRejectDeepTruncation(t *testing.T) {
	pad := func(n int) []byte { return make([]byte, n) }

	t.Run("pubkey member scheme short read", func(t *testing.T) {
		var b []byte
		b = append(b, encodingVersion)
		b = appendLen(b, 1)      // threshold
		b = appendLen(b, 2)      // count: 2 members
		b = appendLen(b, 201)    // member0 scheme
		b = appendLen(b, 8)      // member0 pubkey length
		b = append(b, pad(8)...) // member0 pubkey (consumes the rest)
		// member1 absent: its scheme u32 cannot be read.
		if _, err := ParsePubKey(b); !errors.Is(err, ErrMalformed) {
			t.Fatalf("want ErrMalformed, got %v", err)
		}
	})

	t.Run("pubkey member length short read", func(t *testing.T) {
		var b []byte
		b = append(b, encodingVersion)
		b = appendLen(b, 1)      // threshold
		b = appendLen(b, 2)      // count: 2 members
		b = appendLen(b, 201)    // member0 scheme
		b = appendLen(b, 4)      // member0 pubkey length
		b = append(b, pad(4)...) // member0 pubkey
		b = appendLen(b, 201)    // member1 scheme present, but no length prefix follows
		if _, err := ParsePubKey(b); !errors.Is(err, ErrMalformed) {
			t.Fatalf("want ErrMalformed, got %v", err)
		}
	})

	t.Run("signature signer index short read", func(t *testing.T) {
		var b []byte
		b = append(b, encodingVersion)
		b = appendLen(b, 2)      // count: 2 signers
		b = appendLen(b, 0)      // signer0 index
		b = appendLen(b, 8)      // signer0 signature length
		b = append(b, pad(8)...) // signer0 signature (consumes the rest)
		// signer1 absent: its index u32 cannot be read.
		if _, err := ParseSignature(b); !errors.Is(err, ErrMalformed) {
			t.Fatalf("want ErrMalformed, got %v", err)
		}
	})

	t.Run("signature signer length short read", func(t *testing.T) {
		var b []byte
		b = append(b, encodingVersion)
		b = appendLen(b, 2)      // count: 2 signers
		b = appendLen(b, 0)      // signer0 index
		b = appendLen(b, 4)      // signer0 signature length
		b = append(b, pad(4)...) // signer0 signature
		b = appendLen(b, 1)      // signer1 index present (ascending), but no length prefix
		if _, err := ParseSignature(b); !errors.Is(err, ErrMalformed) {
			t.Fatalf("want ErrMalformed, got %v", err)
		}
	})
}

// TestValidateStructureLengthMismatch drives the parallel-slice guard: a
// Signature whose signers and sigs slices differ in length is structurally
// invalid regardless of the member count.
func TestValidateStructureLengthMismatch(t *testing.T) {
	s := &Signature{signers: []int{0, 1}, sigs: [][]byte{{0x01}}}
	if err := s.validateStructure(5); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("want ErrInvalidSignature, got %v", err)
	}
}

// TestValidateStructureNonAscending drives the strictly-ascending guard. Every
// Signature from Assemble or ParseSignature is already ascending, so a
// descending one must be constructed directly to reach the branch.
func TestValidateStructureNonAscending(t *testing.T) {
	s := &Signature{signers: []int{1, 0}, sigs: [][]byte{{0x01}, {0x02}}}
	if err := s.validateStructure(5); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("want ErrInvalidSignature, got %v", err)
	}
}

// TestAssembleUnsupportedMemberScheme reaches the signature.Sizes error branch
// in resolvePart. New can never build a PubKey with an unsupported scheme, so a
// PubKey carrying one is constructed directly; Assemble must surface the wrapped
// ErrUnsupportedScheme rather than panicking or silently accepting the part.
func TestAssembleUnsupportedMemberScheme(t *testing.T) {
	pub := &PubKey{
		threshold: 1,
		members:   []Member{{Scheme: derivation.Scheme(9999), PublicKey: []byte{0x01, 0x02, 0x03}}},
	}
	parts := []PartialSignature{{PublicKey: []byte{0x01, 0x02, 0x03}, Signature: []byte{0x00}}}
	if _, err := Assemble(pub, parts); !errors.Is(err, chainpq.ErrUnsupportedScheme) {
		t.Fatalf("want ErrUnsupportedScheme, got %v", err)
	}
}

// TestVerifyPartsPropagatesAssembleError proves VerifyParts returns the assembly
// error unchanged (here ErrUnknownMember) instead of proceeding to Verify.
func TestVerifyPartsPropagatesAssembleError(t *testing.T) {
	signers := makeSigners(t, 2)
	pub, err := New(1, members(signers))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	outsider := makeSigner(t, derivation.MLDSA65, 200)
	parts := []PartialSignature{outsider.part(t, []byte("m"), nil)}
	if err := VerifyParts(pub, []byte("m"), nil, parts); !errors.Is(err, ErrUnknownMember) {
		t.Fatalf("want ErrUnknownMember, got %v", err)
	}
}
