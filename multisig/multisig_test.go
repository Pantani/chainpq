package multisig

import (
	"bytes"
	"errors"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/signature"
)

// signer bundles a member descriptor with the private key that backs it, so a
// test can both place the member in a PubKey and produce its signatures.
type signer struct {
	member Member
	key    *signature.Key
}

// makeSigner derives a signer for scheme from a 32-byte seed filled with seedByte
// (distinct seeds yield distinct members).
func makeSigner(t *testing.T, scheme derivation.Scheme, seedByte byte) signer {
	t.Helper()
	xi := bytes.Repeat([]byte{seedByte}, 32)
	k, err := signature.NewFromSeed(scheme, xi)
	if err != nil {
		t.Fatalf("NewFromSeed(%s): %v", scheme, err)
	}
	return signer{member: Member{Scheme: scheme, PublicKey: k.PublicKey()}, key: k}
}

// makeSigners derives n ML-DSA-65 signers with distinct seeds.
func makeSigners(t *testing.T, n int) []signer {
	t.Helper()
	s := make([]signer, n)
	for i := range s {
		s[i] = makeSigner(t, derivation.MLDSA65, byte(i+1))
	}
	return s
}

func members(signers []signer) []Member {
	m := make([]Member, len(signers))
	for i, s := range signers {
		m[i] = s.member
	}
	return m
}

// part signs msg with s and returns its partial signature.
func (s signer) part(t *testing.T, msg []byte, opts *signature.Options) PartialSignature {
	t.Helper()
	sig, err := s.key.Sign(msg, opts)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return PartialSignature{PublicKey: s.member.PublicKey, Signature: sig}
}

func TestThresholdMatrix(t *testing.T) {
	msg := []byte("chainpq generic multisig")
	tests := []struct {
		name      string
		n         int
		threshold int
		signers   int
		wantOK    bool
	}{
		{"1-of-1 signed", 1, 1, 1, true},
		{"2-of-3 exactly met", 3, 2, 2, true},
		{"2-of-3 one short", 3, 2, 1, false},
		{"2-of-3 all sign", 3, 2, 3, true},
		{"3-of-3 exactly met", 3, 3, 3, true},
		{"3-of-3 one short", 3, 3, 2, false},
		{"3-of-5 exactly met", 5, 3, 3, true},
		{"3-of-5 one short", 5, 3, 2, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			signers := makeSigners(t, tc.n)
			pub, err := New(tc.threshold, members(signers))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			parts := make([]PartialSignature, tc.signers)
			for i := 0; i < tc.signers; i++ {
				parts[i] = signers[i].part(t, msg, nil)
			}
			err = VerifyParts(pub, msg, nil, parts)
			if tc.wantOK && err != nil {
				t.Fatalf("want success, got %v", err)
			}
			if !tc.wantOK {
				if err == nil {
					t.Fatal("want failure, got success")
				}
				if tc.signers < tc.threshold && !errors.Is(err, ErrThresholdNotMet) {
					t.Fatalf("want ErrThresholdNotMet, got %v", err)
				}
			}
		})
	}
}

func TestMixedSchemeMultisig(t *testing.T) {
	msg := []byte("mixed scheme members")
	s44 := makeSigner(t, derivation.MLDSA44, 10)
	s65 := makeSigner(t, derivation.MLDSA65, 11)
	s87 := makeSigner(t, derivation.MLDSA87, 12)
	pub, err := New(2, []Member{s44.member, s65.member, s87.member})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// The 44 and 87 members sign; the 65 member abstains.
	parts := []PartialSignature{s87.part(t, msg, nil), s44.part(t, msg, nil)}
	if err := VerifyParts(pub, msg, nil, parts); err != nil {
		t.Fatalf("mixed-scheme 2-of-3 should verify: %v", err)
	}
}

func TestContextMustMatch(t *testing.T) {
	msg := []byte("domain separated")
	signers := makeSigners(t, 2)
	pub, err := New(2, members(signers))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	ctx := &signature.Options{Context: "chainpq-multisig-test"}
	parts := []PartialSignature{signers[0].part(t, msg, ctx), signers[1].part(t, msg, ctx)}
	if err := VerifyParts(pub, msg, ctx, parts); err != nil {
		t.Fatalf("matching context should verify: %v", err)
	}
	// Verifying the same signatures under the default (empty) context must fail.
	if err := VerifyParts(pub, msg, nil, parts); !errors.Is(err, chainpq.ErrVerification) {
		t.Fatalf("mismatched context: want ErrVerification, got %v", err)
	}
}

func TestVerifyWrongMessageAndTamper(t *testing.T) {
	signers := makeSigners(t, 3)
	pub, err := New(2, members(signers))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	signed := []byte("the real message")
	parts := []PartialSignature{signers[0].part(t, signed, nil), signers[1].part(t, signed, nil)}

	t.Run("wrong message", func(t *testing.T) {
		if err := VerifyParts(pub, []byte("other message"), nil, parts); !errors.Is(err, chainpq.ErrVerification) {
			t.Fatalf("want ErrVerification, got %v", err)
		}
	})
	t.Run("tampered signature", func(t *testing.T) {
		tampered := []PartialSignature{parts[0], {PublicKey: parts[1].PublicKey, Signature: append([]byte(nil), parts[1].Signature...)}}
		tampered[1].Signature[0] ^= 0xFF
		if err := VerifyParts(pub, signed, nil, tampered); !errors.Is(err, chainpq.ErrVerification) {
			t.Fatalf("want ErrVerification, got %v", err)
		}
	})
}

func TestNewValidation(t *testing.T) {
	signers := makeSigners(t, 3)
	m := members(signers)

	t.Run("no members", func(t *testing.T) {
		if _, err := New(1, nil); !errors.Is(err, ErrNoMembers) {
			t.Fatalf("want ErrNoMembers, got %v", err)
		}
	})
	t.Run("threshold too low", func(t *testing.T) {
		if _, err := New(0, m); !errors.Is(err, ErrInvalidThreshold) {
			t.Fatalf("want ErrInvalidThreshold, got %v", err)
		}
	})
	t.Run("threshold too high", func(t *testing.T) {
		if _, err := New(4, m); !errors.Is(err, ErrInvalidThreshold) {
			t.Fatalf("want ErrInvalidThreshold, got %v", err)
		}
	})
	t.Run("duplicate member", func(t *testing.T) {
		if _, err := New(2, []Member{m[0], m[1], m[0]}); !errors.Is(err, ErrDuplicateMember) {
			t.Fatalf("want ErrDuplicateMember, got %v", err)
		}
	})
	t.Run("wrong pubkey length", func(t *testing.T) {
		bad := []Member{m[0], {Scheme: derivation.MLDSA65, PublicKey: m[1].PublicKey[:10]}}
		if _, err := New(2, bad); !errors.Is(err, ErrInvalidMember) {
			t.Fatalf("want ErrInvalidMember, got %v", err)
		}
	})
	t.Run("unsupported scheme", func(t *testing.T) {
		bad := []Member{{Scheme: derivation.Scheme(999), PublicKey: []byte{1, 2, 3}}}
		if _, err := New(1, bad); !errors.Is(err, chainpq.ErrUnsupportedScheme) {
			t.Fatalf("want ErrUnsupportedScheme, got %v", err)
		}
	})
}

func TestAssembleRejects(t *testing.T) {
	msg := []byte("assemble rejects")
	signers := makeSigners(t, 3)
	pub, err := New(2, members(signers))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	outsider := makeSigner(t, derivation.MLDSA65, 99)

	t.Run("unknown member", func(t *testing.T) {
		if _, err := Assemble(pub, []PartialSignature{outsider.part(t, msg, nil)}); !errors.Is(err, ErrUnknownMember) {
			t.Fatalf("want ErrUnknownMember, got %v", err)
		}
	})
	t.Run("duplicate part", func(t *testing.T) {
		p := signers[0].part(t, msg, nil)
		if _, err := Assemble(pub, []PartialSignature{p, p}); !errors.Is(err, ErrDuplicateMember) {
			t.Fatalf("want ErrDuplicateMember, got %v", err)
		}
	})
	t.Run("bad signature length", func(t *testing.T) {
		p := signers[0].part(t, msg, nil)
		p.Signature = p.Signature[:100]
		if _, err := Assemble(pub, []PartialSignature{p}); !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("want ErrInvalidSignature, got %v", err)
		}
	})
}

func TestVerifyNilAndThreshold(t *testing.T) {
	signers := makeSigners(t, 3)
	pub, err := New(2, members(signers))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if err := Verify(pub, []byte("x"), nil, nil); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("nil signature: want ErrInvalidSignature, got %v", err)
	}
	sig, err := Assemble(pub, []PartialSignature{signers[0].part(t, []byte("x"), nil)})
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}
	if err := Verify(pub, []byte("x"), nil, sig); !errors.Is(err, ErrThresholdNotMet) {
		t.Fatalf("want ErrThresholdNotMet, got %v", err)
	}
}

func TestPubKeyAccessorsAndCopy(t *testing.T) {
	signers := makeSigners(t, 3)
	pub, err := New(2, members(signers))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if pub.Threshold() != 2 || pub.Len() != 3 {
		t.Fatalf("threshold/len = %d/%d, want 2/3", pub.Threshold(), pub.Len())
	}
	got := pub.Members()
	got[0].PublicKey[0] ^= 0xFF // mutate the copy
	if bytes.Equal(got[0].PublicKey, pub.Members()[0].PublicKey) {
		t.Fatal("Members() must return a defensive copy")
	}
}

func TestPubKeyEncodingRoundTrip(t *testing.T) {
	s44 := makeSigner(t, derivation.MLDSA44, 1)
	s65 := makeSigner(t, derivation.MLDSA65, 2)
	s87 := makeSigner(t, derivation.MLDSA87, 3)
	pub, err := New(2, []Member{s44.member, s65.member, s87.member})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	enc := pub.Bytes()
	back, err := ParsePubKey(enc)
	if err != nil {
		t.Fatalf("ParsePubKey: %v", err)
	}
	if back.Threshold() != pub.Threshold() || back.Len() != pub.Len() {
		t.Fatal("round-trip changed threshold or member count")
	}
	for i, m := range back.Members() {
		if m.Scheme != pub.members[i].Scheme || !bytes.Equal(m.PublicKey, pub.members[i].PublicKey) {
			t.Fatalf("round-trip changed member %d", i)
		}
	}
	if !bytes.Equal(enc, back.Bytes()) {
		t.Fatal("re-encoding the parsed key must match the original bytes")
	}
}

func TestPubKeyEncodingIsOrderSensitive(t *testing.T) {
	signers := makeSigners(t, 3)
	pub, err := New(2, members(signers))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	reordered, err := New(2, []Member{signers[1].member, signers[0].member, signers[2].member})
	if err != nil {
		t.Fatalf("New (reordered): %v", err)
	}
	if bytes.Equal(pub.Bytes(), reordered.Bytes()) {
		t.Fatal("member order must change the canonical encoding")
	}
}

func TestParsePubKeyRejectsMalformed(t *testing.T) {
	signers := makeSigners(t, 2)
	pub, err := New(2, members(signers))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	good := pub.Bytes()

	cases := map[string][]byte{
		"empty":       {},
		"bad version": append([]byte{0x02}, good[1:]...),
		"truncated":   good[:len(good)-5],
		"trailing":    append(append([]byte(nil), good...), 0x00),
	}
	for name, b := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParsePubKey(b); !errors.Is(err, ErrMalformed) {
				t.Fatalf("want ErrMalformed, got %v", err)
			}
		})
	}
}

func TestSignatureEncodingRoundTrip(t *testing.T) {
	msg := []byte("sig round trip")
	signers := makeSigners(t, 3)
	pub, err := New(2, members(signers))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	sig, err := Assemble(pub, []PartialSignature{signers[2].part(t, msg, nil), signers[0].part(t, msg, nil)})
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}
	enc := sig.Bytes()
	back, err := ParseSignature(enc)
	if err != nil {
		t.Fatalf("ParseSignature: %v", err)
	}
	// Signers recorded ascending, independent of the order parts were supplied.
	want := []int{0, 2}
	if back.Len() != 2 {
		t.Fatalf("Len = %d, want 2", back.Len())
	}
	if got := back.Signers(); len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("signers = %v, want %v", got, want)
	}
	if err := Verify(pub, msg, nil, back); err != nil {
		t.Fatalf("parsed signature should still verify: %v", err)
	}
	if !bytes.Equal(enc, back.Bytes()) {
		t.Fatal("re-encoding the parsed signature must match")
	}
}

func TestParseSignatureRejectsMalformed(t *testing.T) {
	msg := []byte("x")
	signers := makeSigners(t, 3)
	pub, err := New(1, members(signers))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	sig, err := Assemble(pub, []PartialSignature{signers[0].part(t, msg, nil), signers[1].part(t, msg, nil)})
	if err != nil {
		t.Fatalf("Assemble: %v", err)
	}
	good := sig.Bytes()

	t.Run("bad version", func(t *testing.T) {
		b := append([]byte{0x02}, good[1:]...)
		if _, err := ParseSignature(b); !errors.Is(err, ErrMalformed) {
			t.Fatalf("want ErrMalformed, got %v", err)
		}
	})
	t.Run("truncated", func(t *testing.T) {
		if _, err := ParseSignature(good[:len(good)-3]); !errors.Is(err, ErrMalformed) {
			t.Fatalf("want ErrMalformed, got %v", err)
		}
	})
	t.Run("non-ascending signers", func(t *testing.T) {
		// Hand-build a two-signer blob with indices 1 then 1 (not ascending).
		var b []byte
		b = append(b, encodingVersion)
		b = appendLen(b, 2)
		for i := 0; i < 2; i++ {
			b = appendLen(b, 1)
			b = appendLen(b, 4)
			b = append(b, 0, 0, 0, 0)
		}
		if _, err := ParseSignature(b); !errors.Is(err, ErrMalformed) {
			t.Fatalf("want ErrMalformed, got %v", err)
		}
	})
}

// TestVerifyRejectsOutOfRangeSigner proves a decoded signature naming a member
// index beyond the PubKey is rejected as structurally invalid.
func TestVerifyRejectsOutOfRangeSigner(t *testing.T) {
	msg := []byte("range check")
	signers := makeSigners(t, 2)
	pub, err := New(1, members(signers))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	// A signature that claims signer index 5 against a 2-member key.
	var b []byte
	b = append(b, encodingVersion)
	b = appendLen(b, 1)
	b = appendLen(b, 5)
	b = appendLen(b, 4)
	b = append(b, 0, 0, 0, 0)
	sig, err := ParseSignature(b)
	if err != nil {
		t.Fatalf("ParseSignature: %v", err)
	}
	if err := Verify(pub, msg, nil, sig); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("want ErrInvalidSignature, got %v", err)
	}
}
