package multisig

import (
	"bytes"
	"testing"

	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/signature"
)

// This file fuzzes the two byte parsers in this package — ParsePubKey and
// ParseSignature — the only attacker-reachable decode surface in multisig. Both
// decode untrusted blobs (an address preimage or an assembled signature off the
// wire), so the invariants asserted on every reachable input are: no input may
// panic, a parser must never return a value together with an error, and for any
// blob a parser accepts, re-encoding must reproduce the exact input bytes
// (Bytes is the precise inverse of Parse, and the pipeline is idempotent). The
// seeds truncate the canonical layout at every field boundary so each
// bounds-checked read path in the reader is exercised deterministically by
// `go test` even without the -fuzz flag.

// validPubKeyEncoding builds a canonical 2-of-3 ML-DSA-44 PubKey encoding for
// the corpus. ML-DSA-44 keys are the smallest active scheme, keeping the seed
// compact while still exercising the full member-record decode path.
func validPubKeyEncoding(tb testing.TB) []byte {
	tb.Helper()
	ms := make([]Member, 3)
	for i := range ms {
		k, err := signature.NewFromSeed(derivation.MLDSA44, bytes.Repeat([]byte{byte(i + 1)}, 32))
		if err != nil {
			tb.Fatalf("NewFromSeed: %v", err)
		}
		ms[i] = Member{Scheme: derivation.MLDSA44, PublicKey: k.PublicKey()}
	}
	pub, err := New(2, ms)
	if err != nil {
		tb.Fatalf("New: %v", err)
	}
	return pub.Bytes()
}

func FuzzParsePubKey(f *testing.F) {
	f.Add([]byte(nil))                                                      // version short read
	f.Add([]byte{0x02})                                                     // unknown version byte
	f.Add([]byte{0x01})                                                     // threshold u32 short read
	f.Add([]byte{0x01, 0, 0, 0, 2})                                         // member-count u32 short read
	f.Add([]byte{0x01, 0, 0, 0, 2, 0, 0, 0, 1})                             // member scheme u32 short read
	f.Add([]byte{0x01, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 201})               // pubkey-length u32 short read
	f.Add([]byte{0x01, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 201, 0, 0, 0, 255}) // pubkey length overruns buffer
	f.Add(append(validPubKeyEncoding(f), 0x00))                             // canonical + trailing byte
	f.Add(validPubKeyEncoding(f))                                           // canonical, must round-trip

	f.Fuzz(func(t *testing.T, b []byte) {
		pub, err := ParsePubKey(b)
		if err != nil {
			if pub != nil {
				t.Fatalf("ParsePubKey returned a non-nil key with error %v", err)
			}
			return
		}
		// Bytes is the exact inverse of ParsePubKey for any blob it accepts: the
		// format is canonical (trailing bytes rejected) and member order is
		// preserved, so the re-encoding must equal the accepted input byte for
		// byte. This pins the wire format against any mutation of the encoder or
		// the reader cursor arithmetic.
		enc := pub.Bytes()
		if !bytes.Equal(b, enc) {
			t.Fatalf("Bytes(ParsePubKey(b)) != b:\n in=%x\nout=%x", b, enc)
		}
		again, err := ParsePubKey(enc)
		if err != nil {
			t.Fatalf("re-parsing a freshly encoded key failed: %v", err)
		}
		if again.Threshold() != pub.Threshold() || again.Len() != pub.Len() {
			t.Fatal("round-trip changed threshold or member count")
		}
	})
}

func FuzzParseSignature(f *testing.F) {
	f.Add([]byte(nil))                                                                       // version short read
	f.Add([]byte{0x02})                                                                      // unknown version byte
	f.Add([]byte{0x01})                                                                      // signer-count u32 short read
	f.Add([]byte{0x01, 0, 0, 0, 1})                                                          // signer index u32 short read
	f.Add([]byte{0x01, 0, 0, 0, 1, 0, 0, 0, 0})                                              // signature-length u32 short read
	f.Add([]byte{0x01, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 255})                                // signature length overruns buffer
	f.Add([]byte{0x01, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0})          // indices 1 then 1: not ascending
	f.Add([]byte{0x01, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 1, 7, 0, 0, 0, 1, 0, 0, 0, 1, 9})    // canonical 2-signer blob
	f.Add([]byte{0x01, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 1, 7, 0, 0, 0, 1, 0, 0, 0, 1, 9, 0}) // canonical + trailing byte

	f.Fuzz(func(t *testing.T, b []byte) {
		sig, err := ParseSignature(b)
		if err != nil {
			if sig != nil {
				t.Fatalf("ParseSignature returned a non-nil signature with error %v", err)
			}
			return
		}
		// Signatures recorded in strictly ascending signer order re-encode to the
		// exact input: Bytes is the inverse of ParseSignature. Asserting equality
		// pins the canonical form and kills any mutation that reorders fields or
		// miscomputes a length prefix.
		enc := sig.Bytes()
		if !bytes.Equal(b, enc) {
			t.Fatalf("Bytes(ParseSignature(b)) != b:\n in=%x\nout=%x", b, enc)
		}
		// Signers must come back strictly ascending and distinct.
		prev := -1
		for _, idx := range sig.Signers() {
			if idx <= prev {
				t.Fatalf("parsed signers not strictly ascending: %v", sig.Signers())
			}
			prev = idx
		}
		if sig.Len() != len(sig.Signers()) {
			t.Fatalf("Len=%d but Signers len=%d", sig.Len(), len(sig.Signers()))
		}
	})
}
