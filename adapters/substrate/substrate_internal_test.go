package substrate

import (
	"bytes"
	"encoding/hex"
	"testing"
)

// The blake2_256 branch of applyLengthRule cannot be reached through an
// Operation (every signingPayload is a fixed payloadSize bytes, well under the
// 256-byte threshold), so it is exercised here over synthetic payloads. These
// internal tests also pin signingPayload's length and the no-alias guarantee of
// the raw branch.

// goldenLongDigest is blake2_256 of a 257-byte all-0xAB payload, computed
// INDEPENDENTLY with python3 -I and hashlib.blake2b(digest_size=32).
const goldenLongDigest = "f4085a056b734dc5de3b3463128bf766dbc687ed8e6da875b25e36a0a7fbe8c9"

func TestApplyLengthRuleHashesLongPayload(t *testing.T) {
	t.Parallel()
	payload := bytes.Repeat([]byte{0xAB}, maxUnhashedPayloadSize+1) // 257 bytes
	got := applyLengthRule(payload)
	if len(got) != hashSize {
		t.Fatalf("long-payload digest length = %d, want %d", len(got), hashSize)
	}
	if h := hex.EncodeToString(got); h != goldenLongDigest {
		t.Fatalf("applyLengthRule(257B) = %s, want %s", h, goldenLongDigest)
	}
}

func TestApplyLengthRuleRawAtThreshold(t *testing.T) {
	t.Parallel()
	// Exactly maxUnhashedPayloadSize bytes is signed raw (the > comparison is
	// strict), so the result equals the input.
	payload := bytes.Repeat([]byte{0xCD}, maxUnhashedPayloadSize)
	got := applyLengthRule(payload)
	if !bytes.Equal(got, payload) {
		t.Fatalf("applyLengthRule(256B) did not return the raw payload")
	}
	// The raw branch must return a copy, never an alias of the caller's buffer.
	got[0] ^= 0xFF
	if payload[0] == got[0] {
		t.Fatal("applyLengthRule aliased its input in the raw branch")
	}
}

func TestSigningPayloadFixedLength(t *testing.T) {
	t.Parallel()
	var op Operation
	if got := len(op.signingPayload()); got != payloadSize {
		t.Fatalf("signingPayload length = %d, want %d", got, payloadSize)
	}
	if payloadSize > maxUnhashedPayloadSize {
		t.Fatalf("payloadSize %d exceeds the raw-sign threshold %d; Digest would hash real ops", payloadSize, maxUnhashedPayloadSize)
	}
}
