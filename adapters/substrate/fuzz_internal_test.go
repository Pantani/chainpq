package substrate

import (
	"bytes"
	"testing"
)

// FuzzApplyLengthRule fuzzes the sp_runtime 256-byte length rule over arbitrary
// payloads — the branch that an Operation can never reach (every signingPayload
// is a fixed 150 bytes), so it is exercised here directly. Invariants:
//
//   - never panics on any input;
//   - deterministic (same input twice -> identical output);
//   - payload <= maxUnhashedPayloadSize: the output equals the input byte-for-byte
//     (the raw branch) AND is a distinct copy, never an alias of the caller's
//     buffer (mutating the output must not disturb the input);
//   - payload > maxUnhashedPayloadSize: the output is exactly hashSize bytes and
//     equals blake2_256(payload) (the hashing branch).
func FuzzApplyLengthRule(f *testing.F) {
	for _, n := range []int{0, 1, 32, 149, 150, 255, 256, 257, 300, 512} {
		f.Add(bytes.Repeat([]byte{0xAB}, n))
	}
	f.Add([]byte(nil))

	f.Fuzz(func(t *testing.T, payload []byte) {
		got := applyLengthRule(payload)

		// Determinism.
		if again := applyLengthRule(payload); !bytes.Equal(got, again) {
			t.Fatalf("applyLengthRule not deterministic: %x vs %x", got, again)
		}

		if len(payload) > maxUnhashedPayloadSize {
			// Hashing branch.
			if len(got) != hashSize {
				t.Fatalf("hashed output length = %d, want %d", len(got), hashSize)
			}
			if want := blake2256(payload); !bytes.Equal(got, want) {
				t.Fatalf("hashed output = %x, want blake2_256(payload) = %x", got, want)
			}
			return
		}

		// Raw branch: exact copy, same length.
		if len(got) != len(payload) {
			t.Fatalf("raw output length = %d, want %d", len(got), len(payload))
		}
		if !bytes.Equal(got, payload) {
			t.Fatalf("raw output = %x, want the payload itself %x", got, payload)
		}
		// No-alias: mutating the output must not change the caller's payload.
		if len(payload) > 0 {
			orig := payload[0]
			got[0] ^= 0xFF
			if payload[0] != orig {
				t.Fatal("applyLengthRule aliased its input in the raw branch")
			}
		}
	})
}
