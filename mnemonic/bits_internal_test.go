package mnemonic

import "testing"

// This file pins the big-endian 11-bit packing that underlies every BIP-39
// conversion. The public tests exercise it indirectly through valid phrases;
// these assert the bit arithmetic directly so a mutated shift, mask, or buffer
// length is caught at its source rather than only when a checksum happens to
// disagree.

// TestBitPackRoundTrip proves writeIndex and readIndex are exact inverses for
// every wordlist index (0..2047) at several bit offsets, including offsets that
// straddle byte boundaries. A single buffer-indexing or shift mutation breaks at
// least one of the 2048 values.
func TestBitPackRoundTrip(t *testing.T) {
	for _, bitPos := range []int{0, 1, 7, 8, 11, 22, 100} {
		buf := make([]byte, (bitPos+bitsPerWord+7)/8+1)
		for idx := 0; idx < wordlistLen; idx++ {
			for i := range buf {
				buf[i] = 0
			}
			writeIndex(buf, bitPos, idx)
			if got := readIndex(buf, bitPos); got != idx {
				t.Fatalf("round-trip at bitPos %d: wrote %d, read %d", bitPos, idx, got)
			}
		}
	}
}

// TestIndicesToBitsLength pins the packed-buffer length to the exact ceil of
// (words*11)/8 for every valid mnemonic length. It kills mutations of the
// round-up (+7) and the divisor (/8) in indicesToBits that leave behavior
// otherwise unchanged by over-allocating.
func TestIndicesToBitsLength(t *testing.T) {
	for _, words := range []int{12, 15, 18, 21, 24} {
		indices := make([]int, words)
		want := (words*bitsPerWord + 7) / 8
		if got := len(indicesToBits(indices)); got != want {
			t.Fatalf("indicesToBits(%d words) length = %d, want %d", words, got, want)
		}
	}
}

// TestReadWriteIndexHighValues checks the full-width value 2047 (all 11 bits
// set) and 0 pack and unpack cleanly, guarding the mask edges.
func TestReadWriteIndexHighValues(t *testing.T) {
	for _, idx := range []int{0, 1024, 2047} {
		buf := make([]byte, 2)
		writeIndex(buf, 0, idx)
		if got := readIndex(buf, 0); got != idx {
			t.Fatalf("value %d: read back %d", idx, got)
		}
	}
}
