package mnemonic

import (
	"strings"
	"testing"

	"github.com/Pantani/chainpq/internal/wipe"
)

// wipeRecord counts the buffers handed to the wipe seams that held data.
type wipeRecord struct{ byteBufs, intBufs int }

// recordWipes rebinds the wipe seams for the duration of the test. Each call
// still wipes for real; a buffer counts only if it was non-zero beforehand.
func recordWipes(t *testing.T) *wipeRecord {
	t.Helper()
	origBytes, origInts := wipeBytes, wipeInts
	t.Cleanup(func() { wipeBytes, wipeInts = origBytes, origInts })
	rec := &wipeRecord{}
	wipeBytes = func(b []byte) {
		for _, v := range b {
			if v != 0 {
				rec.byteBufs++
				break
			}
		}
		wipe.Bytes(b)
	}
	wipeInts = func(v []int) {
		for _, n := range v {
			if n != 0 {
				rec.intBufs++
				break
			}
		}
		wipe.Ints(v)
	}
	return rec
}

// TestValidateWipesDecodedEntropy proves validation clears the word indices and
// the decoded entropy buffer, both on success and on every later failure.
func TestValidateWipesDecodedEntropy(t *testing.T) {
	// Not parallel: rebinds package seams.
	valid := strings.Repeat("legal winner thank year wave sausage worth useful ", 2) +
		"legal winner thank year wave sausage worth title"
	cases := []struct {
		name   string
		phrase string
		ok     bool
		want   wipeRecord
	}{
		{"valid", valid, true, wipeRecord{byteBufs: 1, intBufs: 1}},
		{"bad checksum", replaceLastWord(valid, "useful"), false, wipeRecord{byteBufs: 1, intBufs: 1}},
		{"unknown last word", replaceLastWord(valid, "notaword"), false, wipeRecord{intBufs: 1}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := recordWipes(t)
			if got := Validate(tc.phrase); got != tc.ok {
				t.Fatalf("Validate = %v, want %v", got, tc.ok)
			}
			if *rec != tc.want {
				t.Fatalf("wiped %+v, want %+v", *rec, tc.want)
			}
		})
	}
}

// TestNewMnemonicWipesIndices proves generation clears the entropy, the
// entropy+checksum buffer, and the word indices.
func TestNewMnemonicWipesIndices(t *testing.T) {
	// Not parallel: rebinds package seams.
	rec := recordWipes(t)
	if _, err := NewMnemonic24(); err != nil {
		t.Fatalf("NewMnemonic24: %v", err)
	}
	if want := (wipeRecord{byteBufs: 2, intBufs: 1}); *rec != want {
		t.Fatalf("wiped %+v, want %+v", *rec, want)
	}
}
