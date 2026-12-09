package nearnep649

import (
	"bytes"
	"testing"

	"github.com/Pantani/chainpq/internal/slip10mldsa"
)

// FuzzDeriveSeed exercises the SLIP-0010 ML-DSA-65 derivation over arbitrary
// seeds and a single hardened level. For an in-range seed the xi must be 32
// bytes and deterministic; for an out-of-range seed it must error without
// panicking.
func FuzzDeriveSeed(f *testing.F) {
	f.Add([]byte("0123456789abcdef"), uint32(0))
	f.Add(make([]byte, 64), uint32(397))
	f.Fuzz(func(t *testing.T, seed []byte, level uint32) {
		path := Path{level & slip10mldsa.MaxIndex}
		xi, err := DeriveSeed(seed, path)
		if err != nil {
			if xi != nil {
				t.Fatalf("error result returned non-nil xi")
			}
			return
		}
		if len(xi) != slip10mldsa.XiLen {
			t.Fatalf("xi length = %d, want %d", len(xi), slip10mldsa.XiLen)
		}
		again, err := DeriveSeed(seed, path)
		if err != nil {
			t.Fatalf("second derivation errored: %v", err)
		}
		if !bytes.Equal(xi, again) {
			t.Fatal("derivation is not deterministic")
		}
	})
}

// FuzzParsePath ensures path parsing never panics and that every parsed level
// is below 2^31 (hardened child numbers only).
func FuzzParsePath(f *testing.F) {
	f.Add("m/44'/397'/0'")
	f.Add("m")
	f.Add("bogus")
	f.Fuzz(func(t *testing.T, s string) {
		path, err := ParsePath(s)
		if err != nil {
			return
		}
		for _, level := range path {
			if level > slip10mldsa.MaxIndex {
				t.Fatalf("parsed level %d exceeds maxIndex", level)
			}
		}
	})
}
