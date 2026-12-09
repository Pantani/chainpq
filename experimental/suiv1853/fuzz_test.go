package suiv1853_test

import (
	"bytes"
	"testing"

	"github.com/Pantani/chainpq/experimental/suiv1853"
)

// FuzzParsePath ensures Sui path parsing never panics and that any accepted
// path is a well-formed Sui path: five levels, purpose 94, coin type 784.
func FuzzParsePath(f *testing.F) {
	f.Add("m/94'/784'/0'/0'/0'")
	f.Add("m/94'/784'/0'/0'/0")
	f.Add("m/44'/784'/0'/0'/0'")
	f.Add("bogus")
	f.Add("")
	f.Fuzz(func(t *testing.T, s string) {
		p, err := suiv1853.ParsePath(s)
		if err != nil {
			return
		}
		if len(p) != 5 || p[0] != 94 || p[1] != suiv1853.SuiCoinType {
			t.Fatalf("accepted malformed path %q -> %v", s, p)
		}
		if err := suiv1853.ValidatePath(p); err != nil {
			t.Fatalf("ParsePath accepted %q but ValidatePath rejected it: %v", s, err)
		}
	})
}

// FuzzDeriveSeed exercises Sui derivation over arbitrary seeds and index levels
// at the default-shaped path. For an in-range seed the xi must be 32 bytes and
// deterministic; otherwise it must error without panicking.
func FuzzDeriveSeed(f *testing.F) {
	f.Add(make([]byte, 64), uint32(0))
	f.Add([]byte("0123456789abcdef"), uint32(5))
	f.Fuzz(func(t *testing.T, seed []byte, index uint32) {
		path := suiv1853.SuiAccountPath(0, 0, index&0x7fffffff)
		xi, err := suiv1853.DeriveSeed(seed, path)
		if err != nil {
			if xi != nil {
				t.Fatal("error result returned non-nil xi")
			}
			return
		}
		if len(xi) != suiv1853.XiSeedLen {
			t.Fatalf("xi length = %d, want %d", len(xi), suiv1853.XiSeedLen)
		}
		again, err := suiv1853.DeriveSeed(seed, path)
		if err != nil || !bytes.Equal(xi, again) {
			t.Fatal("derivation is not deterministic")
		}
	})
}
