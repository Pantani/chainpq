package nearnep649

import (
	"bytes"
	"errors"
	"testing"

	"github.com/Pantani/chainpq"
)

func TestDerivePathSeedLength(t *testing.T) {
	path := NEARAccountPath(0)
	for _, n := range []int{0, 15, 65, 128} {
		if _, err := derivePath(make([]byte, n), path); !errors.Is(err, chainpq.ErrInvalidSeedLength) {
			t.Errorf("derivePath(seed len %d) err = %v, want ErrInvalidSeedLength", n, err)
		}
		if _, err := DeriveSeed(make([]byte, n), path); !errors.Is(err, chainpq.ErrInvalidSeedLength) {
			t.Errorf("DeriveSeed(seed len %d) err = %v, want ErrInvalidSeedLength", n, err)
		}
	}
}

func TestDerivePathBoundsAccepted(t *testing.T) {
	for _, n := range []int{seedMinLen, 32, seedMaxLen} {
		if _, err := derivePath(make([]byte, n), Path{}); err != nil {
			t.Errorf("derivePath(seed len %d) unexpected err %v", n, err)
		}
	}
}

func TestDerivePathInvalidLevel(t *testing.T) {
	seed := make([]byte, seedMaxLen)
	if _, err := derivePath(seed, Path{hardenedOffset}); !errors.Is(err, chainpq.ErrInvalidIndex) {
		t.Errorf("derivePath with 2^31 level err = %v, want ErrInvalidIndex", err)
	}
	if _, err := DeriveSeed(seed, Path{1, hardenedOffset + 5}); !errors.Is(err, chainpq.ErrInvalidIndex) {
		t.Errorf("DeriveSeed with out-of-range level err = %v, want ErrInvalidIndex", err)
	}
}

func TestMasterHalvesSized(t *testing.T) {
	n := master(make([]byte, seedMaxLen))
	defer n.zero()
	if len(n.key) != xiLen || len(n.chainCode) != chainCodeLen {
		t.Fatalf("master halves = %d/%d, want %d/%d", len(n.key), len(n.chainCode), xiLen, chainCodeLen)
	}
}

func TestDeriveHardenedDiffersByIndex(t *testing.T) {
	root := master(make([]byte, seedMaxLen))
	defer root.zero()
	a := root.deriveHardened(0)
	defer a.zero()
	b := root.deriveHardened(1)
	defer b.zero()
	if bytes.Equal(a.key, b.key) {
		t.Error("hardened children at index 0 and 1 share a key")
	}
}

func TestNodeZeroWipes(t *testing.T) {
	n := master(make([]byte, seedMaxLen))
	n.zero()
	if !allZero(n.key) || !allZero(n.chainCode) {
		t.Error("zero did not wipe node material")
	}
}

func TestSplitIWipesSource(t *testing.T) {
	src := make([]byte, 64)
	for i := range src {
		src[i] = byte(i + 1)
	}
	n := splitI(src)
	defer n.zero()
	if !allZero(src) {
		t.Error("splitI did not wipe its source buffer")
	}
	if n.key[0] != 1 || n.chainCode[0] != 33 {
		t.Errorf("splitI mis-copied halves: key[0]=%d chainCode[0]=%d", n.key[0], n.chainCode[0])
	}
}

func allZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
