package slip10mldsa

import (
	"bytes"
	"errors"
	"testing"

	"github.com/Pantani/chainpq"
)

func TestDerivePathSeedLength(t *testing.T) {
	for _, n := range []int{0, 15, 65, 128} {
		if _, err := DerivePath(make([]byte, n), Path{44, 397, 0}); !errors.Is(err, chainpq.ErrInvalidSeedLength) {
			t.Errorf("DerivePath(seed len %d) err = %v, want ErrInvalidSeedLength", n, err)
		}
		if _, err := DeriveSeed(make([]byte, n), Path{44, 397, 0}); !errors.Is(err, chainpq.ErrInvalidSeedLength) {
			t.Errorf("DeriveSeed(seed len %d) err = %v, want ErrInvalidSeedLength", n, err)
		}
	}
}

func TestDerivePathBoundsAccepted(t *testing.T) {
	for _, n := range []int{SeedMinLen, 32, SeedMaxLen} {
		leaf, err := DerivePath(make([]byte, n), Path{})
		if err != nil {
			t.Errorf("DerivePath(seed len %d) unexpected err %v", n, err)
			continue
		}
		leaf.Zero()
	}
}

func TestDerivePathInvalidLevel(t *testing.T) {
	seed := make([]byte, SeedMaxLen)
	if _, err := DerivePath(seed, Path{HardenedOffset}); !errors.Is(err, chainpq.ErrInvalidIndex) {
		t.Errorf("DerivePath with 2^31 level err = %v, want ErrInvalidIndex", err)
	}
	if _, err := DeriveSeed(seed, Path{1, HardenedOffset + 5}); !errors.Is(err, chainpq.ErrInvalidIndex) {
		t.Errorf("DeriveSeed with out-of-range level err = %v, want ErrInvalidIndex", err)
	}
}

func TestDeriveSeedReturnsXi(t *testing.T) {
	seed := make([]byte, SeedMaxLen)
	leaf, err := DerivePath(seed, Path{0})
	if err != nil {
		t.Fatalf("DerivePath: %v", err)
	}
	defer leaf.Zero()
	xi, err := DeriveSeed(seed, Path{0})
	if err != nil {
		t.Fatalf("DeriveSeed: %v", err)
	}
	if len(xi) != XiLen {
		t.Fatalf("xi length = %d, want %d", len(xi), XiLen)
	}
	if !bytes.Equal(xi, leaf.Key()) {
		t.Error("DeriveSeed xi differs from DerivePath node key")
	}
}

func TestMasterHalvesSized(t *testing.T) {
	n := master(make([]byte, SeedMaxLen))
	defer n.Zero()
	if len(n.Key()) != XiLen || len(n.ChainCode()) != ChainCodeLen {
		t.Fatalf("master halves = %d/%d, want %d/%d", len(n.Key()), len(n.ChainCode()), XiLen, ChainCodeLen)
	}
}

func TestDeriveHardenedDiffersByIndex(t *testing.T) {
	root := master(make([]byte, SeedMaxLen))
	defer root.Zero()
	a := root.deriveHardened(0)
	defer a.Zero()
	b := root.deriveHardened(1)
	defer b.Zero()
	if bytes.Equal(a.Key(), b.Key()) {
		t.Error("hardened children at index 0 and 1 share a key")
	}
}

func TestNodeZeroWipes(t *testing.T) {
	n := master(make([]byte, SeedMaxLen))
	n.Zero()
	if !allZero(n.Key()) || !allZero(n.ChainCode()) {
		t.Error("Zero did not wipe node material")
	}
}

func TestSplitIWipesSource(t *testing.T) {
	src := make([]byte, 64)
	for i := range src {
		src[i] = byte(i + 1)
	}
	n := splitI(src)
	defer n.Zero()
	if !allZero(src) {
		t.Error("splitI did not wipe its source buffer")
	}
	if n.Key()[0] != 1 || n.ChainCode()[0] != 33 {
		t.Errorf("splitI mis-copied halves: key[0]=%d chainCode[0]=%d", n.Key()[0], n.ChainCode()[0])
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
