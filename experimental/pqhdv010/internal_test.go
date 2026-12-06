package pqhdv010

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"

	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/mnemonic"
)

// This file is white-box (package pqhdv010): it pins each unexported derivation
// layer independently against the vector fields, so a mismatch localizes to the
// exact layer (seed / path / bip85_entropy / output / xi) rather than only the
// final xi.

const internalVectorPath = "../../testdata/pqhd-v0.1.0/201.json"

type intCase struct {
	Mnemonic     string `json:"mnemonic"`
	Passphrase   string `json:"passphrase"`
	Seed         string `json:"seed"`
	CoinType     uint32 `json:"coin_type"`
	Account      uint32 `json:"account"`
	Index        uint32 `json:"index"`
	Path         string `json:"path"`
	BIP85Entropy string `json:"bip85_entropy"`
	Output       string `json:"output"`
	Inputs       struct {
		Xi string `json:"xi"`
	} `json:"inputs"`
}

type intFile struct {
	Cases []intCase `json:"cases"`
}

func loadIntVectors(t *testing.T) intFile {
	t.Helper()
	raw, err := os.ReadFile(internalVectorPath)
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var vf intFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	return vf
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode hex: %v", err)
	}
	return b
}

func intParams(c intCase) derivation.Params {
	return derivation.Params{
		CoinType: c.CoinType,
		Scheme:   derivation.MLDSA65,
		Account:  c.Account,
		Index:    c.Index,
	}
}

func mustSeed(t *testing.T, c intCase) []byte {
	t.Helper()
	seed, err := mnemonic.ToSeed(c.Mnemonic, c.Passphrase)
	if err != nil {
		t.Fatalf("ToSeed: %v", err)
	}
	return seed
}

func mustK(t *testing.T, c intCase) []byte {
	t.Helper()
	k, err := deriveNode(mustSeed(t, c), intParams(c))
	if err != nil {
		t.Fatalf("deriveNode: %v", err)
	}
	return k
}

// formatPath renders the hardened PQHD path string from its levels for the
// path-layer comparison against the vector's "path" field.
func formatPath(levels [pathDepth]uint32) string {
	parts := make([]string, 0, pathDepth+1)
	parts = append(parts, "m")
	for _, l := range levels {
		parts = append(parts, fmt.Sprintf("%d'", l))
	}
	return strings.Join(parts, "/")
}

func pinSeed(t *testing.T, c intCase) {
	t.Helper()
	if got := mustSeed(t, c); !bytes.Equal(got, mustHex(t, c.Seed)) {
		t.Fatalf("seed layer diverged for %s", c.Path)
	}
}

func pinPath(t *testing.T, c intCase) {
	t.Helper()
	if got := formatPath(pathLevels(intParams(c))); got != c.Path {
		t.Fatalf("path layer diverged: got %q want %q", got, c.Path)
	}
}

func pinBIP85(t *testing.T, c intCase) {
	t.Helper()
	if got := bip85Entropy(mustK(t, c)); !bytes.Equal(got, mustHex(t, c.BIP85Entropy)) {
		t.Fatalf("bip85_entropy layer diverged for %s", c.Path)
	}
}

func pinOutput(t *testing.T, c intCase) {
	t.Helper()
	got, err := expandSHAKE256(bip85Entropy(mustK(t, c)), xiLen)
	if err != nil {
		t.Fatalf("expandSHAKE256: %v", err)
	}
	if !bytes.Equal(got, mustHex(t, c.Output)) {
		t.Fatalf("output (shake) layer diverged for %s", c.Path)
	}
}

func pinXi(t *testing.T, c intCase) {
	t.Helper()
	got, err := deriveXi(mustSeed(t, c), intParams(c))
	if err != nil {
		t.Fatalf("deriveXi: %v", err)
	}
	if !bytes.Equal(got, mustHex(t, c.Inputs.Xi)) {
		t.Fatalf("xi layer diverged for %s", c.Path)
	}
}

// TestIntermediatePinning pins every exposed layer of every official case.
func TestIntermediatePinning(t *testing.T) {
	for _, c := range loadIntVectors(t).Cases {
		c := c
		t.Run(c.Path+"/"+c.Passphrase, func(t *testing.T) {
			t.Parallel()
			pinSeed(t, c)
			pinPath(t, c)
			pinBIP85(t, c)
			pinOutput(t, c)
			pinXi(t, c)
		})
	}
}

// TestDeriveNodeRejectsBadSeed exercises the BIP-32 master error branch: a seed
// shorter than the BIP-32 minimum must fail with a wrapped error.
func TestDeriveNodeRejectsBadSeed(t *testing.T) {
	t.Parallel()
	_, err := deriveNode([]byte{0x01, 0x02, 0x03}, derivation.Params{Scheme: derivation.MLDSA65})
	if err == nil {
		t.Fatal("expected error for too-short seed")
	}
	if !strings.Contains(err.Error(), "bip32 master") {
		t.Fatalf("err = %v, want bip32 master context", err)
	}
}

// TestDeriveXiPropagatesNodeError confirms deriveXi surfaces a deriveNode error
// rather than panicking or returning a partial xi.
func TestDeriveXiPropagatesNodeError(t *testing.T) {
	t.Parallel()
	xi, err := deriveXi([]byte{0x01, 0x02, 0x03}, derivation.Params{Scheme: derivation.MLDSA65})
	if err == nil {
		t.Fatal("expected error")
	}
	if xi != nil {
		t.Fatalf("xi = %x, want nil", xi)
	}
}

// testMaster returns a valid BIP-32 master node for the white-box derivation
// tests, built from a fixed 32-byte seed.
func testMaster(t *testing.T) *extKey {
	t.Helper()
	master, err := newMaster(bytes.Repeat([]byte{0x24}, 32))
	if err != nil {
		t.Fatalf("newMaster: %v", err)
	}
	return master
}

// TestDeriveHardenedRejectsOutOfRangeIndex pins the guard that a logical
// hardened index must stay below 2^31: an index at the boundary is invalid and
// never silently wraps into a non-hardened child number.
func TestDeriveHardenedRejectsOutOfRangeIndex(t *testing.T) {
	t.Parallel()
	master := testMaster(t)
	defer master.zero()
	if _, err := master.deriveHardened(hardenedKeyStart); err != errInvalidChild {
		t.Fatalf("err = %v, want errInvalidChild", err)
	}
}

// TestDeriveHardenedPathPropagatesError confirms deriveHardenedPath wraps a
// child-derivation failure with its path-level context and never skips to a
// usable child. An out-of-range index at the leaf (level 5) triggers it.
func TestDeriveHardenedPathPropagatesError(t *testing.T) {
	t.Parallel()
	master := testMaster(t)
	defer master.zero()
	params := derivation.Params{Scheme: derivation.MLDSA65, Index: hardenedKeyStart}
	leaf, err := deriveHardenedPath(master, params)
	if err == nil {
		if leaf != nil {
			leaf.zero()
		}
		t.Fatal("expected error for an out-of-range leaf index")
	}
	if !strings.Contains(err.Error(), "derive path level 5") {
		t.Fatalf("err = %v, want path-level-5 context", err)
	}
}

// TestCombineRejectsOverflow pins the invalid-child branch where parse256(Il)
// is not below the group order n.
func TestCombineRejectsOverflow(t *testing.T) {
	t.Parallel()
	var kpar secp256k1.ModNScalar
	kpar.SetByteSlice(bytes.Repeat([]byte{0x11}, 32))
	if _, err := combine(bytes.Repeat([]byte{0xFF}, 32), &kpar); err != errInvalidChild {
		t.Fatalf("err = %v, want errInvalidChild", err)
	}
}

// TestCombineRejectsZero pins the invalid-child branch where the summed child
// scalar is zero: Il chosen as -kpar makes (parse256(Il) + kpar) == 0 mod n.
func TestCombineRejectsZero(t *testing.T) {
	t.Parallel()
	var kpar secp256k1.ModNScalar
	kpar.SetByteSlice(bytes.Repeat([]byte{0x11}, 32))
	var neg secp256k1.ModNScalar
	neg.NegateVal(&kpar)
	il := neg.Bytes()
	if _, err := combine(il[:], &kpar); err != errInvalidChild {
		t.Fatalf("err = %v, want errInvalidChild", err)
	}
}

// TestExpandSHAKE256 checks the SHAKE expansion is deterministic, honours the
// requested length, and handles the zero-length edge.
func TestExpandSHAKE256(t *testing.T) {
	t.Parallel()
	entropy := []byte("chainpq shake input")
	for _, n := range []int{0, 1, 32, 64} {
		n := n
		t.Run(fmt.Sprintf("n=%d", n), func(t *testing.T) {
			t.Parallel()
			a, err := expandSHAKE256(entropy, n)
			if err != nil {
				t.Fatalf("expandSHAKE256: %v", err)
			}
			if len(a) != n {
				t.Fatalf("len = %d, want %d", len(a), n)
			}
			b, _ := expandSHAKE256(entropy, n)
			if !bytes.Equal(a, b) {
				t.Fatal("expandSHAKE256 not deterministic")
			}
		})
	}
}

// TestBip85EntropyDeterministic: HMAC output is stable and 64 bytes wide.
func TestBip85EntropyDeterministic(t *testing.T) {
	t.Parallel()
	k := []byte{0x01, 0x02, 0x03, 0x04}
	a := bip85Entropy(k)
	if len(a) != 64 {
		t.Fatalf("entropy len = %d, want 64", len(a))
	}
	if !bytes.Equal(a, bip85Entropy(k)) {
		t.Fatal("bip85Entropy not deterministic")
	}
}

// TestPathLevels pins the fixed purpose/application/scheme levels and the
// caller-supplied scope ordering.
func TestPathLevels(t *testing.T) {
	t.Parallel()
	got := pathLevels(derivation.Params{CoinType: 60, Scheme: derivation.MLDSA65, Account: 1, Index: 7})
	want := [pathDepth]uint32{purpose, application, 60, uint32(derivation.MLDSA65), 1, 7}
	if got != want {
		t.Fatalf("pathLevels = %v, want %v", got, want)
	}
}

// TestWipe confirms the best-effort buffer wipe zeroes every byte.
func TestWipe(t *testing.T) {
	t.Parallel()
	b := []byte{1, 2, 3, 4, 5}
	wipe(b)
	for i, v := range b {
		if v != 0 {
			t.Fatalf("b[%d] = %d, want 0", i, v)
		}
	}
}
