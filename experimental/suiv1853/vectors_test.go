package suiv1853_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/experimental/suiv1853"
	"github.com/Pantani/chainpq/mnemonic"
)

// suiVectors mirrors testdata/sui-mainnet-v1.85.3/vectors.json. The cases are
// Sui's own CLI keystore vectors; see that directory's PROVENANCE.json.
type suiVectors struct {
	DefaultPath   string   `json:"default_path"`
	SiblingPath   string   `json:"sibling_path"`
	RejectedPaths []string `json:"rejected_paths"`
	Cases         []struct {
		Mnemonic   string `json:"mnemonic"`
		SuiPrivKey string `json:"suiprivkey"`
		Address    string `json:"address"`
	} `json:"cases"`
}

func loadSuiVectors(t *testing.T) suiVectors {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "sui-mainnet-v1.85.3", "vectors.json"))
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var v suiVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	if len(v.Cases) != 3 {
		t.Fatalf("expected 3 cases, got %d", len(v.Cases))
	}
	return v
}

// bech32Payload decodes the data part of a bech32 string to 8-bit bytes. It does
// not verify the checksum: the test cross-checks the decoded seed against
// chainpq's own derivation, which is a stronger end-to-end check than the
// checksum, and chainpq intentionally has no bech32 encoder of its own.
func bech32Payload(t *testing.T, s string) []byte {
	t.Helper()
	const charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	i := strings.LastIndexByte(s, '1')
	if i < 0 || len(s)-i-1 < 6 {
		t.Fatalf("not a bech32 string: %q", s)
	}
	data := s[i+1 : len(s)-6]
	var acc, bits uint
	var out []byte
	for _, c := range data {
		v := strings.IndexRune(charset, c)
		if v < 0 {
			t.Fatalf("bad bech32 char %q", c)
		}
		acc = acc<<5 | uint(v)
		bits += 5
		if bits >= 8 {
			bits -= 8
			out = append(out, byte(acc>>bits))
		}
	}
	return out
}

// TestSuiMnemonicVectors is the Sui parity proof: for every upstream case,
// chainpq derives the same 32-byte seed the Sui CLI stores in its suiprivkey
// and the same address. Sui's stack shares no code with chainpq, so a match is
// independent evidence of parity.
func TestSuiMnemonicVectors(t *testing.T) {
	v := loadSuiVectors(t)
	path, err := suiv1853.ParsePath(v.DefaultPath)
	if err != nil {
		t.Fatalf("parse default path: %v", err)
	}
	for _, c := range v.Cases {
		seed, err := mnemonic.ToSeed(c.Mnemonic, "")
		if err != nil {
			t.Fatalf("%s...: seed: %v", c.Mnemonic[:12], err)
		}
		xi, err := suiv1853.DeriveSeed(seed, path)
		if err != nil {
			t.Fatalf("%s...: derive: %v", c.Mnemonic[:12], err)
		}
		blob := bech32Payload(t, c.SuiPrivKey)
		if len(blob) != 1+suiv1853.XiSeedLen || blob[0] != suiv1853.SchemeFlag {
			t.Fatalf("%s...: suiprivkey shape len=%d flag=%#x", c.Mnemonic[:12], len(blob), blob[0])
		}
		if !bytes.Equal(blob[1:], xi) {
			t.Errorf("%s...: derived seed != suiprivkey payload", c.Mnemonic[:12])
		}
		key, err := suiv1853.DeriveKey(c.Mnemonic, "", path)
		if err != nil {
			t.Fatalf("%s...: derive key: %v", c.Mnemonic[:12], err)
		}
		got, err := suiv1853.AddressHex(key.PublicKey())
		if err != nil {
			t.Fatalf("%s...: address: %v", c.Mnemonic[:12], err)
		}
		if got != c.Address {
			t.Errorf("%s...: address = %s, want %s", c.Mnemonic[:12], got, c.Address)
		}
	}
}

// TestSuiSiblingAccountDiffers confirms a different account index yields a
// different address, matching Sui's own test.
func TestSuiSiblingAccountDiffers(t *testing.T) {
	v := loadSuiVectors(t)
	def, err := suiv1853.ParsePath(v.DefaultPath)
	if err != nil {
		t.Fatal(err)
	}
	sib, err := suiv1853.ParsePath(v.SiblingPath)
	if err != nil {
		t.Fatal(err)
	}
	m := v.Cases[0].Mnemonic
	a, err := suiv1853.DeriveMLDSA65Seed(m, "", def)
	if err != nil {
		t.Fatal(err)
	}
	b, err := suiv1853.DeriveMLDSA65Seed(m, "", sib)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) {
		t.Error("default and sibling account derived the same seed")
	}
}

// TestSuiRejectedPaths confirms every path Sui rejects is rejected here, with a
// chainpq.ErrInvalidIndex.
func TestSuiRejectedPaths(t *testing.T) {
	v := loadSuiVectors(t)
	for _, p := range v.RejectedPaths {
		if _, err := suiv1853.ParsePath(p); !errors.Is(err, chainpq.ErrInvalidIndex) {
			t.Errorf("ParsePath(%q) err = %v, want ErrInvalidIndex", p, err)
		}
	}
}
