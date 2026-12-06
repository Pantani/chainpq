package pqhdv010_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/experimental/pqhdv010"
)

// vectorPath is the pinned PQHD v0.1.0 ML-DSA-65 oracle (scheme 201), relative
// to this package directory.
const vectorPath = "../../testdata/pqhd-v0.1.0/201.json"

// wantCases is the exact number of official cases in 201.json (3 passphrases ×
// 3 scopes). A changed count means the vectors moved; the suite must be re-pinned.
const wantCases = 9

type vectorCase struct {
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
	PublicKeySHA256 string `json:"public_key_sha256"`
}

type vectorFile struct {
	Scheme int          `json:"scheme"`
	Name   string       `json:"name"`
	Cases  []vectorCase `json:"cases"`
}

func loadVectors(t *testing.T) vectorFile {
	t.Helper()
	raw, err := os.ReadFile(vectorPath)
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var vf vectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	return vf
}

func decodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode hex %q: %v", s, err)
	}
	return b
}

func paramsFor(c vectorCase) derivation.Params {
	return derivation.Params{
		CoinType: c.CoinType,
		Scheme:   derivation.MLDSA65,
		Account:  c.Account,
		Index:    c.Index,
	}
}

func caseName(c vectorCase) string {
	pass := c.Passphrase
	if pass == "" {
		pass = "nopass"
	}
	return c.Path + "/" + pass
}

// TestVectorXi is the oracle: every official case must derive its pinned 32-byte
// xi byte-for-byte through the public DeriveMLDSA65Seed API. 9/9 must pass.
func TestVectorXi(t *testing.T) {
	vf := loadVectors(t)
	if got := len(vf.Cases); got != wantCases {
		t.Fatalf("vector count = %d, want %d (vectors moved; re-pin)", got, wantCases)
	}
	for _, c := range vf.Cases {
		c := c
		t.Run(caseName(c), func(t *testing.T) {
			t.Parallel()
			want := decodeHex(t, c.Inputs.Xi)
			got, err := pqhdv010.DeriveMLDSA65Seed(c.Mnemonic, c.Passphrase, paramsFor(c))
			if err != nil {
				t.Fatalf("DeriveMLDSA65Seed: %v", err)
			}
			if len(got) != 32 {
				t.Fatalf("xi length = %d, want 32", len(got))
			}
			if !bytes.Equal(got, want) {
				// On mismatch, localize: the diverged field is inputs.xi (the
				// final layer). Expected/got shown only because this is a FAIL.
				t.Fatalf("xi mismatch at %s: got %x want %x", c.Path, got, want)
			}
		})
	}
}

const (
	// valid24 is the canonical all-"abandon" BIP-39 vector (case 0 mnemonic).
	valid24 = "abandon abandon abandon abandon abandon abandon abandon abandon " +
		"abandon abandon abandon abandon abandon abandon abandon abandon " +
		"abandon abandon abandon abandon abandon abandon abandon art"
	// trezorMnemonic is the second official mnemonic (cases 3-8).
	trezorMnemonic = "abandon amount liar amount expire adjust cage candy arch " +
		"gather drum bullet absurd math era live bid rhythm alien crouch " +
		"range attend journey unaware"
)

func baseParams() derivation.Params {
	return derivation.Params{CoinType: 0, Scheme: derivation.MLDSA65, Account: 0, Index: 0}
}

// TestRejectsBadMnemonic covers the ErrInvalidMnemonic branch: wrong length,
// bad checksum, non-wordlist word, reordered words, and empty input.
func TestRejectsBadMnemonic(t *testing.T) {
	words := strings.Fields(valid24)
	tests := []struct {
		name, phrase string
	}{
		{"23-words", strings.Join(words[:23], " ")},
		{"25-words", valid24 + " art"},
		{"empty", ""},
		{"bad-checksum", strings.Join(append(words[:23:23], "abandon"), " ")},
		{"non-wordlist", strings.Join(append(words[:23:23], "zzzz"), " ")},
		{"reordered", strings.Join(append([]string{"art"}, words[:23]...), " ")},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			xi, err := pqhdv010.DeriveMLDSA65Seed(tc.phrase, "", baseParams())
			if !errors.Is(err, chainpq.ErrInvalidMnemonic) {
				t.Fatalf("err = %v, want ErrInvalidMnemonic", err)
			}
			if xi != nil {
				t.Fatalf("xi = %x, want nil on rejection", xi)
			}
		})
	}
}

// TestRejectsBadParams covers Params.Validate rejection propagated through
// DeriveMLDSA65Seed: unsupported scheme and each out-of-range hardened level.
func TestRejectsBadParams(t *testing.T) {
	const over = uint32(1) << 31
	tests := []struct {
		name   string
		params derivation.Params
		want   error
	}{
		{"scheme-200", derivation.Params{Scheme: derivation.Scheme(200)}, chainpq.ErrUnsupportedScheme},
		{"scheme-202", derivation.Params{Scheme: derivation.Scheme(202)}, chainpq.ErrUnsupportedScheme},
		{"coin-over", derivation.Params{Scheme: derivation.MLDSA65, CoinType: over}, chainpq.ErrInvalidIndex},
		{"account-over", derivation.Params{Scheme: derivation.MLDSA65, Account: over}, chainpq.ErrInvalidIndex},
		{"index-over", derivation.Params{Scheme: derivation.MLDSA65, Index: over}, chainpq.ErrInvalidIndex},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			xi, err := pqhdv010.DeriveMLDSA65Seed(valid24, "", tc.params)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if xi != nil {
				t.Fatalf("xi = %x, want nil on rejection", xi)
			}
		})
	}
}

// TestDeterminism: identical inputs must yield an identical xi across
// independent constructions.
func TestDeterminism(t *testing.T) {
	t.Parallel()
	first, err := pqhdv010.DeriveMLDSA65Seed(valid24, "", baseParams())
	if err != nil {
		t.Fatalf("first derive: %v", err)
	}
	second, err := pqhdv010.DeriveMLDSA65Seed(valid24, "", baseParams())
	if err != nil {
		t.Fatalf("second derive: %v", err)
	}
	if !bytes.Equal(first, second) {
		t.Fatal("xi differs across identical derivations")
	}
}

// TestDifferentInputsDifferentXi: changing coin_type, account, index, or
// passphrase each must change the derived xi (no collisions with the base).
func TestDifferentInputsDifferentXi(t *testing.T) {
	t.Parallel()
	base, err := pqhdv010.DeriveMLDSA65Seed(valid24, "", baseParams())
	if err != nil {
		t.Fatalf("base derive: %v", err)
	}
	variants := []struct {
		name       string
		phrase     string
		passphrase string
		params     derivation.Params
	}{
		{"coin", valid24, "", derivation.Params{Scheme: derivation.MLDSA65, CoinType: 133}},
		{"account", valid24, "", derivation.Params{Scheme: derivation.MLDSA65, Account: 1}},
		{"index", valid24, "", derivation.Params{Scheme: derivation.MLDSA65, Index: 1}},
		{"passphrase", valid24, "x", baseParams()},
		{"mnemonic", trezorMnemonic, "", baseParams()},
	}
	seen := map[string]string{string(base): "base"}
	for _, v := range variants {
		v := v
		t.Run(v.name, func(t *testing.T) {
			xi, err := pqhdv010.DeriveMLDSA65Seed(v.phrase, v.passphrase, v.params)
			if err != nil {
				t.Fatalf("derive %s: %v", v.name, err)
			}
			if prev, ok := seen[string(xi)]; ok {
				t.Fatalf("xi for %s collides with %s", v.name, prev)
			}
			seen[string(xi)] = v.name
		})
	}
}

// TestRejectedIndexDoesNotAdvance: an out-of-range index must fail rather than
// silently fall back to a valid neighbouring index.
func TestRejectedIndexDoesNotAdvance(t *testing.T) {
	t.Parallel()
	valid, err := pqhdv010.DeriveMLDSA65Seed(valid24, "", baseParams())
	if err != nil {
		t.Fatalf("valid derive: %v", err)
	}
	bad := derivation.Params{Scheme: derivation.MLDSA65, Index: uint32(1) << 31}
	xi, err := pqhdv010.DeriveMLDSA65Seed(valid24, "", bad)
	if !errors.Is(err, chainpq.ErrInvalidIndex) {
		t.Fatalf("err = %v, want ErrInvalidIndex", err)
	}
	if xi != nil {
		t.Fatalf("xi = %x, want nil (must not advance to a valid index)", xi)
	}
	if bytes.Equal(xi, valid) {
		t.Fatal("rejected index produced the index-0 xi")
	}
}
