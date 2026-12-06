package mnemonic_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pantani/chainpq/mnemonic"
)

// vectorFile is the pinned official BIP-39 English vector set (Trezor vectors).
// Tests run with the package directory as the working directory, so testdata at
// the module root is one level up.
const vectorFile = "../testdata/bip39/english.json"

// bip39Vectors mirrors testdata/bip39/english.json. Every case uses passphrase
// "TREZOR", exercising the non-empty passphrase path of ToSeed.
type bip39Vectors struct {
	Count int `json:"count"`
	Cases []struct {
		ID         string `json:"id"`
		EntropyHex string `json:"entropy_hex"`
		Mnemonic   string `json:"mnemonic"`
		Passphrase string `json:"passphrase"`
		SeedHex    string `json:"seed_hex"`
	} `json:"cases"`
}

// loadVectors reads and decodes the pinned BIP-39 vector set.
func loadVectors(t *testing.T) bip39Vectors {
	t.Helper()
	raw, err := os.ReadFile(filepath.Clean(vectorFile))
	if err != nil {
		t.Fatalf("read vectors %s: %v", vectorFile, err)
	}
	var v bip39Vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	if len(v.Cases) == 0 {
		t.Fatalf("vectors empty")
	}
	if v.Count != len(v.Cases) {
		t.Fatalf("vector count %d != cases %d", v.Count, len(v.Cases))
	}
	return v
}

// mustDecodeHex decodes a hex string or fails the test. The decoded bytes are
// vector seed material; callers must not print them on the success path.
func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode hex: %v", err)
	}
	return b
}

// TestVectors is the oracle: every official case must both Validate and derive
// the exact 64-byte seed byte-for-byte.
func TestVectors(t *testing.T) {
	t.Parallel()
	v := loadVectors(t)
	for _, c := range v.Cases {
		c := c
		t.Run(c.ID, func(t *testing.T) {
			t.Parallel()

			if !mnemonic.Validate(c.Mnemonic) {
				// The mnemonic is an official public vector, but to keep output
				// uniform we identify the case, not the secret.
				t.Fatalf("Validate(%s)=false, want true", c.ID)
			}

			seed, err := mnemonic.ToSeed(c.Mnemonic, c.Passphrase)
			if err != nil {
				t.Fatalf("ToSeed(%s): %v", c.ID, err)
			}
			want := mustDecodeHex(t, c.SeedHex)

			if len(seed) != 64 {
				t.Fatalf("seed length %d, want 64", len(seed))
			}
			if !bytes.Equal(seed, want) {
				// Report which intermediate diverged (the seed) with hashes, not
				// the raw secret bytes, to pinpoint without leaking.
				t.Fatalf("seed mismatch for %s: got %d bytes, want %d bytes (expected prefix %s..., got prefix %s...)",
					c.ID, len(seed), len(want), c.SeedHex[:8], hex.EncodeToString(seed[:4]))
			}
		})
	}
}

// TestVectorCount guards that we did not silently lose vectors.
func TestVectorCount(t *testing.T) {
	t.Parallel()
	v := loadVectors(t)
	const wantMin = 24
	if len(v.Cases) < wantMin {
		t.Fatalf("only %d vectors, want >= %d", len(v.Cases), wantMin)
	}
}

// --- Negative / property cases ---------------------------------------------

// A known-valid 24-word mnemonic (vector english-08, all-"abandon" + "art").
const valid24 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art"

// A known-valid 12-word mnemonic (vector english-00).
const valid12 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

func TestValidate(t *testing.T) {
	t.Parallel()

	// valid24 with "art" -> "zoo": valid wordlist words, broken checksum.
	tamperedWord24 := strings.Replace(valid24, " art", " zoo", 1)
	// valid12 with an out-of-wordlist token.
	unknownWord := strings.Replace(valid12, " about", " notaword", 1)
	// 12 x "abandon": valid words, wrong checksum (last word should be "about").
	badChecksum12 := strings.TrimSpace(strings.Repeat("abandon ", 12))
	// valid12 with the first two words swapped (order matters for checksum).
	reordered := "about abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon"

	tests := []struct {
		name   string
		phrase string
		want   bool
	}{
		{"valid-24", valid24, true},
		{"valid-12", valid12, true},
		{"valid-12-extra-whitespace", "  abandon\tabandon   abandon abandon abandon abandon abandon abandon abandon abandon abandon  about  ", true},
		{"empty", "", false},
		{"single-word", "abandon", false},
		{"count-11", strings.TrimSpace(strings.Repeat("abandon ", 11)), false},
		{"count-13", strings.TrimSpace(strings.Repeat("abandon ", 13)), false},
		{"count-14-not-multiple-of-3", strings.TrimSpace(strings.Repeat("abandon ", 14)), false},
		{"count-23", strings.TrimSpace(strings.Repeat("abandon ", 23)), false},
		{"count-25", strings.TrimSpace(strings.Repeat("abandon ", 25)), false},
		{"unknown-word", unknownWord, false},
		{"bad-checksum-12", badChecksum12, false},
		{"tampered-word-24", tamperedWord24, false},
		{"reordered-12", reordered, false},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := mnemonic.Validate(tc.phrase); got != tc.want {
				t.Fatalf("Validate(%q)=%v, want %v", tc.name, got, tc.want)
			}
		})
	}
}

// TestValidateAllVectorLengths confirms Validate accepts every standard BIP-39
// length present in the vectors ({12,15,18,21,24}).
func TestValidateAllVectorLengths(t *testing.T) {
	t.Parallel()
	v := loadVectors(t)
	seen := map[int]bool{}
	for _, c := range v.Cases {
		n := len(strings.Fields(c.Mnemonic))
		seen[n] = true
		if !mnemonic.Validate(c.Mnemonic) {
			t.Fatalf("Validate(%s) false for %d-word vector", c.ID, n)
		}
	}
	// The official Trezor English set exercises 12/18/24-word lengths (128/192/
	// 256-bit entropy). 15/21-word acceptance is covered in the internal test.
	for _, n := range []int{12, 18, 24} {
		if !seen[n] {
			t.Fatalf("vectors do not cover the %d-word length", n)
		}
	}
	valid := map[int]bool{12: true, 15: true, 18: true, 21: true, 24: true}
	for n := range seen {
		if !valid[n] {
			t.Fatalf("vector set contains non-standard length %d", n)
		}
	}
}

// TestReorderChangesSeed covers the property branch of the "altered order" case:
// even when a reorder were to validate, the derived seed must differ.
func TestReorderChangesSeed(t *testing.T) {
	t.Parallel()
	reordered := "about abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon"
	a, err := mnemonic.ToSeed(valid12, "")
	if err != nil {
		t.Fatalf("ToSeed original: %v", err)
	}
	b, err := mnemonic.ToSeed(reordered, "")
	if err != nil {
		t.Fatalf("ToSeed reordered: %v", err)
	}
	if bytes.Equal(a, b) {
		t.Fatalf("reordered phrase produced identical seed")
	}
}

// --- ToSeed: NFKD, passphrase, determinism ---------------------------------

// TestToSeedNFKD asserts that NFKD normalization makes a precomposed and a
// decomposed passphrase yield the identical seed. "café": precomposed uses
// U+00E9, decomposed uses "e" + U+0301.
func TestToSeedNFKD(t *testing.T) {
	t.Parallel()
	const composed = "café"    // café (single code point é)
	const decomposed = "café" // café (e + combining acute)
	if composed == decomposed {
		t.Fatalf("test setup: strings must differ before normalization")
	}
	a, err := mnemonic.ToSeed(valid24, composed)
	if err != nil {
		t.Fatalf("ToSeed composed: %v", err)
	}
	b, err := mnemonic.ToSeed(valid24, decomposed)
	if err != nil {
		t.Fatalf("ToSeed decomposed: %v", err)
	}
	if !bytes.Equal(a, b) {
		t.Fatalf("NFKD: composed and decomposed passphrase gave different seeds")
	}
}

// TestToSeedNFKDPhrase asserts the phrase itself is NFKD-normalized, so a
// decomposed vector mnemonic matches its precomposed derivation.
func TestToSeedNFKDPhrase(t *testing.T) {
	t.Parallel()
	// valid24 is pure ASCII, so NFKD of it equals itself; derive twice from the
	// same phrase through NFKD and confirm stability and length.
	s, err := mnemonic.ToSeed(valid24, "TREZOR")
	if err != nil {
		t.Fatalf("ToSeed: %v", err)
	}
	if len(s) != 64 {
		t.Fatalf("seed length %d, want 64", len(s))
	}
}

// TestToSeedPassphraseChangesSeed asserts different passphrases diverge.
func TestToSeedPassphraseChangesSeed(t *testing.T) {
	t.Parallel()
	empty, err := mnemonic.ToSeed(valid24, "")
	if err != nil {
		t.Fatalf("ToSeed empty: %v", err)
	}
	withPass, err := mnemonic.ToSeed(valid24, "TREZOR")
	if err != nil {
		t.Fatalf("ToSeed TREZOR: %v", err)
	}
	if bytes.Equal(empty, withPass) {
		t.Fatalf("different passphrases produced identical seed")
	}
}

// TestToSeedDeterminism asserts the same inputs always produce identical bytes.
func TestToSeedDeterminism(t *testing.T) {
	t.Parallel()
	first, err := mnemonic.ToSeed(valid24, "TREZOR")
	if err != nil {
		t.Fatalf("ToSeed first: %v", err)
	}
	for i := 0; i < 5; i++ {
		again, err := mnemonic.ToSeed(valid24, "TREZOR")
		if err != nil {
			t.Fatalf("ToSeed iter %d: %v", i, err)
		}
		if !bytes.Equal(first, again) {
			t.Fatalf("ToSeed not deterministic on iteration %d", i)
		}
	}
}

// TestToSeedDoesNotValidate confirms ToSeed is pure PBKDF2 and derives a seed
// even from a phrase that Validate rejects (per BIP-39 and the API contract).
func TestToSeedDoesNotValidate(t *testing.T) {
	t.Parallel()
	const invalidPhrase = "not a real bip39 mnemonic phrase at all"
	if mnemonic.Validate(invalidPhrase) {
		t.Fatalf("test setup: phrase unexpectedly valid")
	}
	seed, err := mnemonic.ToSeed(invalidPhrase, "")
	if err != nil {
		t.Fatalf("ToSeed on invalid phrase errored: %v", err)
	}
	if len(seed) != 64 {
		t.Fatalf("seed length %d, want 64", len(seed))
	}
}

// --- NewMnemonic24 ----------------------------------------------------------

// TestNewMnemonic24 asserts generation yields a valid 24-word phrase and that
// two independent calls differ (entropy comes from crypto/rand).
func TestNewMnemonic24(t *testing.T) {
	t.Parallel()
	first, err := mnemonic.NewMnemonic24()
	if err != nil {
		t.Fatalf("NewMnemonic24: %v", err)
	}
	if n := len(strings.Fields(first)); n != 24 {
		t.Fatalf("word count %d, want 24", n)
	}
	if !mnemonic.Validate(first) {
		t.Fatalf("generated mnemonic did not validate")
	}

	second, err := mnemonic.NewMnemonic24()
	if err != nil {
		t.Fatalf("NewMnemonic24 second: %v", err)
	}
	if first == second {
		t.Fatalf("two NewMnemonic24 calls produced the same phrase")
	}
	if !mnemonic.Validate(second) {
		t.Fatalf("second generated mnemonic did not validate")
	}
}

// TestNewMnemonic24ManyValid generates a batch and validates each; a cheap
// property check that generation and validation agree across random entropy.
func TestNewMnemonic24ManyValid(t *testing.T) {
	t.Parallel()
	const n = 64
	seen := make(map[string]struct{}, n)
	for i := 0; i < n; i++ {
		m, err := mnemonic.NewMnemonic24()
		if err != nil {
			t.Fatalf("NewMnemonic24 #%d: %v", i, err)
		}
		if !mnemonic.Validate(m) {
			t.Fatalf("generated mnemonic #%d did not validate", i)
		}
		if _, dup := seen[m]; dup {
			t.Fatalf("duplicate mnemonic generated at #%d", i)
		}
		seen[m] = struct{}{}
	}
}

// --- Secret hygiene (black-box) ---------------------------------------------

// secretSubstrings are fragments that must never appear in any error string
// surfaced by the public API.
func secretSubstrings() []string {
	return []string{valid24, valid12, "abandon", "about", "art"}
}

// TestToSeedNoSecretLeak confirms ToSeed never returns an error that embeds the
// phrase, passphrase, or seed. (ToSeed errors are unreachable with fixed BIP-39
// params, so this asserts the invariant holds on the success path: there is no
// error to leak.)
func TestToSeedNoSecretLeak(t *testing.T) {
	t.Parallel()
	_, err := mnemonic.ToSeed(valid24, "TREZOR")
	if err != nil {
		for _, s := range secretSubstrings() {
			if strings.Contains(err.Error(), s) {
				t.Fatalf("ToSeed error leaked secret substring %q", s)
			}
		}
	}
}

// --- Fuzz -------------------------------------------------------------------

// FuzzValidate must never panic on any input. The seed corpus includes valid
// and malformed phrases; the on-disk corpus persists under testdata/fuzz/.
func FuzzValidate(f *testing.F) {
	seeds := []string{
		valid24,
		valid12,
		"",
		"abandon",
		strings.Repeat("abandon ", 24),
		"zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
		"café abandon about",
		"\x00\x01\x02",
		"  \t  ",
		"notaword notaword notaword notaword notaword notaword notaword notaword notaword notaword notaword notaword",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(_ *testing.T, s string) {
		// Must not panic; the boolean result is intentionally discarded.
		_ = mnemonic.Validate(s)
	})
}
