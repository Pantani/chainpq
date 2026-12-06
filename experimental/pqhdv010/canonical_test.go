package pqhdv010_test

import (
	"bytes"
	"testing"

	"github.com/Pantani/chainpq/experimental/pqhdv010"
)

// TestMnemonicWhitespaceCanonicalized: separator and padding differences in the
// phrase must not change the derived xi, because the phrase is canonicalized
// (NFKD, whitespace split, single-space join) before BIP-39 seed derivation.
func TestMnemonicWhitespaceCanonicalized(t *testing.T) {
	t.Parallel()
	want, err := pqhdv010.DeriveMLDSA65Seed(valid24, "", baseParams())
	if err != nil {
		t.Fatalf("canonical derive: %v", err)
	}
	variants := map[string]string{
		"leading space":    " " + valid24,
		"trailing newline": valid24 + "\n",
		"tab separator":    replaceFirstSpace(valid24, "\t"),
		"double spaces":    replaceFirstSpace(valid24, "   "),
	}
	for name, phrase := range variants {
		got, err := pqhdv010.DeriveMLDSA65Seed(phrase, "", baseParams())
		if err != nil {
			t.Fatalf("%s: derive: %v", name, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("%s: xi differs from canonical phrase", name)
		}
	}
}

// TestPassphraseWhitespaceNotCanonicalized: the passphrase is passed through
// unchanged, so a trailing space in it must still produce a different xi.
func TestPassphraseWhitespaceNotCanonicalized(t *testing.T) {
	t.Parallel()
	plain, err := pqhdv010.DeriveMLDSA65Seed(valid24, "x", baseParams())
	if err != nil {
		t.Fatalf("plain passphrase: %v", err)
	}
	spaced, err := pqhdv010.DeriveMLDSA65Seed(valid24, "x ", baseParams())
	if err != nil {
		t.Fatalf("spaced passphrase: %v", err)
	}
	if bytes.Equal(plain, spaced) {
		t.Fatal("passphrase whitespace was canonicalized; it must be kept verbatim")
	}
}

// replaceFirstSpace swaps the first ASCII space in s for sep.
func replaceFirstSpace(s, sep string) string {
	for i := range len(s) {
		if s[i] == ' ' {
			return s[:i] + sep + s[i+1:]
		}
	}
	return s
}
