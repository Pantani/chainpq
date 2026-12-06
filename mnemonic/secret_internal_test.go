package mnemonic

import (
	"errors"
	"strings"
	"testing"

	"github.com/Pantani/chainpq"
)

// These white-box tests reach the internal error-returning validator so we can
// assert both that every defect wraps chainpq.ErrInvalidMnemonic (errors.Is)
// and that no error string ever reveals the offending word, phrase, or any
// secret material.

const internalValid12 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

// TestValidateErrorWrapping covers each validate error branch and confirms the
// sentinel is wrapped so higher-level callers can branch with errors.Is.
func TestValidateErrorWrapping(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		phrase string
	}{
		{"word-count", "abandon abandon abandon"},
		{"unknown-word", "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon SUPERSECRETSEEDWORD"},
		{"bad-checksum", strings.TrimSpace(strings.Repeat("abandon ", 12))},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := validate(tc.phrase)
			if err == nil {
				t.Fatalf("validate(%q) = nil, want error", tc.name)
			}
			if !errors.Is(err, chainpq.ErrInvalidMnemonic) {
				t.Fatalf("validate(%q) error does not wrap ErrInvalidMnemonic: %v", tc.name, err)
			}
		})
	}
}

// TestValidateValidReturnsNil confirms the happy path returns nil, which backs
// Validate == true.
func TestValidateValidReturnsNil(t *testing.T) {
	t.Parallel()
	if err := validate(internalValid12); err != nil {
		t.Fatalf("validate(valid) = %v, want nil", err)
	}
}

// TestErrorNoSecretLeak asserts the validation error for an unknown word never
// contains that word (it is treated as potential secret material), nor the full
// phrase.
func TestErrorNoSecretLeak(t *testing.T) {
	t.Parallel()
	const marker = "SUPERSECRETSEEDWORD"
	phrase := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon " + marker
	err := validate(phrase)
	if err == nil {
		t.Fatalf("expected error for unknown word")
	}
	msg := err.Error()
	if strings.Contains(msg, marker) {
		t.Fatalf("error leaked the offending word: %q", msg)
	}
	if strings.Contains(msg, phrase) {
		t.Fatalf("error leaked the full phrase: %q", msg)
	}
}

// TestChecksumBoundaryLengths exercises the checksum path across every standard
// length using the known-valid all-"abandon"-prefix vectors, confirming the
// per-length checksum-bit arithmetic in verifyChecksum.
func TestChecksumBoundaryLengths(t *testing.T) {
	t.Parallel()
	// Canonical all-"abandon" + terminal-word vectors for each length.
	valids := map[int]string{
		12: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
		15: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon address",
		18: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon agent",
		21: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon admit",
		24: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
	}
	for n, phrase := range valids {
		n, phrase := n, phrase
		t.Run(lengthName(n), func(t *testing.T) {
			t.Parallel()
			if got := len(strings.Fields(phrase)); got != n {
				t.Fatalf("setup: %d words, want %d", got, n)
			}
			if err := validate(phrase); err != nil {
				t.Fatalf("validate(%d-word) = %v, want nil", n, err)
			}
			// Flip the terminal word to another valid word -> checksum breaks.
			broken := replaceLastWord(phrase, "abandon")
			if validate(broken) == nil {
				t.Fatalf("%d-word broken-checksum phrase validated", n)
			}
		})
	}
}

func lengthName(n int) string {
	switch n {
	case 12:
		return "len-12"
	case 15:
		return "len-15"
	case 18:
		return "len-18"
	case 21:
		return "len-21"
	default:
		return "len-24"
	}
}

func replaceLastWord(phrase, with string) string {
	words := strings.Fields(phrase)
	words[len(words)-1] = with
	return strings.Join(words, " ")
}
