package keyring

import (
	"errors"
	"testing"
)

// TestUnmarshalEntryRejectsBadJSON proves unmarshalEntry wraps a JSON
// parse error with ErrCorrupt.
func TestUnmarshalEntryRejectsBadJSON(t *testing.T) {
	t.Parallel()
	_, err := unmarshalEntry([]byte("{not json"))
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("err = %v, want ErrCorrupt", err)
	}
}

// TestUnmarshalEntryRejectsBadVersion proves a wrong version string
// returns ErrCorrupt even when the JSON itself is well-formed.
func TestUnmarshalEntryRejectsBadVersion(t *testing.T) {
	t.Parallel()
	_, err := unmarshalEntry([]byte(`{"version":42,"metadata":{},"sealed":{}}`))
	if !errors.Is(err, ErrCorrupt) {
		t.Fatalf("err = %v, want ErrCorrupt", err)
	}
}

// TestSchemeFromStringBad proves an unrecognised scheme name is
// ErrCorrupt.
func TestSchemeFromStringBad(t *testing.T) {
	t.Parallel()
	if _, err := schemeFromString("NOT-A-SCHEME"); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("err = %v, want ErrCorrupt", err)
	}
}
