package slip10mldsa_test

import (
	"errors"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/internal/slip10mldsa"
)

func TestParsePathValid(t *testing.T) {
	cases := map[string]slip10mldsa.Path{
		"m":                      {},
		"m/44'/397'/0'":          {44, 397, 0},
		"m/0h/1h/2h":             {0, 1, 2},
		"m/94'/784'/2147483647'": {94, 784, 2147483647},
	}
	for in, want := range cases {
		t.Run(in, func(t *testing.T) {
			got, err := slip10mldsa.ParsePath(in)
			if err != nil {
				t.Fatalf("ParsePath(%q): %v", in, err)
			}
			if len(got) != len(want) {
				t.Fatalf("len = %d, want %d", len(got), len(want))
			}
			for i := range want {
				if got[i] != want[i] {
					t.Errorf("level %d = %d, want %d", i, got[i], want[i])
				}
			}
		})
	}
}

func TestParsePathInvalid(t *testing.T) {
	cases := map[string]string{
		"no m prefix":      "44'/397'/0'",
		"unhardened level": "m/44'/397'/0",
		"non-numeric":      "m/xx'",
		"overflow":         "m/2147483648'",
		"empty string":     "",
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := slip10mldsa.ParsePath(in); !errors.Is(err, chainpq.ErrInvalidIndex) {
				t.Errorf("ParsePath(%q) err = %v, want ErrInvalidIndex", in, err)
			}
		})
	}
}

func TestPathValidate(t *testing.T) {
	if err := (slip10mldsa.Path{0, 1, slip10mldsa.MaxIndex}).Validate(); err != nil {
		t.Errorf("in-range path: %v", err)
	}
	if err := (slip10mldsa.Path{0, slip10mldsa.HardenedOffset}).Validate(); !errors.Is(err, chainpq.ErrInvalidIndex) {
		t.Errorf("out-of-range path err = %v, want ErrInvalidIndex", err)
	}
}
