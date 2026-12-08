package nearnep649_test

import (
	"errors"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/experimental/nearnep649"
)

func TestNEARAccountPath(t *testing.T) {
	got := nearnep649.NEARAccountPath(7)
	want := nearnep649.Path{44, nearnep649.NEARCoinType, 7}
	if len(got) != len(want) {
		t.Fatalf("path length = %d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("level %d = %d, want %d", i, got[i], want[i])
		}
	}
}

func TestParsePathValid(t *testing.T) {
	cases := map[string]nearnep649.Path{
		"m":                      {},
		"m/44'/397'/0'":          {44, 397, 0},
		"m/0h/1h/2h":             {0, 1, 2},
		"m/44'/397'/2147483647'": {44, 397, 2147483647},
	}
	for in, want := range cases {
		t.Run(in, func(t *testing.T) {
			got, err := nearnep649.ParsePath(in)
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
			if _, err := nearnep649.ParsePath(in); !errors.Is(err, chainpq.ErrInvalidIndex) {
				t.Errorf("ParsePath(%q) err = %v, want ErrInvalidIndex", in, err)
			}
		})
	}
}
