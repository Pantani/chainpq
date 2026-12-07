package signature

import (
	"errors"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/derivation"
)

func TestSizes(t *testing.T) {
	cases := []struct {
		scheme   derivation.Scheme
		pub, sig int
	}{
		{derivation.MLDSA44, 1312, 2420},
		{derivation.MLDSA65, 1952, 3309},
		{derivation.MLDSA87, 2592, 4627},
	}
	for _, tc := range cases {
		t.Run(tc.scheme.String(), func(t *testing.T) {
			pub, sig, err := Sizes(tc.scheme)
			if err != nil {
				t.Fatalf("Sizes(%s): %v", tc.scheme, err)
			}
			if pub != tc.pub || sig != tc.sig {
				t.Fatalf("Sizes(%s) = %d/%d, want %d/%d", tc.scheme, pub, sig, tc.pub, tc.sig)
			}
		})
	}
}

func TestSizesUnsupportedScheme(t *testing.T) {
	if _, _, err := Sizes(derivation.Scheme(999)); !errors.Is(err, chainpq.ErrUnsupportedScheme) {
		t.Fatalf("want ErrUnsupportedScheme, got %v", err)
	}
}
