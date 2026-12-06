package derivation_test

import (
	"errors"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/derivation"
)

// overHardened is the first value outside a hardened path level, [0, 2^31).
const overHardened = uint32(1) << 31

func TestSchemeValid(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		scheme derivation.Scheme
		want   bool
	}{
		{"mldsa44", derivation.MLDSA44, true},
		{"mldsa65", derivation.MLDSA65, true},
		{"mldsa87", derivation.MLDSA87, true},
		{"zero", derivation.Scheme(0), false},
		{"below-mldsa44", derivation.Scheme(199), false},
		{"above-mldsa87", derivation.Scheme(203), false},
		{"slhdsa-no-backend", derivation.Scheme(300), false},
		{"fndsa-reserved", derivation.Scheme(400), false},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := tc.scheme.Valid(); got != tc.want {
				t.Fatalf("Valid() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestSchemeString(t *testing.T) {
	t.Parallel()
	tests := []struct {
		scheme derivation.Scheme
		want   string
	}{
		{derivation.MLDSA44, "ML-DSA-44"},
		{derivation.MLDSA65, "ML-DSA-65"},
		{derivation.MLDSA87, "ML-DSA-87"},
		{derivation.Scheme(203), "Scheme(203)"},
		{derivation.Scheme(0), "Scheme(0)"},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.want, func(t *testing.T) {
			t.Parallel()
			if got := tc.scheme.String(); got != tc.want {
				t.Fatalf("String() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestParamsValidate(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		params  derivation.Params
		wantErr error
	}{
		{"valid-zero", derivation.Params{Scheme: derivation.MLDSA65}, nil},
		{
			"valid-max",
			derivation.Params{
				CoinType: overHardened - 1,
				Scheme:   derivation.MLDSA65,
				Account:  overHardened - 1,
				Index:    overHardened - 1,
			},
			nil,
		},
		{"valid-scope", derivation.Params{CoinType: 60, Scheme: derivation.MLDSA65, Account: 1, Index: 7}, nil},
		{"valid-mldsa44", derivation.Params{CoinType: 60, Scheme: derivation.MLDSA44, Account: 1, Index: 7}, nil},
		{"valid-mldsa87", derivation.Params{CoinType: 60, Scheme: derivation.MLDSA87, Account: 1, Index: 7}, nil},
		{"unsupported-scheme", derivation.Params{Scheme: derivation.Scheme(199)}, chainpq.ErrUnsupportedScheme},
		{"coin-over", derivation.Params{CoinType: overHardened, Scheme: derivation.MLDSA65}, chainpq.ErrInvalidIndex},
		{"account-over", derivation.Params{Scheme: derivation.MLDSA65, Account: overHardened}, chainpq.ErrInvalidIndex},
		{"index-over", derivation.Params{Scheme: derivation.MLDSA65, Index: overHardened}, chainpq.ErrInvalidIndex},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := tc.params.Validate()
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Validate() = %v, want %v", err, tc.wantErr)
			}
		})
	}
}
