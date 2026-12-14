package pqhdv010

// Internal test: DeriveMLDSA65Seed is a deprecated wrapper that ships as
// external API until the 1.0 removal, so it must keep returning exactly what
// DeriveSeed returns. The regression lives in package pqhdv010 (not
// pqhdv010_test) on purpose: calling a deprecated symbol from the package that
// declares it does not trip staticcheck SA1019, so the wrapper can be exercised
// directly without a //nolint.

import (
	"bytes"
	"testing"

	"github.com/Pantani/chainpq/derivation"
)

// backCompatMnemonic is the canonical all-"abandon" 24-word BIP-39 vector.
const backCompatMnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon " +
	"abandon abandon abandon abandon abandon abandon abandon abandon " +
	"abandon abandon abandon abandon abandon abandon abandon art"

// TestBackCompatDeriveMLDSA65Seed invokes the deprecated DeriveMLDSA65Seed
// wrapper directly and proves it is byte-identical to DeriveSeed for the same
// inputs. Despite the "65" in its name the wrapper honors params.Scheme, so the
// equivalence is checked for every supported ML-DSA parameter set.
func TestBackCompatDeriveMLDSA65Seed(t *testing.T) {
	t.Parallel()
	for _, scheme := range []derivation.Scheme{derivation.MLDSA44, derivation.MLDSA65, derivation.MLDSA87} {
		params := derivation.Params{CoinType: 0, Scheme: scheme, Account: 0, Index: 0}

		want, err := DeriveSeed(backCompatMnemonic, "TREZOR", params)
		if err != nil {
			t.Fatalf("DeriveSeed(%v): %v", scheme, err)
		}
		got, err := DeriveMLDSA65Seed(backCompatMnemonic, "TREZOR", params)
		if err != nil {
			t.Fatalf("DeriveMLDSA65Seed(%v): %v", scheme, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("DeriveMLDSA65Seed(%v) diverged from DeriveSeed", scheme)
		}
	}
}
