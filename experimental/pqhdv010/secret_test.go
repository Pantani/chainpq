package pqhdv010_test

import (
	"strings"
	"testing"

	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/experimental/pqhdv010"
)

// secretSubstrings returns tokens that must never appear in an error string or
// any stringified value: the mnemonics, the pinned seed/entropy/xi hex, and the
// xpub/xprv markers the PQHD draft forbids exposing.
func secretSubstrings(vf vectorFile) []string {
	out := make([]string, 0, 4+4*len(vf.Cases))
	out = append(out, "xprv", "xpub", valid24, trezorMnemonic)
	for _, c := range vf.Cases {
		out = append(out, c.Seed, c.BIP85Entropy, c.Output, c.Inputs.Xi)
	}
	return out
}

func assertNoSecret(t *testing.T, where, s string, secrets []string) {
	t.Helper()
	low := strings.ToLower(s)
	for _, sec := range secrets {
		if sec == "" {
			continue
		}
		if strings.Contains(low, strings.ToLower(sec)) {
			t.Fatalf("%s leaked secret substring %q in %q", where, sec, s)
		}
	}
}

// TestErrorsNoSecretLeak: every error path must produce a message free of
// mnemonic/seed/xi material and of xpub/xprv.
func TestErrorsNoSecretLeak(t *testing.T) {
	t.Parallel()
	vf := loadVectors(t)
	secrets := secretSubstrings(vf)
	badScheme := derivation.Params{Scheme: derivation.Scheme(199)}
	badIndex := derivation.Params{Scheme: derivation.MLDSA65, Index: uint32(1) << 31}
	calls := []struct {
		name       string
		phrase     string
		passphrase string
		params     derivation.Params
	}{
		{"bad-mnemonic", "not a valid mnemonic phrase at all", valid24, baseParams()},
		{"bad-checksum", strings.Replace(valid24, "art", "abandon", 1), "", baseParams()},
		{"bad-scheme", valid24, "", badScheme},
		{"bad-index", valid24, "", badIndex},
	}
	for _, c := range calls {
		c := c
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			_, err := pqhdv010.DeriveMLDSA65Seed(c.phrase, c.passphrase, c.params)
			if err == nil {
				t.Fatal("expected an error")
			}
			assertNoSecret(t, "error", err.Error(), secrets)
		})
	}
}

// TestSchemeStringNoSecret: the only stringified type on this surface is Scheme;
// confirm neither its names nor the fallback form leak a secret or key marker.
func TestSchemeStringNoSecret(t *testing.T) {
	t.Parallel()
	vf := loadVectors(t)
	secrets := secretSubstrings(vf)
	for _, s := range []derivation.Scheme{derivation.MLDSA44, derivation.MLDSA65, derivation.MLDSA87, derivation.Scheme(0), derivation.Scheme(199)} {
		assertNoSecret(t, "Scheme.String", s.String(), secrets)
	}
}
