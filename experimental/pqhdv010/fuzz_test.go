package pqhdv010_test

import (
	"testing"

	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/experimental/pqhdv010"
)

// FuzzDeriveMLDSA65Seed fuzzes the phrase/passphrase parsing of the public
// derivation entry point: no input may cause a panic. Params are held at a
// valid scope so the fuzzer explores the mnemonic validation and KDF path.
func FuzzDeriveMLDSA65Seed(f *testing.F) {
	seeds := []struct{ phrase, passphrase string }{
		{valid24, ""},
		{valid24, "TREZOR"},
		{trezorMnemonic, "café"},
		{"", ""},
		{"abandon", ""},
		{"not a valid mnemonic phrase at all here right now ok", ""},
	}
	for _, s := range seeds {
		f.Add(s.phrase, s.passphrase)
	}
	params := derivation.Params{Scheme: derivation.MLDSA65}
	f.Fuzz(func(_ *testing.T, phrase, passphrase string) {
		// Must never panic; a valid-but-unexpected result is fine.
		_, _ = pqhdv010.DeriveMLDSA65Seed(phrase, passphrase, params)
	})
}
