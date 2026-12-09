package suiv1853_test

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/experimental/suiv1853"
)

func TestDefaultAndAccountPath(t *testing.T) {
	if err := suiv1853.ValidatePath(suiv1853.DefaultPath()); err != nil {
		t.Fatalf("DefaultPath invalid: %v", err)
	}
	got := suiv1853.SuiAccountPath(3, 1, 2)
	want := suiv1853.Path{94, suiv1853.SuiCoinType, 3, 1, 2}
	if len(got) != len(want) {
		t.Fatalf("len = %d, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("level %d = %d, want %d", i, got[i], want[i])
		}
	}
}

func TestParsePathValid(t *testing.T) {
	for _, s := range []string{"m/94'/784'/0'/0'/0'", "m/94'/784'/5'/1'/9'", "m/94h/784h/0h/0h/0h"} {
		if _, err := suiv1853.ParsePath(s); err != nil {
			t.Errorf("ParsePath(%q): %v", s, err)
		}
	}
}

func TestValidatePathRejects(t *testing.T) {
	cases := map[string]suiv1853.Path{
		"too short":     {94, 784, 0, 0},
		"too long":      {94, 784, 0, 0, 0, 0},
		"wrong purpose": {44, 784, 0, 0, 0},
		"wrong coin":    {94, 60, 0, 0, 0},
		"out of range":  {94, 784, 0, 0, 0x80000000},
	}
	for name, p := range cases {
		t.Run(name, func(t *testing.T) {
			if err := suiv1853.ValidatePath(p); !errors.Is(err, chainpq.ErrInvalidIndex) {
				t.Errorf("ValidatePath err = %v, want ErrInvalidIndex", err)
			}
		})
	}
}

func TestParsePathRejectsNonHardenedAndMalformed(t *testing.T) {
	for _, s := range []string{"m/94'/784'/0'/0'/0", "94'/784'/0'/0'/0'", "m/xx'", ""} {
		if _, err := suiv1853.ParsePath(s); !errors.Is(err, chainpq.ErrInvalidIndex) {
			t.Errorf("ParsePath(%q) err = %v, want ErrInvalidIndex", s, err)
		}
	}
}

func TestDeriveSeedRejectsBadPathAndSeed(t *testing.T) {
	good := suiv1853.DefaultPath()
	if _, err := suiv1853.DeriveSeed(make([]byte, 64), suiv1853.Path{94, 784, 0}); !errors.Is(err, chainpq.ErrInvalidIndex) {
		t.Errorf("short path err = %v, want ErrInvalidIndex", err)
	}
	if _, err := suiv1853.DeriveSeed(make([]byte, 8), good); !errors.Is(err, chainpq.ErrInvalidSeedLength) {
		t.Errorf("short seed err = %v, want ErrInvalidSeedLength", err)
	}
	xi, err := suiv1853.DeriveSeed(make([]byte, 64), good)
	if err != nil {
		t.Fatalf("DeriveSeed: %v", err)
	}
	if len(xi) != suiv1853.XiSeedLen {
		t.Errorf("xi len = %d, want %d", len(xi), suiv1853.XiSeedLen)
	}
}

func TestDeriveMnemonicErrors(t *testing.T) {
	good := suiv1853.DefaultPath()
	if _, err := suiv1853.DeriveMLDSA65Seed("not a valid mnemonic phrase at all", "", good); !errors.Is(err, chainpq.ErrInvalidMnemonic) {
		t.Errorf("bad mnemonic err = %v, want ErrInvalidMnemonic", err)
	}
	if _, err := suiv1853.DeriveMLDSA65Seed("legal winner thank year wave sausage worth useful legal winner thank yellow", "", suiv1853.Path{94, 784, 0}); !errors.Is(err, chainpq.ErrInvalidIndex) {
		t.Errorf("bad path err = %v, want ErrInvalidIndex", err)
	}
	if _, err := suiv1853.DeriveKey("not valid", "", good); !errors.Is(err, chainpq.ErrInvalidMnemonic) {
		t.Errorf("DeriveKey bad mnemonic err = %v, want ErrInvalidMnemonic", err)
	}
}

func TestAddress(t *testing.T) {
	if _, err := suiv1853.Address(make([]byte, 10)); !errors.Is(err, chainpq.ErrInvalidPublicKey) {
		t.Errorf("Address short pk err = %v, want ErrInvalidPublicKey", err)
	}
	if _, err := suiv1853.AddressHex(make([]byte, 10)); !errors.Is(err, chainpq.ErrInvalidPublicKey) {
		t.Errorf("AddressHex short pk err = %v, want ErrInvalidPublicKey", err)
	}
	pub := make([]byte, suiv1853.PublicKeyLen)
	a, err := suiv1853.Address(pub)
	if err != nil {
		t.Fatalf("Address: %v", err)
	}
	h, err := suiv1853.AddressHex(pub)
	if err != nil {
		t.Fatalf("AddressHex: %v", err)
	}
	if want := "0x" + hex.EncodeToString(a[:]); h != want {
		t.Errorf("AddressHex = %s, want %s", h, want)
	}
	if !strings.HasPrefix(h, "0x") || len(h) != 2+2*suiv1853.AddressLen {
		t.Errorf("AddressHex shape wrong: %s", h)
	}
}
