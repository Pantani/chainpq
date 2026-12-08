package nearnep649_test

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/experimental/nearnep649"
	"github.com/Pantani/chainpq/experimental/pqhdv010"
	"github.com/Pantani/chainpq/mnemonic"
)

// accountVector mirrors testdata/nep-649/account_mldsa65.json: the full BIP-39
// mnemonic -> NEAR account flow for the standard "abandon ... about" mnemonic at
// m/44'/397'/0'. See testdata/nep-649/PROVENANCE.json for the independent
// cross-checks behind each field.
type accountVector struct {
	Mnemonic           string `json:"mnemonic"`
	Passphrase         string `json:"passphrase"`
	Path               string `json:"path"`
	BIP39Seed          string `json:"bip39_seed"`
	NodeSecret         string `json:"node_secret"`
	ChainCode          string `json:"chain_code"`
	PublicKey          string `json:"public_key"` // 1952-byte FIPS 204 key, no prefix
	NEARPublicKey      string `json:"near_public_key"`
	NEARAccountKeyHash string `json:"near_account_key_hash"`
}

func loadAccountVector(t *testing.T) accountVector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "nep-649", "account_mldsa65.json"))
	if err != nil {
		t.Fatalf("read account vector: %v", err)
	}
	var v accountVector
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("decode account vector: %v", err)
	}
	return v
}

// TestAccountVector proves the end-to-end BIP-39 mnemonic -> NEAR ML-DSA-65
// account parity: the BIP-39 seed anchor, the derived xi, the 1952-byte public
// key, and both NEAR string forms all match the independently cross-checked
// vector.
func TestAccountVector(t *testing.T) {
	v := loadAccountVector(t)

	// Anchor: chainpq's BIP-39 seed equals the well-known constant in the vector.
	seed, err := mnemonic.ToSeed(v.Mnemonic, v.Passphrase)
	if err != nil {
		t.Fatalf("ToSeed: %v", err)
	}
	if got := hex.EncodeToString(seed); got != v.BIP39Seed {
		t.Fatalf("bip39 seed = %s, want %s", got, v.BIP39Seed)
	}

	xi, err := nearnep649.DeriveMLDSA65Seed(v.Mnemonic, v.Passphrase, 0)
	if err != nil {
		t.Fatalf("DeriveMLDSA65Seed: %v", err)
	}
	if got := hex.EncodeToString(xi); got != v.NodeSecret {
		t.Errorf("xi = %s, want %s", got, v.NodeSecret)
	}

	key, err := nearnep649.DeriveKey(v.Mnemonic, v.Passphrase, 0)
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	pub := key.PublicKey()
	if got := hex.EncodeToString(pub); got != v.PublicKey {
		t.Errorf("public key = %s..., want %s...", got[:32], v.PublicKey[:32])
	}

	pkStr, err := nearnep649.PublicKeyString(pub)
	if err != nil {
		t.Fatalf("PublicKeyString: %v", err)
	}
	if pkStr != v.NEARPublicKey {
		t.Errorf("near public key = %s, want %s", pkStr, v.NEARPublicKey)
	}

	hash, err := nearnep649.AccountKeyHash(pub)
	if err != nil {
		t.Fatalf("AccountKeyHash: %v", err)
	}
	if hash != v.NEARAccountKeyHash {
		t.Errorf("near account key hash = %s, want %s", hash, v.NEARAccountKeyHash)
	}
}

// TestPassphraseChangesKey confirms the BIP-39 passphrase feeds through into the
// derived xi, so distinct passphrases yield distinct keys.
func TestPassphraseChangesKey(t *testing.T) {
	v := loadAccountVector(t)
	noPass, err := nearnep649.DeriveMLDSA65Seed(v.Mnemonic, "", 0)
	if err != nil {
		t.Fatalf("DeriveMLDSA65Seed no pass: %v", err)
	}
	withPass, err := nearnep649.DeriveMLDSA65Seed(v.Mnemonic, "TREZOR", 0)
	if err != nil {
		t.Fatalf("DeriveMLDSA65Seed with pass: %v", err)
	}
	if hex.EncodeToString(noPass) == hex.EncodeToString(withPass) {
		t.Error("passphrase did not change the derived xi")
	}
}

// TestAccountIndexChangesKey confirms distinct account numbers derive distinct
// keys (different hardened leaf).
func TestAccountIndexChangesKey(t *testing.T) {
	v := loadAccountVector(t)
	a0, err := nearnep649.DeriveMLDSA65Seed(v.Mnemonic, "", 0)
	if err != nil {
		t.Fatalf("account 0: %v", err)
	}
	a1, err := nearnep649.DeriveMLDSA65Seed(v.Mnemonic, "", 1)
	if err != nil {
		t.Fatalf("account 1: %v", err)
	}
	if hex.EncodeToString(a0) == hex.EncodeToString(a1) {
		t.Error("account index did not change the derived xi")
	}
}

// TestDiffersFromPQHD proves the headline property: the NEAR (NEP-649 /
// SLIP-0010) path and the PQHD (BIP-85 / SHAKE256) path derive DIFFERENT
// ML-DSA-65 xi from the same mnemonic — they are separate schemes. A random
// valid 24-word mnemonic exercises it for arbitrary entropy.
func TestDiffersFromPQHD(t *testing.T) {
	phrase, err := mnemonic.NewMnemonic24()
	if err != nil {
		t.Fatalf("new mnemonic: %v", err)
	}
	nearXi, err := nearnep649.DeriveMLDSA65Seed(phrase, "", 0)
	if err != nil {
		t.Fatalf("near derive: %v", err)
	}
	params := derivation.Params{CoinType: nearnep649.NEARCoinType, Scheme: derivation.MLDSA65, Account: 0, Index: 0}
	pqhdXi, err := pqhdv010.DeriveMLDSA65Seed(phrase, "", params)
	if err != nil {
		t.Fatalf("pqhd derive: %v", err)
	}
	if hex.EncodeToString(nearXi) == hex.EncodeToString(pqhdXi) {
		t.Error("NEAR and PQHD paths produced the same xi; they must differ")
	}
}

// TestWhitespaceCanonicalized proves a mnemonic with non-canonical whitespace —
// leading, trailing, doubled spaces, tabs, or newlines between words — derives
// the SAME xi as the canonical single-space form, rather than silently
// diverging. mnemonic.Validate accepts the padded form (it splits on fields),
// but the raw BIP-39 seed is text-sensitive, so without canonicalization the
// two forms would derive different keys.
func TestWhitespaceCanonicalized(t *testing.T) {
	v := loadAccountVector(t)
	want, err := nearnep649.DeriveMLDSA65Seed(v.Mnemonic, v.Passphrase, 0)
	if err != nil {
		t.Fatalf("canonical derive: %v", err)
	}
	fields := strings.Fields(v.Mnemonic)
	noisy := []string{
		"  " + v.Mnemonic + "  ",            // leading/trailing spaces
		strings.Join(fields, "  "),          // doubled spaces
		strings.Join(fields, "\t"),          // tab separators
		"\n" + strings.Join(fields, " \n "), // newline separators
	}
	for _, phrase := range noisy {
		got, err := nearnep649.DeriveMLDSA65Seed(phrase, v.Passphrase, 0)
		if err != nil {
			t.Fatalf("DeriveMLDSA65Seed(%q): %v", phrase, err)
		}
		if hex.EncodeToString(got) != hex.EncodeToString(want) {
			t.Errorf("non-canonical whitespace derived a different xi for %q", phrase)
		}
	}
}

func TestDeriveInvalidMnemonic(t *testing.T) {
	cases := map[string]string{
		"gibberish":    "not a valid mnemonic phrase at all",
		"bad checksum": "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon",
		"empty":        "",
	}
	for name, phrase := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := nearnep649.DeriveMLDSA65Seed(phrase, "", 0); !errors.Is(err, chainpq.ErrInvalidMnemonic) {
				t.Errorf("DeriveMLDSA65Seed(%q) err = %v, want ErrInvalidMnemonic", name, err)
			}
			if _, err := nearnep649.DeriveKey(phrase, "", 0); !errors.Is(err, chainpq.ErrInvalidMnemonic) {
				t.Errorf("DeriveKey(%q) err = %v, want ErrInvalidMnemonic", name, err)
			}
		})
	}
}
