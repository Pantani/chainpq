package nearnep649

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Pantani/chainpq/internal/slip10mldsa"
	"github.com/Pantani/chainpq/mnemonic"
	"golang.org/x/text/unicode/norm"
)

// accountRow mirrors one entry of testdata/nep-649/account_mldsa65_rows.json:
// chainpq-built regression rows for the BIP-39 mnemonic -> NEAR account flow
// (24 words, non-empty and NFKD-sensitive passphrases, account 1). Every field
// was produced outside chainpq's Go code; see testdata/nep-649/PROVENANCE.json.
// The mnemonics are published BIP-39 test mnemonics, so nothing here is secret.
type accountRow struct {
	Name               string `json:"name"`
	Mnemonic           string `json:"mnemonic"`
	Passphrase         string `json:"passphrase"`
	Account            uint32 `json:"account"`
	Path               string `json:"path"`
	BIP39Seed          string `json:"bip39_seed"`
	NodeSecret         string `json:"node_secret"`
	ChainCode          string `json:"chain_code"`
	PublicKey          string `json:"public_key"`
	NEARPublicKey      string `json:"near_public_key"`
	NEARAccountKeyHash string `json:"near_account_key_hash"`
}

// wantAccountRows is the exact row count; a changed count means the file moved
// and its PROVENANCE entry must move with it.
const wantAccountRows = 6

func loadAccountRows(t *testing.T) []accountRow {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(pinnedDir, "account_mldsa65_rows.json"))
	if err != nil {
		t.Fatalf("read account rows: %v", err)
	}
	var rows []accountRow
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatalf("decode account rows: %v", err)
	}
	if len(rows) != wantAccountRows {
		t.Fatalf("expected %d account rows, got %d", wantAccountRows, len(rows))
	}
	return rows
}

// TestAccountRows checks every golden row end to end: BIP-39 seed, SLIP-0010
// xi and chain code, the 1952-byte ML-DSA-65 public key, and both NEAR strings.
func TestAccountRows(t *testing.T) {
	for _, row := range loadAccountRows(t) {
		t.Run(row.Name, func(t *testing.T) {
			if want := NEARAccountPath(row.Account); row.Path != pathString(want) {
				t.Fatalf("row path = %s, want %s", row.Path, pathString(want))
			}
			assertRowSeedLayers(t, row)
			assertRowKeyLayers(t, row)
		})
	}
}

// assertRowSeedLayers covers mnemonic -> BIP-39 seed -> SLIP-0010 leaf.
func assertRowSeedLayers(t *testing.T, row accountRow) {
	t.Helper()
	seed, err := mnemonic.ToSeed(row.Mnemonic, row.Passphrase)
	if err != nil {
		t.Fatalf("ToSeed: %v", err)
	}
	if got := hex.EncodeToString(seed); got != row.BIP39Seed {
		t.Fatalf("bip39 seed = %s, want %s", got, row.BIP39Seed)
	}
	leaf, err := slip10mldsa.DerivePath(seed, NEARAccountPath(row.Account))
	if err != nil {
		t.Fatalf("DerivePath: %v", err)
	}
	defer leaf.Zero()
	if got := hex.EncodeToString(leaf.ChainCode()); got != row.ChainCode {
		t.Errorf("chain code = %s, want %s", got, row.ChainCode)
	}
	xi, err := DeriveMLDSA65Seed(row.Mnemonic, row.Passphrase, row.Account)
	if err != nil {
		t.Fatalf("DeriveMLDSA65Seed: %v", err)
	}
	if got := hex.EncodeToString(xi); got != row.NodeSecret {
		t.Errorf("xi = %s, want %s", got, row.NodeSecret)
	}
}

// assertRowKeyLayers covers xi -> ML-DSA-65 public key -> NEAR strings through
// the public DeriveKey entry point.
func assertRowKeyLayers(t *testing.T, row accountRow) {
	t.Helper()
	key, err := DeriveKey(row.Mnemonic, row.Passphrase, row.Account)
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	pub := key.PublicKey()
	if got := hex.EncodeToString(pub); got != row.PublicKey {
		t.Fatalf("public key = %s..., want %s...", got[:32], row.PublicKey[:32])
	}
	pkStr, err := PublicKeyString(pub)
	if err != nil {
		t.Fatalf("PublicKeyString: %v", err)
	}
	if pkStr != row.NEARPublicKey {
		t.Errorf("near public key mismatch: got %s..., want %s...", pkStr[:40], row.NEARPublicKey[:40])
	}
	hash, err := AccountKeyHash(pub)
	if err != nil {
		t.Fatalf("AccountKeyHash: %v", err)
	}
	if hash != row.NEARAccountKeyHash {
		t.Errorf("near account key hash = %s, want %s", hash, row.NEARAccountKeyHash)
	}
}

// pathString renders a Path in the canonical m/a'/b'/c' form used by the rows.
func pathString(p Path) string {
	var b strings.Builder
	b.WriteString("m")
	for _, level := range p {
		b.WriteString("/" + strconv.FormatUint(uint64(level), 10) + "'")
	}
	return b.String()
}

// TestAccountRowsCoverTheGaps guards the purpose of the file: it must keep at
// least one 24-word row, one account-1 row, one plain non-empty passphrase, and
// passphrases that only NFKD (not merely NFD) normalizes — stored un-normalized,
// so the normalization is actually exercised.
func TestAccountRowsCoverTheGaps(t *testing.T) {
	var words24, account1, asciiPass, decomposes, compatOnly bool
	for _, row := range loadAccountRows(t) {
		words24 = words24 || len(strings.Fields(row.Mnemonic)) == 24
		account1 = account1 || row.Account == 1
		asciiPass = asciiPass || row.Passphrase == "TREZOR"
		nfkd, nfd := norm.NFKD.String(row.Passphrase), norm.NFD.String(row.Passphrase)
		decomposes = decomposes || (nfd != row.Passphrase && nfd == nfkd)
		compatOnly = compatOnly || nfkd != nfd
	}
	for name, ok := range map[string]bool{
		"24-word mnemonic": words24, "account 1": account1, "ASCII passphrase": asciiPass,
		"canonically decomposing passphrase": decomposes, "compatibility-only passphrase": compatOnly,
	} {
		if !ok {
			t.Errorf("account rows no longer cover: %s", name)
		}
	}
}
