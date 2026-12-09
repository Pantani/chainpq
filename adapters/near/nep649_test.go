package near_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/adapters/near"
	"github.com/Pantani/chainpq/experimental/nearnep649"
)

// nep649AccountVector is the chainpq-built NEP-649 mnemonic-level golden vector
// (standard public BIP-39 test mnemonic, m/44'/397'/0'); its provenance is in
// the PROVENANCE.json beside it. Only test code reads it: the adapter's
// non-test code imports nothing from experimental/*.
const nep649AccountVector = "../../experimental/nearnep649/testdata/nep-649/account_mldsa65.json"

type nep649Golden struct {
	Mnemonic           string `json:"mnemonic"`
	Passphrase         string `json:"passphrase"`
	NEARPublicKey      string `json:"near_public_key"`
	NEARAccountKeyHash string `json:"near_account_key_hash"`
}

func loadNEP649Golden(t *testing.T) nep649Golden {
	t.Helper()
	raw, err := os.ReadFile(filepath.Clean(nep649AccountVector))
	if err != nil {
		t.Fatalf("read golden vector: %v", err)
	}
	var g nep649Golden
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatalf("decode golden vector: %v", err)
	}
	return g
}

// TestNEP649KeyThroughAdapter is the integration proof for the NEP-649 path: a
// key derived by nearnep649.DeriveKey (SLIP-0010, not PQHD) signs an operation
// through this adapter, the adapter verifies it, a tampered operation is
// rejected, and the same key renders to the golden NEAR public-key string and
// access-key hash. Verification is entirely in Go; it says nothing about a live
// NEAR network.
func TestNEP649KeyThroughAdapter(t *testing.T) {
	g := loadNEP649Golden(t)
	key, err := nearnep649.DeriveKey(g.Mnemonic, g.Passphrase, 0)
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	pub := key.PublicKey()
	if len(pub) != near.PubKeySize {
		t.Fatalf("public key is %d bytes, want %d", len(pub), near.PubKeySize)
	}

	op := near.Operation{
		NetworkID:    near.HashNetworkID("testnet"),
		SignerIDHash: near.HashAccountID("alice.testnet"),
		Nonce:        7,
	}
	sig, digest, err := near.SignOperation(key, op)
	if err != nil {
		t.Fatalf("SignOperation: %v", err)
	}
	if len(sig) != near.SignatureSize || len(digest) == 0 {
		t.Fatalf("signature %d bytes, digest %d bytes", len(sig), len(digest))
	}
	if err := near.VerifyOperation(pub, op, sig); err != nil {
		t.Fatalf("VerifyOperation: %v", err)
	}
	tampered := op
	tampered.Nonce++
	if err := near.VerifyOperation(pub, tampered, sig); !errors.Is(err, chainpq.ErrVerification) {
		t.Fatalf("tampered operation: err = %v, want ErrVerification", err)
	}

	assertNEP649Strings(t, pub, g)
}

func assertNEP649Strings(t *testing.T, pub []byte, g nep649Golden) {
	t.Helper()
	pkStr, err := nearnep649.PublicKeyString(pub)
	if err != nil {
		t.Fatalf("PublicKeyString: %v", err)
	}
	if pkStr != g.NEARPublicKey {
		t.Errorf("near public key mismatch: got %s..., want %s...", pkStr[:40], g.NEARPublicKey[:40])
	}
	hash, err := nearnep649.AccountKeyHash(pub)
	if err != nil {
		t.Fatalf("AccountKeyHash: %v", err)
	}
	if hash != g.NEARAccountKeyHash {
		t.Errorf("near account key hash = %s, want %s", hash, g.NEARAccountKeyHash)
	}
}
