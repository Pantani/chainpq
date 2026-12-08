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
	"github.com/Pantani/chainpq/experimental/nearnep649"
)

// officialChainMPublicKey returns the SLIP-0010-serialized (0x00 || pk) public
// key of the first official vector's chain-m row from the testdata fixture.
func officialChainMPublicKey(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "nep-649", "official_mldsa65_vectors.json"))
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var vs []struct {
		Derivations []struct {
			PublicKey string `json:"public_key"`
		} `json:"derivations"`
	}
	if err := json.Unmarshal(raw, &vs); err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	pub, err := hex.DecodeString(vs[0].Derivations[0].PublicKey)
	if err != nil {
		t.Fatalf("decode public key: %v", err)
	}
	return pub
}

func TestRepresentationWrongLength(t *testing.T) {
	bad := [][]byte{nil, make([]byte, 0), make([]byte, 1951), make([]byte, 1953)}
	for _, pub := range bad {
		if _, err := nearnep649.PublicKeyString(pub); !errors.Is(err, chainpq.ErrInvalidPublicKey) {
			t.Errorf("PublicKeyString(len %d) err = %v, want ErrInvalidPublicKey", len(pub), err)
		}
		if _, err := nearnep649.AccountKeyHash(pub); !errors.Is(err, chainpq.ErrInvalidPublicKey) {
			t.Errorf("AccountKeyHash(len %d) err = %v, want ErrInvalidPublicKey", len(pub), err)
		}
	}
}

func TestRepresentationPrefixes(t *testing.T) {
	pub := make([]byte, nearnep649.MLDSA65PublicKeyLen)
	pk, err := nearnep649.PublicKeyString(pub)
	if err != nil {
		t.Fatalf("PublicKeyString: %v", err)
	}
	if !strings.HasPrefix(pk, "ml-dsa-65:") {
		t.Errorf("public key string %q lacks ml-dsa-65: prefix", pk)
	}
	hash, err := nearnep649.AccountKeyHash(pub)
	if err != nil {
		t.Fatalf("AccountKeyHash: %v", err)
	}
	if !strings.HasPrefix(hash, "ml-dsa-65-hash:") {
		t.Errorf("hash string %q lacks ml-dsa-65-hash: prefix", hash)
	}
}

// TestAccountKeyHashAnchoredToOfficialPubKey computes the NEAR access-key handle
// for the official NEP-649 chain-m public key (which is ACVP-anchored) and
// checks it against the value an independent base58 + SHA3-256 reference
// produced; see testdata/nep-649/PROVENANCE.json.
func TestAccountKeyHashAnchoredToOfficialPubKey(t *testing.T) {
	// Official NEP-649 ml-dsa-65 Test vector 1, chain m: the raw 1952-byte key
	// begins with these bytes (rho).
	const chainMPubHead = "2165122a18adecfcfaae985fcfe34c2f"
	pub := officialChainMPublicKey(t)
	if len(pub) != nearnep649.MLDSA65PublicKeyLen {
		t.Fatalf("fixture pubkey length = %d, want %d", len(pub), nearnep649.MLDSA65PublicKeyLen)
	}
	if hex.EncodeToString(pub[:16]) != chainMPubHead {
		t.Fatalf("fixture pubkey head changed: %x", pub[:16])
	}
	const wantHash = "ml-dsa-65-hash:71hDuzwHfee5oHsMfpdBJJXYG617bULvXRtWbTtSyDCE"
	got, err := nearnep649.AccountKeyHash(pub)
	if err != nil {
		t.Fatalf("AccountKeyHash: %v", err)
	}
	if got != wantHash {
		t.Errorf("account key hash = %s, want %s", got, wantHash)
	}
}
