package nearnep649

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/internal/slip10mldsa"
	"github.com/Pantani/chainpq/signature"
)

// officialVector mirrors one entry of testdata/nep-649/official_mldsa65_vectors.json.
// These are NEAR's own SLIP-0010 ML-DSA-65 vectors (near/near-slip10, mirroring
// the NEP-649 json vectors, ACVP-checked); see testdata/nep-649/PROVENANCE.json.
type officialVector struct {
	Name        string `json:"name"`
	Seed        string `json:"seed"`
	Derivations []struct {
		Path       string `json:"path"`
		NodeSecret string `json:"node_secret"`
		ChainCode  string `json:"chain_code"`
		PublicKey  string `json:"public_key"` // raw 1952-byte FIPS 204 key
	} `json:"derivations"`
}

func loadOfficialVectors(t *testing.T) []officialVector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "nep-649", "official_mldsa65_vectors.json"))
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var vs []officialVector
	if err := json.Unmarshal(raw, &vs); err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	if len(vs) != 2 {
		t.Fatalf("expected 2 official vectors, got %d", len(vs))
	}
	return vs
}

// TestOfficialVectors is the parity proof: for every official NEP-649 /
// SLIP-0010 row, chainpq's derivation reproduces the xi (node secret) and chain
// code, and ML-DSA-65 key generation over that xi reproduces the 1952-byte
// public key. The sources share no code with chainpq, so a match is independent
// evidence that chainpq derives the same account key a NEAR wallet does.
func TestOfficialVectors(t *testing.T) {
	checked := 0
	for _, v := range loadOfficialVectors(t) {
		seed, err := hex.DecodeString(v.Seed)
		if err != nil {
			t.Fatalf("%s: bad seed hex: %v", v.Name, err)
		}
		if len(v.Derivations) != 6 {
			t.Fatalf("%s: expected 6 derivations, got %d", v.Name, len(v.Derivations))
		}
		for _, d := range v.Derivations {
			checked++
			path, err := ParsePath(d.Path)
			if err != nil {
				t.Fatalf("%s %s: parse path: %v", v.Name, d.Path, err)
			}
			leaf, err := slip10mldsa.DerivePath(seed, path)
			if err != nil {
				t.Fatalf("%s %s: derive: %v", v.Name, d.Path, err)
			}
			if got := hex.EncodeToString(leaf.Key()); got != d.NodeSecret {
				t.Errorf("%s %s: xi = %s, want %s", v.Name, d.Path, got, d.NodeSecret)
			}
			if got := hex.EncodeToString(leaf.ChainCode()); got != d.ChainCode {
				t.Errorf("%s %s: chain code = %s, want %s", v.Name, d.Path, got, d.ChainCode)
			}
			assertPublicKey(t, v.Name, d.Path, leaf.Key(), d.PublicKey)
			leaf.Zero()
		}
	}
	if checked != 12 {
		t.Fatalf("expected to check 12 derivation rows, checked %d", checked)
	}
}

// assertPublicKey builds the ML-DSA-65 key from xi and checks its FIPS 204
// public key equals the vector's public key. near-slip10 stores the raw
// 1952-byte key (no SLIP-0010 0x00 serialization prefix), so no byte is
// stripped.
func assertPublicKey(t *testing.T, name, path string, xi []byte, want string) {
	t.Helper()
	key, err := signature.NewFromSeed(derivation.MLDSA65, xi)
	if err != nil {
		t.Fatalf("%s %s: keygen: %v", name, path, err)
	}
	if got := hex.EncodeToString(key.PublicKey()); got != want {
		t.Errorf("%s %s: public key mismatch\n got %s...\nwant %s...", name, path, got[:32], want[:32])
	}
}

// TestDeriveSeedMatchesVectorNode confirms the public DeriveSeed returns the
// same xi as the low-level node walk for a vector path.
func TestDeriveSeedMatchesVectorNode(t *testing.T) {
	v := loadOfficialVectors(t)[0]
	seed, err := hex.DecodeString(v.Seed)
	if err != nil {
		t.Fatalf("bad seed hex: %v", err)
	}
	d := v.Derivations[len(v.Derivations)-1]
	path, err := ParsePath(d.Path)
	if err != nil {
		t.Fatalf("parse path: %v", err)
	}
	xi, err := DeriveSeed(seed, path)
	if err != nil {
		t.Fatalf("DeriveSeed: %v", err)
	}
	if got := hex.EncodeToString(xi); got != d.NodeSecret {
		t.Errorf("DeriveSeed xi = %s, want %s", got, d.NodeSecret)
	}
}
