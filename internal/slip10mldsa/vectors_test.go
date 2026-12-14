package slip10mldsa_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/internal/slip10mldsa"
	"github.com/Pantani/chainpq/signature"
)

// slip10Vector mirrors one row of testdata/slip10_mldsa65_vectors.json: a seed,
// a list of unhardened child numbers (the walk hardens each), the expected
// chain code, and the SHA-256 of the 1952-byte FIPS 204 public key. See
// testdata/PROVENANCE.json for the pinned upstream revision.
type slip10Vector struct {
	Seed      string   `json:"seed"`
	Indexes   []uint32 `json:"indexes"`
	ChainCode string   `json:"chain_code"`
	PkSHA256  string   `json:"pk_sha256"`
}

func loadSlip10Vectors(t *testing.T) []slip10Vector {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "slip10_mldsa65_vectors.json"))
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var vs []slip10Vector
	if err := json.Unmarshal(raw, &vs); err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	if len(vs) != 12 {
		t.Fatalf("expected 12 vectors, got %d", len(vs))
	}
	return vs
}

// TestSlip10MLDSA65Vectors is the shared-core parity proof: for every pinned
// SLIP-0010 ML-DSA-65 row, DerivePath reproduces the chain code, and ML-DSA-65
// key generation over the node secret reproduces the public key (by SHA-256
// digest). The upstream stack shares no code with chainpq, so a match is
// independent evidence that chainpq walks the same SLIP-0010 tree and feeds the
// same xi to FIPS 204 KeyGen that Sui and NEAR do.
func TestSlip10MLDSA65Vectors(t *testing.T) {
	for _, v := range loadSlip10Vectors(t) {
		seed, err := hex.DecodeString(v.Seed)
		if err != nil {
			t.Fatalf("bad seed hex: %v", err)
		}
		leaf, err := slip10mldsa.DerivePath(seed, slip10mldsa.Path(v.Indexes))
		if err != nil {
			t.Fatalf("seed %s %v: derive: %v", v.Seed, v.Indexes, err)
		}
		if got := hex.EncodeToString(leaf.ChainCode()); got != v.ChainCode {
			t.Errorf("seed %s %v: chain code = %s, want %s", v.Seed, v.Indexes, got, v.ChainCode)
		}
		key, err := signature.NewFromSeed(derivation.MLDSA65, leaf.Key())
		if err != nil {
			t.Fatalf("seed %s %v: keygen: %v", v.Seed, v.Indexes, err)
		}
		digest := sha256.Sum256(key.PublicKey())
		if got := hex.EncodeToString(digest[:]); got != v.PkSHA256 {
			t.Errorf("seed %s %v: pk digest = %s, want %s", v.Seed, v.Indexes, got, v.PkSHA256)
		}
		leaf.Zero()
	}
}
