//go:build soroban

// Verification of chainpq signatures by a contract in the local Soroban VM. It
// needs a Rust toolchain, so it is behind a build tag and outside the gates:
//
//	go test -tags soroban -run TestSorobanContract -v .
//
// The contract and its Rust runner are in interop/soroban. The VM and the host
// functions are Stellar's own crates. Nothing is submitted to a network.

package stellar_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/Pantani/chainpq/adapters/stellar"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/signature"
)

// sorobanFunctions maps each scheme to the contract export that verifies it.
var sorobanFunctions = map[derivation.Scheme]string{
	derivation.MLDSA44: "verify_44",
	derivation.MLDSA65: "verify_65",
	derivation.MLDSA87: "verify_87",
}

// sorobanCase is one contract call and the verdict the contract must give.
type sorobanCase struct {
	Name      string `json:"name"`
	Function  string `json:"function"`
	PublicKey string `json:"public_key"`
	Message   string `json:"message"`
	Signature string `json:"signature"`
	Context   string `json:"context"`
	Accept    bool   `json:"accept"`
}

func otherKey(t *testing.T, scheme derivation.Scheme) *signature.Key {
	t.Helper()
	key, err := signature.NewFromSeed(scheme, bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatalf("NewFromSeed: %v", err)
	}
	return key
}

// sorobanCases signs with chainpq and lists valid and invalid calls for scheme.
// VerifySig must give the verdict expected of the contract in each case.
func sorobanCases(t *testing.T, scheme derivation.Scheme) []sorobanCase {
	t.Helper()
	key := testKey(t, scheme)
	pub, msg, context := key.PublicKey(), []byte("chainpq contract check"), []byte("chainpq/soroban")
	sig, longContext := mustSign(t, key, msg, context), bytes.Repeat([]byte{0xab}, stellar.MaxContextSize)
	flipped := bytes.Clone(sig)
	flipped[0] ^= 1

	calls := []struct {
		name                   string
		pub, msg, sig, context []byte
		accept                 bool
	}{
		{"context", pub, msg, sig, context, true},
		{"empty context", pub, msg, mustSign(t, key, msg, nil), nil, true},
		{"empty message", pub, nil, mustSign(t, key, nil, context), context, true},
		{"255-byte context", pub, msg, mustSign(t, key, msg, longContext), longContext, true},
		{"tampered signature", pub, msg, flipped, context, false},
		{"other message", pub, []byte("chainpq contract Check"), sig, context, false},
		{"other context", pub, msg, sig, []byte("chainpq/Soroban"), false},
		{"missing context", pub, msg, sig, nil, false},
		{"other key", otherKey(t, scheme).PublicKey(), msg, sig, context, false},
		{"short public key", pub[:len(pub)-1], msg, sig, context, false},
		{"short signature", pub, msg, sig[:len(sig)-1], context, false},
		{"256-byte context", pub, msg, sig, append(longContext, 0xab), false},
	}
	out := make([]sorobanCase, 0, len(calls))
	for _, c := range calls {
		if err := stellar.VerifySig(scheme, c.pub, c.msg, c.sig, c.context); (err == nil) != c.accept {
			t.Fatalf("%s/%s: VerifySig = %v, want accept=%t", scheme, c.name, err, c.accept)
		}
		h := hex.EncodeToString
		out = append(out, sorobanCase{c.name, sorobanFunctions[scheme], h(c.pub), h(c.msg), h(c.sig), h(c.context), c.accept})
	}
	return out
}

// TestSorobanContract has a contract in the local Soroban VM verify chainpq
// signatures through the CAP-0087 host functions.
func TestSorobanContract(t *testing.T) {
	cases := make([]sorobanCase, 0, 12*len(allSchemes))
	for _, scheme := range allSchemes {
		cases = append(cases, sorobanCases(t, scheme)...)
	}
	raw, err := json.Marshal(cases)
	if err != nil {
		t.Fatalf("encode cases: %v", err)
	}
	path := filepath.Join(t.TempDir(), "cases.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write cases: %v", err)
	}
	cmd := exec.Command("cargo", "test", "--locked", "--", "--nocapture")
	cmd.Dir = filepath.Join("..", "..", "interop", "soroban")
	cmd.Env = append(os.Environ(), "SOROBAN_CASES="+path)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("cargo test: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}
