//go:build nearvm

// Verification of chainpq signatures by a contract in NEAR's VM. It needs a Rust
// toolchain, so it is behind a build tag and outside the gates:
//
//	go test -tags nearvm -run TestNearVMContract -v .
//
// The contract and its Rust runner are in interop/nearvm. The VM and the host
// function are nearcore's own crate. Nothing is submitted to a network.

package near_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/Pantani/chainpq/adapters/near"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/signature"
)

// nearVMCase is one contract call. Want is the host's answer, "1" or "0", or
// "abort" if the host must abort the contract.
type nearVMCase struct {
	Name      string `json:"name"`
	Signature string `json:"signature"`
	Message   string `json:"message"`
	PublicKey string `json:"public_key"`
	Want      string `json:"want"`
}

// modelVerdict is MLDSAVerify's outcome in the terms of nearVMCase.Want.
func modelVerdict(t *testing.T, sig, msg, pub []byte) string {
	t.Helper()
	ok, err := near.MLDSAVerify(sig, msg, pub)
	switch {
	case errors.Is(err, near.ErrHostAbort):
		return "abort"
	case err != nil:
		t.Fatalf("MLDSAVerify: %v", err)
	case ok:
		return "1"
	}
	return "0"
}

func mustSignMessage(t *testing.T, key *signature.Key, msg []byte) []byte {
	t.Helper()
	sig, err := near.SignMessage(key, msg)
	if err != nil {
		t.Fatalf("SignMessage: %v", err)
	}
	return sig
}

// nearVMCases signs with chainpq and lists valid and invalid calls. MLDSAVerify
// must give the outcome expected of the contract in each case.
func nearVMCases(t *testing.T) []nearVMCase {
	t.Helper()
	key, msg := hostFnKey(t, derivation.MLDSA65), []byte("chainpq contract check")
	pub, sig := key.PublicKey(), mustSignMessage(t, key, msg)
	other, err := signature.NewFromSeed(derivation.MLDSA65, bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatalf("NewFromSeed: %v", err)
	}
	withContext, err := key.Sign(msg, &signature.Options{Context: "near"})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	digest := sha256.Sum256(msg)
	long := bytes.Repeat([]byte{0xab}, 10000)
	hostSig, hostMsg, hostPub := loadHostVector(t)

	calls := []struct {
		name          string
		sig, msg, pub []byte
		want          string
	}{
		{"nearcore's own vector", hostSig, hostMsg, hostPub, "1"},
		{"message", sig, msg, pub, "1"},
		{"empty message", mustSignMessage(t, key, nil), nil, pub, "1"},
		{"10000-byte message", mustSignMessage(t, key, long), long, pub, "1"},
		{"tampered signature", flip(sig, 100, 0xff), msg, pub, "0"},
		{"other message", sig, flip(msg, 0, 1), pub, "0"},
		{"other key", sig, msg, other.PublicKey(), "0"},
		{"non-empty context", withContext, msg, pub, "0"},
		{"pre-hashed message", mustSignMessage(t, key, digest[:]), msg, pub, "0"},
		{"short signature", sig[:len(sig)-1], msg, pub, "abort"},
		{"empty signature", nil, msg, pub, "abort"},
		{"short public key", sig, msg, pub[:len(pub)-1], "abort"},
	}
	out := make([]nearVMCase, 0, len(calls))
	for _, c := range calls {
		if got := modelVerdict(t, c.sig, c.msg, c.pub); got != c.want {
			t.Fatalf("%s: MLDSAVerify gives %s, want %s", c.name, got, c.want)
		}
		h := hex.EncodeToString
		out = append(out, nearVMCase{c.name, h(c.sig), h(c.msg), h(c.pub), c.want})
	}
	return out
}

// TestNearVMContract has a contract in NEAR's VM verify chainpq signatures
// through the ml_dsa_verify host function.
func TestNearVMContract(t *testing.T) {
	raw, err := json.Marshal(nearVMCases(t))
	if err != nil {
		t.Fatalf("encode cases: %v", err)
	}
	path := filepath.Join(t.TempDir(), "cases.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatalf("write cases: %v", err)
	}
	cmd := exec.Command("cargo", "test", "--locked", "--", "--nocapture")
	cmd.Dir = filepath.Join("..", "..", "interop", "nearvm")
	cmd.Env = append(os.Environ(), "NEARVM_CASES="+path)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("cargo test: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}
