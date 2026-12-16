//go:build suicli

// Acceptance of chainpq signatures by Sui's own verifier, run through the
// official Sui CLI. It needs a Sui CLI of 1.86.0 or later (earlier ones report
// ML-DSA-65 as unsupported), so it is behind a build tag and outside the gates:
//
//	SUI_CLI=/path/to/sui go test -tags suicli -run TestSuiCLIAccepts ./...
//
// `sui keytool decode-or-verify-tx` verifies offline. A pass shows that Sui's
// verifier code accepts the bytes, not that a validator executed a transaction.

package sui_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pantani/chainpq/adapters/sui"
	"github.com/Pantani/chainpq/multisig"
	"github.com/Pantani/chainpq/signature"
)

// suiCLI runs the CLI under test with its own empty configuration directory.
type suiCLI struct{ path, home string }

func newSuiCLI(t *testing.T) suiCLI {
	t.Helper()
	path := os.Getenv("SUI_CLI")
	if path == "" {
		t.Fatal("set SUI_CLI to the path of a Sui CLI, 1.86.0 or later")
	}
	home := t.TempDir()
	config := "keystore:\n  File: " + filepath.Join(home, "sui.keystore") + "\nenvs: []\nactive_env: ~\nactive_address: ~\n"
	for name, data := range map[string]string{"client.yaml": config, "sui.keystore": "[]"} {
		if err := os.WriteFile(filepath.Join(home, name), []byte(data), 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	return suiCLI{path: path, home: home}
}

func (c suiCLI) run(t *testing.T, args ...string) []byte {
	t.Helper()
	cmd := exec.Command(c.path, args...)
	cmd.Env = []string{"HOME=" + c.home, "SUI_CONFIG_DIR=" + c.home, "PATH=/usr/bin:/bin"}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("sui: %v\n%s", err, stderr.String())
	}
	return out
}

// verify returns the CLI's verdict on sig over txDataBCS: "" if it accepts, else
// its error. The CLI exits 0 either way, so the verdict is read from the output.
func (c suiCLI) verify(t *testing.T, txDataBCS, sig []byte) string {
	t.Helper()
	b64 := base64.StdEncoding.EncodeToString
	out := c.run(t, "keytool", "decode-or-verify-tx", "--json", "--tx-bytes", b64(txDataBCS), "--sig", b64(sig))
	var res struct {
		Result map[string]json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatalf("decode CLI output: %v", err)
	}
	if _, ok := res.Result["Ok"]; ok && len(res.Result) == 1 {
		return ""
	}
	verdict, ok := res.Result["Err"]
	if !ok {
		t.Fatalf("CLI reported no verdict: %s", out)
	}
	return string(verdict)
}

// acceptanceCase is one signature put to the CLI. reject is a substring of the
// expected error, or empty if the CLI must accept.
type acceptanceCase struct {
	name   string
	tx     []byte
	sig    []byte
	reject string
}

func runAcceptance(t *testing.T, cli suiCLI, cases []acceptanceCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := cli.verify(t, tc.tx, tc.sig)
			if (got == "") != (tc.reject == "") || !strings.Contains(got, tc.reject) {
				t.Fatalf("CLI verdict %q, want %q", got, tc.reject)
			}
		})
	}
}

// flipAt returns a copy of b with one bit of byte i flipped.
func flipAt(b []byte, i int) []byte {
	out := bytes.Clone(b)
	out[i] ^= 1
	return out
}

// otherAmount returns txDataBCS with the low byte of its transfer amount
// changed, which still decodes as the same kind of transaction.
func otherAmount(t *testing.T, txDataBCS []byte) []byte {
	t.Helper()
	amount := []byte{0x08, 0xe8, 0x03, 0, 0, 0, 0, 0, 0} // length 8, u64 LE 1000
	i := bytes.Index(txDataBCS, amount)
	if i < 0 {
		t.Fatal("pinned transaction has no 1000-MIST amount")
	}
	return flipAt(txDataBCS, i+1)
}

func signTx(t *testing.T, key *signature.Key, txDataBCS []byte) []byte {
	t.Helper()
	env, err := sui.SignTransaction(key, txDataBCS)
	if err != nil {
		t.Fatalf("SignTransaction: %v", err)
	}
	return env
}

func pinnedKeys(t *testing.T) []*signature.Key {
	t.Helper()
	cases := loadAddressVectors(t).AddressCases
	keys := make([]*signature.Key, len(cases))
	for i, c := range cases {
		keys[i] = keyFromSuiPrivKey(t, c.SuiPrivKey)
	}
	return keys
}

// TestSuiCLIAcceptsSingleKey signs the pinned transaction with chainpq and asks
// Sui to verify it.
func TestSuiCLIAcceptsSingleKey(t *testing.T) {
	cli := newSuiCLI(t)
	t.Logf("%s", bytes.TrimSpace(cli.run(t, "--version")))
	keys, tx := pinnedKeys(t), loadCLIVectors(t).Single.TxBytes
	env := signTx(t, keys[0], tx)

	digest := sui.TransactionDigest(tx)
	sig, err := keys[0].Sign(digest[:], &signature.Options{Context: "sui"})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	withContext, err := sui.SerializeSignature(sig, keys[0].PublicKey())
	if err != nil {
		t.Fatalf("SerializeSignature: %v", err)
	}
	runAcceptance(t, cli, []acceptanceCase{
		{"valid", tx, env, ""},
		{"tampered signature", tx, flipAt(env, 200), "InvalidSignature"},
		{"other transaction", otherAmount(t, tx), env, "InvalidSignature"},
		{"signer is not the sender", tx, signTx(t, keys[1], tx), "IncorrectSigner"},
		{"non-empty context", tx, withContext, "InvalidSignature"},
	})
}

// TestSuiCLIAcceptsMultisig does the same for the 1/2/3-weight, threshold-4
// multisig, signed and assembled by chainpq alone.
func TestSuiCLIAcceptsMultisig(t *testing.T) {
	cli := newSuiCLI(t)
	keys, v := pinnedKeys(t), loadCLIVectors(t).Multisig
	mpk := cliMultisigKey(t, v.Weights, v.Threshold)
	assemble := func(signers ...int) []byte {
		t.Helper()
		parts := make([]multisig.PartialSignature, 0, len(signers))
		for _, i := range signers {
			p, err := sui.SignTransactionMember(keys[i], v.TxBytes)
			if err != nil {
				t.Fatalf("SignTransactionMember(%d): %v", i, err)
			}
			parts = append(parts, p)
		}
		blob, err := mpk.AssembleSignature(parts)
		if err != nil {
			t.Fatalf("AssembleSignature(%v): %v", signers, err)
		}
		return blob
	}
	valid := assemble(0, 2)
	runAcceptance(t, cli, []acceptanceCase{
		{"weight 4 of 4", v.TxBytes, valid, ""},
		{"all members", v.TxBytes, assemble(2, 0, 1), ""},
		{"weight 3 of 4", v.TxBytes, assemble(0, 1), "Insufficient weight=3 threshold=4"},
		{"tampered member signature", v.TxBytes, flipAt(valid, 200), "InvalidSignature"},
		{"other transaction", otherAmount(t, v.TxBytes), valid, "InvalidSignature"},
	})
}
