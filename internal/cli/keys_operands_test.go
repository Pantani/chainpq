package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestKeys_RefuseStrayOperands proves that no keys command runs when a stray
// word would make the flag parser drop the flags after it, and that the word,
// which may come from a pasted mnemonic, is not echoed.
func TestKeys_RefuseStrayOperands(t *testing.T) {
	t.Setenv("CHAINPQ_TEST_PASS", "TREZOR")
	out := filepath.Join(t.TempDir(), "mnemonic")
	cases := map[string][]string{
		"new":              {"keys", "new", "MARKER", "--mnemonic-out", out},
		"show":             {"keys", "show", "MARKER", "--passphrase-env", "CHAINPQ_TEST_PASS"},
		"show trailing":    {"keys", "show", "--account", "5", "MARKER"},
		"show after --":    {"keys", "show", "--", "MARKER"},
		"sign":             {"keys", "sign", "MARKER", "--context", "pay"},
		"verify":           {"keys", "verify", "--pubkey-file", "p", "--signature-file", "s", "MARKER", "--context", "c"},
		"verify leading":   {"keys", "verify", "MARKER", "--pubkey-file", "p", "--signature-file", "s"},
		"several operands": {"keys", "show", "MARKER", "MARKER"},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			code, stdout, stderr := runCLI(t, args, testMnemonic+"\nhello")
			if code != ExitUsage {
				t.Fatalf("exit code: got %d, want %d; stderr=%q", code, ExitUsage, stderr)
			}
			if stdout != "" {
				t.Fatalf("stdout = %q, want nothing", stdout)
			}
			if strings.Count(stderr, "unexpected positional argument") != 1 {
				t.Fatalf("stderr = %q, want the operand reported once", stderr)
			}
			if strings.Contains(stderr, "MARKER") {
				t.Fatalf("operand echoed: %q", stderr)
			}
		})
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("keys new wrote a mnemonic file despite the usage error (stat err = %v)", err)
	}
}
