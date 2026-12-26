package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSubcommandHelpExitsZero proves that help asked for with -h is printed
// once, without an error line, and is not a usage error.
func TestSubcommandHelpExitsZero(t *testing.T) {
	groups := map[string][]string{
		"keys":    {"new", "show", "sign", "verify"},
		"keyring": {"add", "list", "show", "sign", "delete"},
	}
	for group, subs := range groups {
		for _, sub := range subs {
			t.Run(group+" "+sub, func(t *testing.T) {
				code, _, stderr := runCLI(t, []string{group, sub, "-h"}, "")
				if code != ExitOK {
					t.Fatalf("exit code = %d, want %d; stderr=%q", code, ExitOK, stderr)
				}
				if !strings.Contains(stderr, "Usage of chainpq "+group+" "+sub) {
					t.Fatalf("help missing: %q", stderr)
				}
				if strings.Contains(stderr, "help requested") {
					t.Fatalf("help reported as an error: %q", stderr)
				}
			})
		}
	}
}

// TestVerifyUnknownFormatIsUsageError checks that the format is refused before
// any file is read: the files named here do not exist.
func TestVerifyUnknownFormatIsUsageError(t *testing.T) {
	code, _, stderr := runCLI(t, []string{"keys", "verify", "--pubkey-file", "none",
		"--signature-file", "none", "--signature-format", "wat"}, "")
	if code != ExitUsage || strings.Count(stderr, "unknown signature format") != 1 {
		t.Fatalf("exit code = %d, stderr = %q, want %d and one format error", code, stderr, ExitUsage)
	}
}

// TestUndeliveredResult checks that a lost "OK" or version is a failure and a
// lost "INVALID" keeps its own exit code; each is reported on stderr. It also
// pins the documented answer for a context over 255 bytes.
func TestUndeliveredResult(t *testing.T) {
	dir := t.TempDir()
	_, shown, _ := runCLI(t, []string{"keys", "sign"}, testMnemonic+"\nhello")
	field := func(prefix string) string {
		for line := range strings.Lines(shown) {
			if v, ok := strings.CutPrefix(line, prefix); ok {
				return strings.TrimSpace(v)
			}
		}
		t.Fatalf("no %q in %q", prefix, shown)
		return ""
	}
	pub, sig := filepath.Join(dir, "pub"), filepath.Join(dir, "sig")
	for path, v := range map[string]string{pub: field("public_key:"), sig: field("signature (hex):")} {
		if err := os.WriteFile(path, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	verify := []string{"keys", "verify", "--pubkey-file", pub, "--signature-file", sig}
	long := append(verify[:len(verify):len(verify)], "--context", strings.Repeat("c", 256))
	cases := map[string]struct {
		args           []string
		delivered, not int
	}{
		"version":      {[]string{"version"}, ExitOK, ExitFail},
		"OK":           {verify, ExitOK, ExitFail},
		"long context": {long, ExitMismatch, ExitMismatch},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if code, _, stderr := runCLI(t, tc.args, "hello"); code != tc.delivered {
				t.Fatalf("exit code = %d, want %d; stderr=%q", code, tc.delivered, stderr)
			}
			var stderr bytes.Buffer
			code := Run(tc.args, strings.NewReader("hello"), &failAfterWriter{}, &stderr)
			if code != tc.not {
				t.Fatalf("undelivered: exit code = %d, want %d", code, tc.not)
			}
			if !strings.Contains(stderr.String(), "write output") {
				t.Fatalf("stderr = %q, want a write diagnostic", stderr.String())
			}
		})
	}
}
