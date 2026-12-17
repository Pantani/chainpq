package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPassphraseEnvUnsetIsRejected proves that naming a --passphrase-env
// variable that is not set is a usage error, not a silent fall-back to the
// empty BIP-39 passphrase. keyring add must additionally write no entry file.
func TestPassphraseEnvUnsetIsRejected(t *testing.T) {
	const unset = "CHAINPQ_TEST_UNSET_VAR"
	os.Unsetenv(unset) //nolint:errcheck // make sure the variable is absent.

	t.Run("keys show", func(t *testing.T) {
		code, stdout, stderr := runCLI(t,
			[]string{"keys", "show", "--passphrase-env", unset}, testMnemonic+"\n")
		assertUnsetRejected(t, code, stdout, stderr)
	})
	t.Run("keys sign", func(t *testing.T) {
		code, stdout, stderr := runCLI(t,
			[]string{"keys", "sign", "--passphrase-env", unset}, testMnemonic+"\nhello")
		assertUnsetRejected(t, code, stdout, stderr)
	})
	t.Run("keyring add", func(t *testing.T) {
		dir := privateDir(t)
		code, stdout, stderr := runCLI(t,
			[]string{"keyring", "add", "primary", "--keyring-dir", dir, "--passphrase-env", unset},
			kekTest+"\n"+testMnemonic+"\n")
		assertUnsetRejected(t, code, stdout, stderr)
		if entries, _ := filepath.Glob(filepath.Join(dir, "*.json")); len(entries) != 0 {
			t.Fatalf("keyring add wrote entries despite the error: %v", entries)
		}
	})
}

func assertUnsetRejected(t *testing.T, code int, stdout, stderr string) {
	t.Helper()
	if code != ExitUsage {
		t.Fatalf("exit code: got %d, want ExitUsage (%d); stderr=%q", code, ExitUsage, stderr)
	}
	if !strings.Contains(stderr, "is not set") {
		t.Fatalf("stderr does not explain the unset variable: %q", stderr)
	}
	if stdout != "" {
		t.Fatalf("stdout should be empty on a usage error: %q", stdout)
	}
}

// TestPassphraseEnvEmptyIsAccepted proves that a variable set to the empty
// string is honored as an explicit empty BIP-39 passphrase — the same wallet
// as naming no --passphrase-env flag at all.
func TestPassphraseEnvEmptyIsAccepted(t *testing.T) {
	t.Setenv("CHAINPQ_TEST_PASS_EMPTY", "")

	code1, out1, err1 := runCLI(t, []string{"keys", "show", "--json"}, testMnemonic+"\n")
	if code1 != ExitOK {
		t.Fatalf("baseline keys show: rc=%d stderr=%q", code1, err1)
	}
	code2, out2, err2 := runCLI(t,
		[]string{"keys", "show", "--json", "--passphrase-env", "CHAINPQ_TEST_PASS_EMPTY"},
		testMnemonic+"\n")
	if code2 != ExitOK {
		t.Fatalf("empty-passphrase keys show: rc=%d stderr=%q", code2, err2)
	}

	var v1, v2 publicView
	if err := json.Unmarshal([]byte(out1), &v1); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(out2), &v2); err != nil {
		t.Fatal(err)
	}
	if v1.Fingerprint == "" || v1.Fingerprint != v2.Fingerprint {
		t.Fatalf("empty variable did not match the no-flag passphrase: %q vs %q",
			v1.Fingerprint, v2.Fingerprint)
	}
}

// TestPassphraseEnvValueNotEchoed proves the passphrase value never reaches
// stdout or stderr, even when a later step fails after it was read.
func TestPassphraseEnvValueNotEchoed(t *testing.T) {
	const marker = "SUPER-SECRET-PASSPHRASE-MARKER"
	t.Setenv("CHAINPQ_TEST_PASS_MARKER", marker)
	// A bad mnemonic forces the restore to fail after the passphrase is read.
	code, stdout, stderr := runCLI(t,
		[]string{"keys", "show", "--passphrase-env", "CHAINPQ_TEST_PASS_MARKER"},
		"not a valid mnemonic\n")
	if code == ExitOK {
		t.Fatalf("expected a failure path, got ExitOK")
	}
	if strings.Contains(stdout, marker) || strings.Contains(stderr, marker) {
		t.Fatalf("passphrase value leaked: stdout=%q stderr=%q", stdout, stderr)
	}
}

// TestUsageErrorsDoNotEchoArguments proves that no keyring usage error echoes
// its positional tokens — a safeguard for an operator who pastes a mnemonic as
// positional words.
func TestUsageErrorsDoNotEchoArguments(t *testing.T) {
	const m1, m2 = "MARKER1", "MARKER2"
	dir := privateDir(t)
	cases := [][]string{
		{"keyring", "add", "--keyring-dir", dir, "primary", m1, m2},
		{"keyring", "show", "--keyring-dir", dir, "primary", m1},
		{"keyring", "list", "--keyring-dir", dir, m1},
		{"keyring", "delete", "--keyring-dir", dir, m1}, // no --yes
	}
	for _, args := range cases {
		t.Run(strings.Join(args[:2], " "), func(t *testing.T) {
			code, stdout, stderr := runCLI(t, args, "")
			if code != ExitUsage {
				t.Fatalf("exit code: got %d, want ExitUsage (%d); stderr=%q", code, ExitUsage, stderr)
			}
			if strings.Contains(stdout, "MARKER") || strings.Contains(stderr, "MARKER") {
				t.Fatalf("argument echoed: stdout=%q stderr=%q", stdout, stderr)
			}
		})
	}
}
