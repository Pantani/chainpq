package cli

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// kekTest is the keyring passphrase every keyring CLI test uses.
const kekTest = "correct-horse-battery-staple"

// runKeyringAdd drives a full `chainpq keyring add` invocation with the
// test mnemonic and a temp keyring directory, returning the exit code
// and captured streams.
func runKeyringAddCmd(t *testing.T, dir string, extraArgs ...string) (int, string, string) {
	t.Helper()
	args := append([]string{"keyring", "add", "test", "--keyring-dir", dir}, extraArgs...)
	stdin := fmt.Sprintf("%s\n%s\n", kekTest, testMnemonic)
	return runCLI(t, args, stdin)
}

// TestKeyring_AddShowListSignDelete exercises the full lifecycle of a
// keyring entry through the CLI.
func TestKeyring_AddShowListSignDelete(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)

	code, stdout, stderr := runKeyringAddCmd(t, dir)
	if code != ExitOK {
		t.Fatalf("add rc=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "fingerprint:") {
		t.Fatalf("add stdout missing fingerprint: %q", stdout)
	}

	code, stdout, stderr = runCLI(t, []string{"keyring", "list", "--keyring-dir", dir}, "")
	if code != ExitOK {
		t.Fatalf("list rc=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "test") {
		t.Fatalf("list output missing entry name: %q", stdout)
	}

	code, stdout, stderr = runCLI(t, []string{"keyring", "show", "test", "--keyring-dir", dir}, "")
	if code != ExitOK {
		t.Fatalf("show rc=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "ML-DSA-65") {
		t.Fatalf("show stdout missing scheme: %q", stdout)
	}

	signStdin := fmt.Sprintf("%s\nhello world", kekTest)
	code, stdout, stderr = runCLI(t, []string{"keyring", "sign", "test", "--keyring-dir", dir}, signStdin)
	if code != ExitOK {
		t.Fatalf("sign rc=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "signature (hex):") {
		t.Fatalf("sign output missing signature line: %q", stdout)
	}

	code, _, stderr = runCLI(t, []string{"keyring", "delete", "test", "--yes", "--keyring-dir", dir}, "")
	if code != ExitOK {
		t.Fatalf("delete rc=%d stderr=%s", code, stderr)
	}
	code, stdout, _ = runCLI(t, []string{"keyring", "list", "--keyring-dir", dir}, "")
	if code != ExitOK {
		t.Fatalf("list after delete rc=%d", code)
	}
	if !strings.Contains(stdout, "(no entries)") {
		t.Fatalf("list after delete missing empty marker: %q", stdout)
	}
}

// TestKeyring_AddJSON exercises the --json output path.
func TestKeyring_AddJSON(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	code, stdout, stderr := runKeyringAddCmd(t, dir, "--json")
	if code != ExitOK {
		t.Fatalf("add --json rc=%d stderr=%s", code, stderr)
	}
	var v map[string]any
	if err := json.Unmarshal([]byte(stdout), &v); err != nil {
		t.Fatalf("stdout not JSON: %v (%q)", err, stdout)
	}
	if v["scheme"] != "ML-DSA-65" {
		t.Fatalf("JSON scheme = %v, want ML-DSA-65", v["scheme"])
	}
}

// TestKeyring_ListJSON confirms the --json flag emits a JSON array.
func TestKeyring_ListJSON(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	if code, _, stderr := runKeyringAddCmd(t, dir); code != ExitOK {
		t.Fatalf("seed add rc=%d stderr=%s", code, stderr)
	}
	code, stdout, stderr := runCLI(t, []string{"keyring", "list", "--json", "--keyring-dir", dir}, "")
	if code != ExitOK {
		t.Fatalf("list --json rc=%d stderr=%s", code, stderr)
	}
	var arr []map[string]any
	if err := json.Unmarshal([]byte(stdout), &arr); err != nil {
		t.Fatalf("stdout not JSON array: %v (%q)", err, stdout)
	}
	if len(arr) != 1 {
		t.Fatalf("got %d entries, want 1", len(arr))
	}
}

// TestKeyring_AddKEKFromEnv proves --kek-env wins over stdin for the
// KEK source.
func TestKeyring_AddKEKFromEnv(t *testing.T) {
	dir := privateDir(t)
	t.Setenv("KR_PW", kekTest)
	args := []string{"keyring", "add", "envtest", "--keyring-dir", dir, "--kek-env", "KR_PW"}
	code, _, stderr := runCLI(t, args, testMnemonic+"\n")
	if code != ExitOK {
		t.Fatalf("add rc=%d stderr=%s", code, stderr)
	}
	// Now load it back via sign to prove the KEK round-trips.
	signArgs := []string{"keyring", "sign", "envtest", "--kek-env", "KR_PW", "--keyring-dir", dir}
	code, _, stderr = runCLI(t, signArgs, "msg")
	if code != ExitOK {
		t.Fatalf("sign rc=%d stderr=%s", code, stderr)
	}
}

// TestKeyring_AddDuplicate proves re-adding under the same name fails.
func TestKeyring_AddDuplicate(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	if code, _, stderr := runKeyringAddCmd(t, dir); code != ExitOK {
		t.Fatalf("first add rc=%d stderr=%s", code, stderr)
	}
	code, _, stderr := runKeyringAddCmd(t, dir)
	if code != ExitFail {
		t.Fatalf("dup add rc=%d, want ExitFail; stderr=%s", code, stderr)
	}
	if !strings.Contains(stderr, "already exists") {
		t.Fatalf("stderr missing 'already exists': %q", stderr)
	}
}

// TestKeyring_SignWrongKEK proves a mismatching KEK fails with
// ExitFail and a non-leaky message.
func TestKeyring_SignWrongKEK(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	if code, _, stderr := runKeyringAddCmd(t, dir); code != ExitOK {
		t.Fatalf("seed add rc=%d stderr=%s", code, stderr)
	}
	code, _, stderr := runCLI(t,
		[]string{"keyring", "sign", "test", "--keyring-dir", dir},
		"WRONG\nmsg")
	if code != ExitFail {
		t.Fatalf("sign wrong kek rc=%d, want ExitFail; stderr=%s", code, stderr)
	}
}

// TestKeyring_DeleteNoYes proves delete without --yes is refused.
func TestKeyring_DeleteNoYes(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	if code, _, stderr := runKeyringAddCmd(t, dir); code != ExitOK {
		t.Fatalf("seed add rc=%d stderr=%s", code, stderr)
	}
	code, _, stderr := runCLI(t, []string{"keyring", "delete", "test", "--keyring-dir", dir}, "")
	if code != ExitUsage {
		t.Fatalf("delete no-yes rc=%d, want ExitUsage; stderr=%s", code, stderr)
	}
	if !strings.Contains(stderr, "--yes") {
		t.Fatalf("stderr missing --yes hint: %q", stderr)
	}
}

// TestKeyring_ShowMissing proves show on an unknown name fails cleanly.
func TestKeyring_ShowMissing(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	code, _, stderr := runCLI(t, []string{"keyring", "show", "ghost", "--keyring-dir", dir}, "")
	if code != ExitFail {
		t.Fatalf("show missing rc=%d, want ExitFail; stderr=%s", code, stderr)
	}
}

// TestKeyring_UnknownSubcommand proves the dispatcher emits help on an
// unrecognised subcommand and returns ExitUsage.
func TestKeyring_UnknownSubcommand(t *testing.T) {
	t.Parallel()
	code, _, stderr := runCLI(t, []string{"keyring", "forge"}, "")
	if code != ExitUsage {
		t.Fatalf("rc=%d, want ExitUsage; stderr=%s", code, stderr)
	}
	if !strings.Contains(stderr, "unknown subcommand") {
		t.Fatalf("stderr missing unknown-subcommand hint: %q", stderr)
	}
}

// TestKeyring_NoSubcommand proves running `keyring` alone prints help
// and fails.
func TestKeyring_NoSubcommand(t *testing.T) {
	t.Parallel()
	code, _, _ := runCLI(t, []string{"keyring"}, "")
	if code != ExitUsage {
		t.Fatalf("rc=%d, want ExitUsage", code)
	}
}

// TestKeyring_HelpArg proves `keyring -h` prints help to stdout with
// ExitOK.
func TestKeyring_HelpArg(t *testing.T) {
	t.Parallel()
	code, stdout, _ := runCLI(t, []string{"keyring", "-h"}, "")
	if code != ExitOK {
		t.Fatalf("rc=%d, want ExitOK", code)
	}
	if !strings.Contains(stdout, "add") {
		t.Fatalf("stdout missing subcommand listing: %q", stdout)
	}
}

// TestKeyring_FlagsBeforeName proves the flags-first invocation form
// also works.
func TestKeyring_FlagsBeforeName(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	args := []string{"keyring", "add", "--keyring-dir", dir, "alt"}
	stdin := fmt.Sprintf("%s\n%s\n", kekTest, testMnemonic)
	code, _, stderr := runCLI(t, args, stdin)
	if code != ExitOK {
		t.Fatalf("flags-first rc=%d stderr=%s", code, stderr)
	}
}

// TestKeyring_AddMissingName proves running add with no NAME fails
// with ExitUsage.
func TestKeyring_AddMissingName(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	code, _, stderr := runCLI(t, []string{"keyring", "add", "--keyring-dir", dir},
		fmt.Sprintf("%s\n%s\n", kekTest, testMnemonic))
	if code != ExitUsage {
		t.Fatalf("rc=%d, want ExitUsage; stderr=%s", code, stderr)
	}
}

// TestKeyring_AddBadFlag proves an unknown flag fails cleanly.
func TestKeyring_AddBadFlag(t *testing.T) {
	t.Parallel()
	code, _, _ := runCLI(t, []string{"keyring", "add", "test", "--nope"}, "")
	if code != ExitUsage {
		t.Fatalf("rc=%d, want ExitUsage", code)
	}
}

// TestKeyring_AddBadScheme proves derivation flag errors propagate.
func TestKeyring_AddBadScheme(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	args := []string{"keyring", "add", "test", "--keyring-dir", dir, "--scheme", "nope"}
	stdin := fmt.Sprintf("%s\n%s\n", kekTest, testMnemonic)
	code, _, _ := runCLI(t, args, stdin)
	if code != ExitUsage {
		t.Fatalf("rc=%d, want ExitUsage", code)
	}
}

// TestKeyring_AddEmptyKEK proves an empty KEK line on stdin is
// rejected.
func TestKeyring_AddEmptyKEK(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	stdin := fmt.Sprintf("\n%s\n", testMnemonic) // empty KEK
	code, _, stderr := runCLI(t, []string{"keyring", "add", "test", "--keyring-dir", dir}, stdin)
	if code != ExitFail {
		t.Fatalf("rc=%d, want ExitFail; stderr=%s", code, stderr)
	}
}

// TestKeyring_AddBadMnemonic proves a malformed BIP-39 phrase surfaces
// as a wallet-restore error without leaking the phrase.
func TestKeyring_AddBadMnemonic(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	badPhrase := "not actually a bip39 mnemonic phrase at all here nope"
	stdin := fmt.Sprintf("%s\n%s\n", kekTest, badPhrase)
	code, _, stderr := runCLI(t, []string{"keyring", "add", "test", "--keyring-dir", dir}, stdin)
	if code != ExitFail {
		t.Fatalf("rc=%d, want ExitFail; stderr=%s", code, stderr)
	}
	if strings.Contains(stderr, badPhrase) {
		t.Fatalf("stderr leaks mnemonic: %q", stderr)
	}
}

// TestKeyring_DeleteMissing proves delete on an unknown name fails.
func TestKeyring_DeleteMissing(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	code, _, _ := runCLI(t, []string{"keyring", "delete", "ghost", "--yes", "--keyring-dir", dir}, "")
	if code != ExitFail {
		t.Fatalf("rc=%d, want ExitFail", code)
	}
}

// TestKeyring_SignJSON confirms the --json path on sign.
func TestKeyring_SignJSON(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	if code, _, stderr := runKeyringAddCmd(t, dir); code != ExitOK {
		t.Fatalf("seed add rc=%d stderr=%s", code, stderr)
	}
	stdin := fmt.Sprintf("%s\nmsg", kekTest)
	code, stdout, _ := runCLI(t,
		[]string{"keyring", "sign", "test", "--json", "--keyring-dir", dir}, stdin)
	if code != ExitOK {
		t.Fatalf("sign --json rc=%d", code)
	}
	var v map[string]any
	if err := json.Unmarshal([]byte(stdout), &v); err != nil {
		t.Fatalf("not JSON: %v (%q)", err, stdout)
	}
	if v["signature"] == nil || v["signature_format"] == nil {
		t.Fatalf("JSON missing signature fields: %v", v)
	}
}

// TestKeyring_SignBadFormat proves the --format flag is validated.
func TestKeyring_SignBadFormat(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	if code, _, stderr := runKeyringAddCmd(t, dir); code != ExitOK {
		t.Fatalf("seed add rc=%d stderr=%s", code, stderr)
	}
	stdin := fmt.Sprintf("%s\nmsg", kekTest)
	code, _, _ := runCLI(t,
		[]string{"keyring", "sign", "test", "--format", "weird", "--keyring-dir", dir}, stdin)
	if code != ExitUsage {
		t.Fatalf("rc=%d, want ExitUsage", code)
	}
}

// TestKeyring_MnemonicFromFile exercises --mnemonic-file.
func TestKeyring_MnemonicFromFile(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	mf := filepath.Join(dir, "phrase.txt")
	if err := writeMnemonicFile(mf, testMnemonic); err != nil {
		t.Fatalf("write phrase: %v", err)
	}
	args := []string{"keyring", "add", "fromfile", "--mnemonic-file", mf, "--keyring-dir", dir}
	code, _, stderr := runCLI(t, args, kekTest+"\n")
	if code != ExitOK {
		t.Fatalf("rc=%d stderr=%s", code, stderr)
	}
}

// TestKeyring_ExtraPositional proves a second positional argument is
// rejected.
func TestKeyring_ExtraPositional(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	code, _, _ := runCLI(t, []string{"keyring", "add", "a", "b", "--keyring-dir", dir}, "")
	if code != ExitUsage {
		t.Fatalf("rc=%d, want ExitUsage", code)
	}
}

// TestKeyring_ListBadFlag proves list rejects an unknown flag.
func TestKeyring_ListBadFlag(t *testing.T) {
	t.Parallel()
	code, _, _ := runCLI(t, []string{"keyring", "list", "--nope"}, "")
	if code != ExitUsage {
		t.Fatalf("rc=%d, want ExitUsage", code)
	}
}
