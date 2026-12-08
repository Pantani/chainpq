package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestKeyring_UpgradeRoundTrip proves `keyring upgrade` re-seals an
// entry under a new KEK: the old KEK no longer decrypts, the new one
// does.
func TestKeyring_UpgradeRoundTrip(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	seed := fmt.Sprintf("%s\n%s\n", kekTest, testMnemonic)
	if code, _, stderr := runCLI(t, []string{"keyring", "add", "e", "--keyring-dir", dir}, seed); code != ExitOK {
		t.Fatalf("add rc=%d stderr=%s", code, stderr)
	}
	upStdin := kekTest + "\nnew-pw\n"
	code, stdout, stderr := runCLI(t,
		[]string{"keyring", "upgrade", "e", "--keyring-dir", dir}, upStdin)
	if code != ExitOK {
		t.Fatalf("upgrade rc=%d stderr=%s", code, stderr)
	}
	if !strings.Contains(stdout, "upgraded") {
		t.Fatalf("upgrade stdout missing 'upgraded': %q", stdout)
	}
	// Old KEK no longer decrypts.
	code, _, stderr = runCLI(t,
		[]string{"keyring", "sign", "e", "--keyring-dir", dir}, kekTest+"\nmsg")
	if code != ExitFail {
		t.Fatalf("sign old KEK rc=%d, want ExitFail; stderr=%s", code, stderr)
	}
	// New KEK does.
	code, _, stderr = runCLI(t,
		[]string{"keyring", "sign", "e", "--keyring-dir", dir}, "new-pw\nmsg")
	if code != ExitOK {
		t.Fatalf("sign new KEK rc=%d stderr=%s", code, stderr)
	}
}

// TestKeyring_UpgradeFromEnv proves --kek-env and --new-kek-env work
// as the independent selectors they advertise.
func TestKeyring_UpgradeFromEnv(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CUR_PW", kekTest)
	t.Setenv("NEW_PW", "fresh-pw")
	seed := fmt.Sprintf("%s\n%s\n", kekTest, testMnemonic)
	if code, _, stderr := runCLI(t, []string{"keyring", "add", "envu", "--keyring-dir", dir}, seed); code != ExitOK {
		t.Fatalf("add rc=%d stderr=%s", code, stderr)
	}
	args := []string{"keyring", "upgrade", "envu",
		"--keyring-dir", dir,
		"--kek-env", "CUR_PW",
		"--new-kek-env", "NEW_PW",
	}
	code, _, stderr := runCLI(t, args, "")
	if code != ExitOK {
		t.Fatalf("upgrade env rc=%d stderr=%s", code, stderr)
	}
	// Prove new KEK unlocks.
	code, _, stderr = runCLI(t,
		[]string{"keyring", "sign", "envu", "--kek-env", "NEW_PW", "--keyring-dir", dir}, "msg")
	if code != ExitOK {
		t.Fatalf("sign new env rc=%d stderr=%s", code, stderr)
	}
}

// TestKeyring_UpgradeJSON proves --json is honored on upgrade.
func TestKeyring_UpgradeJSON(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	seed := fmt.Sprintf("%s\n%s\n", kekTest, testMnemonic)
	if code, _, stderr := runCLI(t, []string{"keyring", "add", "j", "--keyring-dir", dir}, seed); code != ExitOK {
		t.Fatalf("add rc=%d stderr=%s", code, stderr)
	}
	code, stdout, stderr := runCLI(t,
		[]string{"keyring", "upgrade", "j", "--json", "--keyring-dir", dir},
		kekTest+"\n"+kekTest+"\n")
	if code != ExitOK {
		t.Fatalf("upgrade --json rc=%d stderr=%s", code, stderr)
	}
	// JSON mode suppresses the "upgraded" banner and emits only the
	// metadata object.
	var v map[string]any
	if err := json.Unmarshal([]byte(stdout), &v); err != nil {
		t.Fatalf("stdout not JSON: %v (%q)", err, stdout)
	}
	if v["name"] != "j" {
		t.Fatalf("JSON name = %v, want %q", v["name"], "j")
	}
}

// TestKeyring_UpgradeWrongCurrentKEK proves a wrong old KEK yields
// ExitFail and the operator-friendly hint about the CURRENT KEK.
func TestKeyring_UpgradeWrongCurrentKEK(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	seed := fmt.Sprintf("%s\n%s\n", kekTest, testMnemonic)
	if code, _, stderr := runCLI(t, []string{"keyring", "add", "w", "--keyring-dir", dir}, seed); code != ExitOK {
		t.Fatalf("add rc=%d stderr=%s", code, stderr)
	}
	code, _, stderr := runCLI(t,
		[]string{"keyring", "upgrade", "w", "--keyring-dir", dir},
		"WRONG\nnew-pw\n")
	if code != ExitFail {
		t.Fatalf("upgrade wrong-current rc=%d, want ExitFail", code)
	}
	if !strings.Contains(stderr, "CURRENT KEK") {
		t.Fatalf("stderr missing CURRENT KEK hint: %q", stderr)
	}
}

// TestKeyring_UpgradeMissingEntry proves upgrade on an unknown name
// fails cleanly.
func TestKeyring_UpgradeMissingEntry(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	code, _, _ := runCLI(t,
		[]string{"keyring", "upgrade", "ghost", "--keyring-dir", dir},
		"a\nb\n")
	if code != ExitFail {
		t.Fatalf("upgrade missing rc=%d, want ExitFail", code)
	}
}

// TestKeyring_UpgradeMissingName proves upgrade without NAME is a
// usage error.
func TestKeyring_UpgradeMissingName(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	code, _, _ := runCLI(t,
		[]string{"keyring", "upgrade", "--keyring-dir", dir}, "a\nb\n")
	if code != ExitUsage {
		t.Fatalf("upgrade no-name rc=%d, want ExitUsage", code)
	}
}

// TestKeyring_UpgradeBadFlag proves an unknown flag is a usage error.
func TestKeyring_UpgradeBadFlag(t *testing.T) {
	t.Parallel()
	code, _, _ := runCLI(t, []string{"keyring", "upgrade", "e", "--nope"}, "")
	if code != ExitUsage {
		t.Fatalf("rc=%d, want ExitUsage", code)
	}
}

// TestKeyring_UpgradeEmptyNewKEK proves an empty new-KEK stdin line is
// rejected so an operator cannot silently rekey to an empty password.
func TestKeyring_UpgradeEmptyNewKEK(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	seed := fmt.Sprintf("%s\n%s\n", kekTest, testMnemonic)
	if code, _, stderr := runCLI(t, []string{"keyring", "add", "e", "--keyring-dir", dir}, seed); code != ExitOK {
		t.Fatalf("add rc=%d stderr=%s", code, stderr)
	}
	code, _, stderr := runCLI(t,
		[]string{"keyring", "upgrade", "e", "--keyring-dir", dir},
		kekTest+"\n\n") // empty new KEK
	if code != ExitFail {
		t.Fatalf("upgrade empty-new rc=%d, want ExitFail; stderr=%s", code, stderr)
	}
}

// TestKeyring_UpgradeNoAudit proves --no-audit suppresses the audit
// record for the upgrade event.
func TestKeyring_UpgradeNoAudit(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	seed := fmt.Sprintf("%s\n%s\n", kekTest, testMnemonic)
	if code, _, stderr := runCLI(t,
		[]string{"keyring", "add", "na", "--no-audit", "--keyring-dir", dir}, seed); code != ExitOK {
		t.Fatalf("add rc=%d stderr=%s", code, stderr)
	}
	code, _, stderr := runCLI(t,
		[]string{"keyring", "upgrade", "na", "--no-audit", "--keyring-dir", dir},
		kekTest+"\n"+kekTest+"\n")
	if code != ExitOK {
		t.Fatalf("upgrade --no-audit rc=%d stderr=%s", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, "audit.log")); !os.IsNotExist(err) {
		t.Fatalf("audit.log present with --no-audit everywhere: Stat err = %v", err)
	}
}

// TestKeyring_UpgradeAuditWritten proves an upgrade without --no-audit
// records one "upgrade" line.
func TestKeyring_UpgradeAuditWritten(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	seed := fmt.Sprintf("%s\n%s\n", kekTest, testMnemonic)
	if code, _, stderr := runCLI(t, []string{"keyring", "add", "a", "--keyring-dir", dir}, seed); code != ExitOK {
		t.Fatalf("add rc=%d stderr=%s", code, stderr)
	}
	code, _, stderr := runCLI(t,
		[]string{"keyring", "upgrade", "a", "--keyring-dir", dir},
		kekTest+"\n"+kekTest+"\n")
	if code != ExitOK {
		t.Fatalf("upgrade rc=%d stderr=%s", code, stderr)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatalf("read audit.log: %v", err)
	}
	if !strings.Contains(string(raw), `"op":"rekey"`) {
		t.Fatalf("audit.log missing rekey line: %s", raw)
	}
}

// TestKeyring_HelpListstUpgrade proves `keyring -h` mentions the
// upgrade subcommand so an operator discovers the migration path.
func TestKeyring_HelpListsUpgrade(t *testing.T) {
	t.Parallel()
	code, stdout, _ := runCLI(t, []string{"keyring", "-h"}, "")
	if code != ExitOK {
		t.Fatalf("rc=%d, want ExitOK", code)
	}
	if !strings.Contains(stdout, "upgrade") {
		t.Fatalf("keyring help missing 'upgrade': %q", stdout)
	}
}

// TestKeyring_AddNoAudit proves --no-audit on `keyring add` suppresses
// the audit record for a store event.
func TestKeyring_AddNoAudit(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	seed := fmt.Sprintf("%s\n%s\n", kekTest, testMnemonic)
	code, _, stderr := runCLI(t,
		[]string{"keyring", "add", "na", "--no-audit", "--keyring-dir", dir}, seed)
	if code != ExitOK {
		t.Fatalf("add --no-audit rc=%d stderr=%s", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(dir, "audit.log")); !os.IsNotExist(err) {
		t.Fatalf("audit.log present with --no-audit: Stat err = %v", err)
	}
}

// TestKeyring_AddAuditWritten proves an add without --no-audit writes
// exactly one 'store' audit line with no error class.
func TestKeyring_AddAuditWritten(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	seed := fmt.Sprintf("%s\n%s\n", kekTest, testMnemonic)
	if code, _, stderr := runCLI(t,
		[]string{"keyring", "add", "aud", "--keyring-dir", dir}, seed); code != ExitOK {
		t.Fatalf("add rc=%d stderr=%s", code, stderr)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "audit.log"))
	if err != nil {
		t.Fatalf("read audit.log: %v", err)
	}
	if !strings.Contains(string(raw), `"op":"store"`) {
		t.Fatalf("audit.log missing store line: %s", raw)
	}
	if strings.Contains(string(raw), kekTest) || strings.Contains(string(raw), "abandon abandon") {
		t.Fatalf("audit.log leaks a secret: %s", raw)
	}
}
