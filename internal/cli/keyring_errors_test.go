package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// badDir returns a path whose parent is a regular file, so
// keyring.Open's os.MkdirAll fails with ENOTDIR. Every keyring
// subcommand opens the keyring and threads the error through the
// top-level return; a single helper covers the error path for all of
// them.
func badDir(t *testing.T) string {
	t.Helper()
	root := privateDir(t)
	blocker := filepath.Join(root, "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatalf("WriteFile blocker: %v", err)
	}
	return filepath.Join(blocker, "nested")
}

// TestKeyring_AddOpenFails exercises storeAndEmit's keyring.Open error
// branch.
func TestKeyring_AddOpenFails(t *testing.T) {
	t.Parallel()
	bad := badDir(t)
	stdin := fmt.Sprintf("%s\n%s\n", kekTest, testMnemonic)
	code, _, _ := runCLI(t, []string{"keyring", "add", "n", "--keyring-dir", bad}, stdin)
	if code != ExitFail {
		t.Fatalf("rc=%d, want ExitFail", code)
	}
}

// TestKeyring_ShowOpenFails exercises loadMetadata's keyring.Open
// error branch.
func TestKeyring_ShowOpenFails(t *testing.T) {
	t.Parallel()
	bad := badDir(t)
	code, _, _ := runCLI(t, []string{"keyring", "show", "n", "--keyring-dir", bad}, "")
	if code != ExitFail {
		t.Fatalf("rc=%d, want ExitFail", code)
	}
}

// TestKeyring_ListOpenFails exercises runKeyringList's keyring.Open
// error branch.
func TestKeyring_ListOpenFails(t *testing.T) {
	t.Parallel()
	bad := badDir(t)
	code, _, _ := runCLI(t, []string{"keyring", "list", "--keyring-dir", bad}, "")
	if code != ExitFail {
		t.Fatalf("rc=%d, want ExitFail", code)
	}
}

// TestKeyring_SignOpenFails exercises openEntry's keyring.Open error
// branch.
func TestKeyring_SignOpenFails(t *testing.T) {
	t.Parallel()
	bad := badDir(t)
	stdin := fmt.Sprintf("%s\nmsg", kekTest)
	code, _, _ := runCLI(t, []string{"keyring", "sign", "n", "--keyring-dir", bad}, stdin)
	if code != ExitFail {
		t.Fatalf("rc=%d, want ExitFail", code)
	}
}

// TestKeyring_DeleteOpenFails exercises deleteEntry's keyring.Open
// error branch.
func TestKeyring_DeleteOpenFails(t *testing.T) {
	t.Parallel()
	bad := badDir(t)
	code, _, _ := runCLI(t, []string{"keyring", "delete", "n", "--yes", "--keyring-dir", bad}, "")
	if code != ExitFail {
		t.Fatalf("rc=%d, want ExitFail", code)
	}
}

// TestKeyring_SignMissingMnemonic proves the KEK-then-empty-message
// flow still signs (zero-length message is valid for ML-DSA).
func TestKeyring_SignZeroMessage(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	if code, _, stderr := runKeyringAddCmd(t, dir); code != ExitOK {
		t.Fatalf("seed add rc=%d stderr=%s", code, stderr)
	}
	code, _, stderr := runCLI(t,
		[]string{"keyring", "sign", "test", "--keyring-dir", dir},
		kekTest+"\n")
	if code != ExitOK {
		t.Fatalf("rc=%d stderr=%s", code, stderr)
	}
}

// TestKeyring_SignMessageFile exercises --message-file.
func TestKeyring_SignMessageFile(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	if code, _, stderr := runKeyringAddCmd(t, dir); code != ExitOK {
		t.Fatalf("seed add rc=%d stderr=%s", code, stderr)
	}
	mf := filepath.Join(dir, "msg.txt")
	if err := os.WriteFile(mf, []byte("payload"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	code, _, stderr := runCLI(t,
		[]string{"keyring", "sign", "test", "--message-file", mf, "--keyring-dir", dir},
		kekTest+"\n")
	if code != ExitOK {
		t.Fatalf("rc=%d stderr=%s", code, stderr)
	}
}

// TestKeyring_SignBase64Format covers the base64 branch of
// encodeSignature inside signAndEmit.
func TestKeyring_SignBase64Format(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	if code, _, stderr := runKeyringAddCmd(t, dir); code != ExitOK {
		t.Fatalf("seed add rc=%d stderr=%s", code, stderr)
	}
	stdin := fmt.Sprintf("%s\nmsg", kekTest)
	code, stdout, stderr := runCLI(t,
		[]string{"keyring", "sign", "test", "--format", "base64", "--keyring-dir", dir}, stdin)
	if code != ExitOK {
		t.Fatalf("rc=%d stderr=%s", code, stderr)
	}
	if !contains(stdout, "signature (base64):") {
		t.Fatalf("stdout missing base64 marker: %q", stdout)
	}
}

// contains is a tiny wrapper so the test does not depend on strings
// being imported in this file for a single call.
func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
