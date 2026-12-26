// Test suite for the chainpq CLI. Every test drives Run end-to-end with
// injected stdin/stdout/stderr and asserts on exit code plus captured output.
// The suite covers success paths, usage errors, cryptographic verification
// failure, the entropy-failure seam on `keys new`, and format round-trips.
package cli

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// testMnemonic is the standard all-zero BIP-39 test vector (Trezor). It is
// PUBLIC and used only to make the tests deterministic.
const testMnemonic = "abandon abandon abandon abandon abandon abandon abandon " +
	"abandon abandon abandon abandon abandon abandon abandon abandon abandon " +
	"abandon abandon abandon abandon abandon abandon abandon art"

// runCLI drives Run with buffered streams and returns the exit code and the
// captured stdout and stderr as strings.
func runCLI(t *testing.T, args []string, stdin string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := Run(args, strings.NewReader(stdin), &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestRun_NoArgs_PrintsHelpAndFails(t *testing.T) {
	code, _, stderr := runCLI(t, nil, "")
	if code != ExitUsage {
		t.Fatalf("exit code: got %d, want %d; stderr=%q", code, ExitUsage, stderr)
	}
	if !strings.Contains(stderr, "chainpq") {
		t.Fatalf("stderr missing help: %q", stderr)
	}
}

func TestRun_Help(t *testing.T) {
	for _, flag := range []string{"-h", "--help", "help"} {
		t.Run(flag, func(t *testing.T) {
			code, stdout, _ := runCLI(t, []string{flag}, "")
			if code != ExitOK {
				t.Fatalf("exit code: got %d, want %d", code, ExitOK)
			}
			if !strings.Contains(stdout, "keys new") {
				t.Fatalf("stdout missing keys new: %q", stdout)
			}
		})
	}
}

func TestRun_Version(t *testing.T) {
	code, stdout, _ := runCLI(t, []string{"version"}, "")
	if code != ExitOK {
		t.Fatalf("exit code: got %d, want %d", code, ExitOK)
	}
	if got := strings.TrimSpace(stdout); got != currentVersion() {
		t.Fatalf("version output = %q, want %q", got, currentVersion())
	}
}

func TestRun_UnknownCommand(t *testing.T) {
	code, _, stderr := runCLI(t, []string{"wut"}, "")
	if code != ExitUsage {
		t.Fatalf("exit code: got %d", code)
	}
	if !strings.Contains(stderr, `unknown command "wut"`) {
		t.Fatalf("stderr: %q", stderr)
	}
}

func TestRun_KeysHelp(t *testing.T) {
	code, stdout, _ := runCLI(t, []string{"keys", "-h"}, "")
	if code != ExitOK {
		t.Fatalf("exit code: got %d", code)
	}
	if !strings.Contains(stdout, "Subcommands:") {
		t.Fatalf("stdout: %q", stdout)
	}
}

func TestRun_KeysNoArgs(t *testing.T) {
	code, _, stderr := runCLI(t, []string{"keys"}, "")
	if code != ExitUsage {
		t.Fatalf("exit code: got %d", code)
	}
	if !strings.Contains(stderr, "Subcommands:") {
		t.Fatalf("stderr: %q", stderr)
	}
}

func TestRun_KeysUnknown(t *testing.T) {
	code, _, stderr := runCLI(t, []string{"keys", "wut"}, "")
	if code != ExitUsage {
		t.Fatalf("exit code: got %d", code)
	}
	if !strings.Contains(stderr, `unknown subcommand "wut"`) {
		t.Fatalf("stderr: %q", stderr)
	}
}

func TestRun_KeysNew_Default(t *testing.T) {
	code, stdout, stderr := runCLI(t, []string{"keys", "new"}, "")
	if code != ExitOK {
		t.Fatalf("exit code: got %d; stderr=%q", code, stderr)
	}
	for _, want := range []string{
		"EXPERIMENTAL", "DO NOT USE FOR REAL FUNDS",
		"mnemonic:", "scheme:      ML-DSA-65",
		"path:        m/83696968'/505153'/1'/201'/0'/0'",
		"fingerprint:", "public_key:",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("stdout missing %q: %q", want, stdout)
		}
	}
}

func TestRun_KeysNew_JSON(t *testing.T) {
	code, stdout, _ := runCLI(t, []string{"keys", "new", "--json", "--scheme", "mldsa44"}, "")
	if code != ExitOK {
		t.Fatalf("exit code: got %d", code)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("json: %v; stdout=%q", err, stdout)
	}
	if _, ok := got["mnemonic"]; !ok {
		t.Fatalf("missing mnemonic in JSON: %v", got)
	}
	if got["scheme"] != "ML-DSA-44" {
		t.Fatalf("scheme = %v; want ML-DSA-44", got["scheme"])
	}
}

func TestRun_KeysNew_MnemonicOut(t *testing.T) {
	dir := privateDir(t)
	path := filepath.Join(dir, "backup.txt")
	code, stdout, stderr := runCLI(t, []string{"keys", "new", "--mnemonic-out", path}, "")
	if code != ExitOK {
		t.Fatalf("exit code: got %d; stderr=%q", code, stderr)
	}
	if strings.Contains(stdout, "mnemonic:") {
		t.Fatalf("stdout should not contain 'mnemonic:' when writing to file: %q", stdout)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(data)) == "" {
		t.Fatalf("mnemonic file empty")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v; want 0600", info.Mode().Perm())
	}
}

func TestRun_KeysNew_MnemonicOutJSON(t *testing.T) {
	path := filepath.Join(privateDir(t), "backup.txt")
	code, stdout, _ := runCLI(t, []string{"keys", "new", "--mnemonic-out", path, "--json"}, "")
	if code != ExitOK {
		t.Fatalf("exit code: got %d", code)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("json: %v", err)
	}
	if got["mnemonic_file"] != path {
		t.Fatalf("mnemonic_file = %v; want %s", got["mnemonic_file"], path)
	}
	if _, ok := got["mnemonic"]; ok {
		t.Fatalf("JSON must not contain the mnemonic when writing to file: %v", got)
	}
}

func TestRun_KeysNew_MnemonicOutExistsFails(t *testing.T) {
	path := filepath.Join(privateDir(t), "backup.txt")
	if err := os.WriteFile(path, []byte("existing"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCLI(t, []string{"keys", "new", "--mnemonic-out", path}, "")
	if code != ExitFail {
		t.Fatalf("exit code: got %d", code)
	}
	if !strings.Contains(stderr, "mnemonic-out file") {
		t.Fatalf("stderr: %q", stderr)
	}
}

func TestRun_KeysNew_InvalidScheme(t *testing.T) {
	code, _, stderr := runCLI(t, []string{"keys", "new", "--scheme", "bogus"}, "")
	if code != ExitUsage {
		t.Fatalf("exit code: got %d", code)
	}
	if !strings.Contains(stderr, "unknown scheme") {
		t.Fatalf("stderr: %q", stderr)
	}
}

func TestRun_KeysNew_InvalidIndex(t *testing.T) {
	code, _, stderr := runCLI(t, []string{"keys", "new", "--index", "2147483648"}, "")
	if code != ExitUsage {
		t.Fatalf("exit code: got %d", code)
	}
	if !strings.Contains(stderr, "hardened range") {
		t.Fatalf("stderr: %q", stderr)
	}
}

func TestRun_KeysNew_BadFlag(t *testing.T) {
	code, _, _ := runCLI(t, []string{"keys", "new", "--nope"}, "")
	if code != ExitUsage {
		t.Fatalf("exit code: got %d", code)
	}
}

func TestRun_KeysNew_EntropyFailure(t *testing.T) {
	orig := newMnemonic24
	newMnemonic24 = func() (string, error) { return "", errors.New("entropy boom") }
	t.Cleanup(func() { newMnemonic24 = orig })
	code, _, stderr := runCLI(t, []string{"keys", "new"}, "")
	if code != ExitFail {
		t.Fatalf("exit code: got %d", code)
	}
	if !strings.Contains(stderr, "entropy boom") {
		t.Fatalf("stderr: %q", stderr)
	}
}

func TestRun_KeysShow_StdinMnemonic(t *testing.T) {
	code, stdout, stderr := runCLI(t, []string{"keys", "show"}, testMnemonic+"\n")
	if code != ExitOK {
		t.Fatalf("exit code: got %d; stderr=%q", code, stderr)
	}
	if strings.Contains(stdout, testMnemonic) {
		t.Fatalf("show must never echo the mnemonic: %q", stdout)
	}
	if !strings.Contains(stdout, "scheme:      ML-DSA-65") {
		t.Fatalf("stdout: %q", stdout)
	}
}

func TestRun_KeysShow_FileAndJSON(t *testing.T) {
	path := filepath.Join(privateDir(t), "phrase.txt")
	if err := os.WriteFile(path, []byte(testMnemonic+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, _ := runCLI(t, []string{"keys", "show", "--mnemonic-file", path, "--json"}, "")
	if code != ExitOK {
		t.Fatalf("exit code: got %d", code)
	}
	var got publicView
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("json: %v", err)
	}
	if got.Scheme != "ML-DSA-65" {
		t.Fatalf("scheme: %q", got.Scheme)
	}
}

func TestRun_KeysShow_EmptyMnemonic(t *testing.T) {
	code, _, stderr := runCLI(t, []string{"keys", "show"}, "\n")
	if code != ExitFail {
		t.Fatalf("exit code: got %d", code)
	}
	if !strings.Contains(stderr, "empty") {
		t.Fatalf("stderr: %q", stderr)
	}
}

func TestRun_KeysShow_BadMnemonic(t *testing.T) {
	code, _, stderr := runCLI(t, []string{"keys", "show"}, "zzz zzz zzz\n")
	if code != ExitFail {
		t.Fatalf("exit code: got %d", code)
	}
	if !strings.Contains(stderr, "chainpq keys show:") {
		t.Fatalf("stderr: %q", stderr)
	}
}

func TestRun_KeysShow_MissingFile(t *testing.T) {
	code, _, stderr := runCLI(t, []string{"keys", "show", "--mnemonic-file", "/no/such/file"}, "")
	if code != ExitFail {
		t.Fatalf("exit code: got %d", code)
	}
	if !strings.Contains(stderr, "open mnemonic file") {
		t.Fatalf("stderr: %q", stderr)
	}
}

func TestRun_KeysShow_InvalidScheme(t *testing.T) {
	code, _, _ := runCLI(t, []string{"keys", "show", "--scheme", "nope"}, testMnemonic+"\n")
	if code != ExitUsage {
		t.Fatalf("exit code: got %d", code)
	}
}

func TestRun_KeysSign_StdinSplit(t *testing.T) {
	stdin := testMnemonic + "\nhello chainpq"
	code, stdout, stderr := runCLI(t, []string{"keys", "sign"}, stdin)
	if code != ExitOK {
		t.Fatalf("exit code: got %d; stderr=%q", code, stderr)
	}
	if !strings.Contains(stdout, "signature (hex): ") {
		t.Fatalf("stdout: %q", stdout)
	}
}

func TestRun_KeysSign_Base64JSON(t *testing.T) {
	stdin := testMnemonic + "\nmsg"
	code, stdout, _ := runCLI(t, []string{"keys", "sign", "--format", "base64", "--json"}, stdin)
	if code != ExitOK {
		t.Fatalf("exit code: got %d", code)
	}
	var got signJSON
	if err := json.Unmarshal([]byte(stdout), &got); err != nil {
		t.Fatalf("json: %v", err)
	}
	if got.SignatureFormat != "base64" {
		t.Fatalf("format: %q", got.SignatureFormat)
	}
	if got.SignatureEncoded == "" {
		t.Fatal("signature empty")
	}
}

func TestRun_KeysSign_SeparateFiles(t *testing.T) {
	dir := privateDir(t)
	mn := filepath.Join(dir, "m.txt")
	msg := filepath.Join(dir, "msg.bin")
	if err := os.WriteFile(mn, []byte(testMnemonic+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(msg, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runCLI(t,
		[]string{"keys", "sign", "--mnemonic-file", mn, "--message-file", msg},
		"",
	)
	if code != ExitOK {
		t.Fatalf("exit code: got %d; stderr=%q", code, stderr)
	}
	if !strings.Contains(stdout, "signature (hex): ") {
		t.Fatalf("stdout: %q", stdout)
	}
}

func TestRun_KeysSign_BadFormat(t *testing.T) {
	code, _, stderr := runCLI(t,
		[]string{"keys", "sign", "--format", "octal"},
		testMnemonic+"\nhi",
	)
	if code != ExitUsage {
		t.Fatalf("exit code: got %d", code)
	}
	if !strings.Contains(stderr, "unknown signature format") {
		t.Fatalf("stderr: %q", stderr)
	}
}

func TestRun_KeysSign_BadMnemonic(t *testing.T) {
	code, _, _ := runCLI(t, []string{"keys", "sign"}, "not a mnemonic\nhi")
	if code != ExitFail {
		t.Fatalf("exit code: got %d", code)
	}
}

func TestRun_KeysSign_MissingMnemonicFile(t *testing.T) {
	code, _, stderr := runCLI(t,
		[]string{"keys", "sign", "--mnemonic-file", "/no/such", "--message-file", "/also/none"},
		"",
	)
	if code != ExitFail {
		t.Fatalf("exit code: got %d", code)
	}
	if !strings.Contains(stderr, "open mnemonic file") {
		t.Fatalf("stderr: %q", stderr)
	}
}

func TestRun_KeysVerify_OK(t *testing.T) {
	dir := privateDir(t)
	msgPath := filepath.Join(dir, "msg.bin")
	if err := os.WriteFile(msgPath, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Produce the signature with the sign subcommand (JSON for parsing).
	signCode, signOut, signErr := runCLI(t,
		[]string{"keys", "sign", "--message-file", msgPath, "--json"},
		testMnemonic+"\n",
	)
	if signCode != ExitOK {
		t.Fatalf("sign failed: code=%d stderr=%q", signCode, signErr)
	}
	var sj signJSON
	if err := json.Unmarshal([]byte(signOut), &sj); err != nil {
		t.Fatalf("sign json: %v", err)
	}
	pubPath := filepath.Join(dir, "pub.hex")
	sigPath := filepath.Join(dir, "sig.hex")
	if err := os.WriteFile(pubPath, []byte(sj.PublicKeyHex), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sigPath, []byte(sj.SignatureEncoded), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, _ := runCLI(t,
		[]string{
			"keys", "verify",
			"--pubkey-file", pubPath,
			"--signature-file", sigPath,
			"--message-file", msgPath,
		},
		"",
	)
	if code != ExitOK {
		t.Fatalf("verify exit: got %d", code)
	}
	if strings.TrimSpace(stdout) != "OK" {
		t.Fatalf("stdout: %q", stdout)
	}
}

func TestRun_KeysVerify_Mismatch(t *testing.T) {
	dir := privateDir(t)
	// Build a valid pubkey/signature pair over "A", then verify against "B".
	signCode, signOut, _ := runCLI(t,
		[]string{"keys", "sign", "--json"},
		testMnemonic+"\nhello A",
	)
	if signCode != ExitOK {
		t.Fatalf("sign: %d", signCode)
	}
	var sj signJSON
	if err := json.Unmarshal([]byte(signOut), &sj); err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(dir, "pub")
	sigPath := filepath.Join(dir, "sig")
	msgBPath := filepath.Join(dir, "msgB")
	if err := os.WriteFile(pubPath, []byte(sj.PublicKeyHex), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sigPath, []byte(sj.SignatureEncoded), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(msgBPath, []byte("hello B"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, _ := runCLI(t,
		[]string{"keys", "verify",
			"--pubkey-file", pubPath,
			"--signature-file", sigPath,
			"--message-file", msgBPath},
		"",
	)
	if code != ExitMismatch {
		t.Fatalf("verify exit: got %d, want %d", code, ExitMismatch)
	}
	if strings.TrimSpace(stdout) != "INVALID" {
		t.Fatalf("stdout: %q", stdout)
	}
}

func TestRun_KeysVerify_Base64(t *testing.T) {
	dir := privateDir(t)
	signCode, signOut, _ := runCLI(t,
		[]string{"keys", "sign", "--format", "base64", "--json"},
		testMnemonic+"\nm")
	if signCode != ExitOK {
		t.Fatalf("sign: %d", signCode)
	}
	var sj signJSON
	if err := json.Unmarshal([]byte(signOut), &sj); err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(dir, "pub")
	sigPath := filepath.Join(dir, "sig")
	msgPath := filepath.Join(dir, "msg")
	if err := os.WriteFile(pubPath, []byte(sj.PublicKeyHex), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sigPath, []byte(sj.SignatureEncoded), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(msgPath, []byte("m"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, _ := runCLI(t,
		[]string{"keys", "verify",
			"--pubkey-file", pubPath,
			"--signature-file", sigPath,
			"--signature-format", "base64",
			"--message-file", msgPath},
		"")
	if code != ExitOK {
		t.Fatalf("verify exit: got %d", code)
	}
}

func TestRun_KeysVerify_MissingRequired(t *testing.T) {
	code, _, stderr := runCLI(t, []string{"keys", "verify"}, "")
	if code != ExitUsage {
		t.Fatalf("exit code: got %d", code)
	}
	if !strings.Contains(stderr, "--pubkey-file") {
		t.Fatalf("stderr: %q", stderr)
	}
}

func TestRun_KeysVerify_UnknownScheme(t *testing.T) {
	code, _, stderr := runCLI(t,
		[]string{"keys", "verify",
			"--scheme", "nope",
			"--pubkey-file", "/dev/null",
			"--signature-file", "/dev/null"},
		"")
	if code != ExitUsage {
		t.Fatalf("exit code: got %d", code)
	}
	if !strings.Contains(stderr, "unknown scheme") {
		t.Fatalf("stderr: %q", stderr)
	}
}

func TestRun_KeysVerify_BadPubkey(t *testing.T) {
	code, _, stderr := runCLI(t,
		[]string{"keys", "verify",
			"--pubkey-file", "/no/such",
			"--signature-file", "/no/such"},
		"")
	if code != ExitFail {
		t.Fatalf("exit code: got %d", code)
	}
	if !strings.Contains(stderr, "open ") {
		t.Fatalf("stderr: %q", stderr)
	}
}

func TestRun_KeysVerify_BadSigFormat(t *testing.T) {
	dir := privateDir(t)
	pub := filepath.Join(dir, "pub")
	sig := filepath.Join(dir, "sig")
	if err := os.WriteFile(pub, []byte(hex.EncodeToString(bytes.Repeat([]byte{0}, 1952))), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sig, []byte("whatever"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, stderr := runCLI(t,
		[]string{"keys", "verify",
			"--pubkey-file", pub,
			"--signature-file", sig,
			"--signature-format", "octal"},
		"",
	)
	if code != ExitUsage {
		t.Fatalf("exit code: got %d", code)
	}
	if !strings.Contains(stderr, "unknown signature format") {
		t.Fatalf("stderr: %q", stderr)
	}
}

func TestRun_PassphraseEnv(t *testing.T) {
	t.Setenv("CHAINPQ_TEST_PASS", "a-passphrase")
	// Without passphrase.
	_, out1, _ := runCLI(t, []string{"keys", "show", "--json"}, testMnemonic+"\n")
	// With passphrase.
	_, out2, _ := runCLI(t, []string{"keys", "show", "--json", "--passphrase-env", "CHAINPQ_TEST_PASS"},
		testMnemonic+"\n")
	var v1, v2 publicView
	if err := json.Unmarshal([]byte(out1), &v1); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(out2), &v2); err != nil {
		t.Fatal(err)
	}
	if v1.Fingerprint == "" || v2.Fingerprint == "" {
		t.Fatalf("fingerprints empty: %v %v", v1, v2)
	}
	if v1.Fingerprint == v2.Fingerprint {
		t.Fatalf("passphrase did not change derivation: both %s", v1.Fingerprint)
	}
}

func TestFormatPQHDPath(t *testing.T) {
	p, err := (&derivFlags{scheme: "mldsa87", coinType: 118, account: 2, index: 5}).params()
	if err != nil {
		t.Fatal(err)
	}
	got := formatPQHDPath(p)
	want := "m/83696968'/505153'/118'/202'/2'/5'"
	if got != want {
		t.Fatalf("got %q; want %q", got, want)
	}
}

func TestReadMnemonic_TooLong(t *testing.T) {
	long := strings.Repeat("abandon ", 300)
	_, err := readMnemonic(strings.NewReader(long))
	if err == nil {
		t.Fatal("expected error")
	}
	if !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("err: %v", err)
	}
}

// Ensure the default view and JSON envelope types round-trip.
func TestPublicView_JSON(t *testing.T) {
	v := publicView{Scheme: "ML-DSA-65", Path: "m/x", Fingerprint: "ab", PublicKeyHex: "cd"}
	var buf bytes.Buffer
	if err := writeJSON(&buf, v); err != nil {
		t.Fatal(err)
	}
	var back publicView
	if err := json.Unmarshal(buf.Bytes(), &back); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprintf("%+v", back) != fmt.Sprintf("%+v", v) {
		t.Fatalf("round-trip mismatch: %+v vs %+v", back, v)
	}
}

// privateDir returns a fresh temporary directory narrowed to mode 0700.
// testing.TB.TempDir creates its directories with the process umask
// applied to 0777 (typically 0755), which keyring.Open refuses.
func privateDir(tb testing.TB) string {
	tb.Helper()
	dir := tb.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		tb.Fatalf("Chmod: %v", err)
	}
	return dir
}
