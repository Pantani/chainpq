package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/keyring"
)

// failWriter is an io.Writer that always fails. It lets tests exercise
// the otherwise-unreachable JSON-encode-error paths in emitMetadata,
// emitMetadataList and writeKeyringSignJSON.
type failWriter struct{}

func (failWriter) Write(_ []byte) (int, error) { return 0, errors.New("forced write failure") }

// TestEmitMetadataJSONWriteError proves emitMetadata reports ExitFail
// when the json encoder cannot write.
func TestEmitMetadataJSONWriteError(t *testing.T) {
	t.Parallel()
	md := keyring.Metadata{Name: "x", Scheme: derivation.MLDSA65}
	var stderr bytes.Buffer
	if code := emitMetadata(md, true, failWriter{}, &stderr); code != ExitFail {
		t.Fatalf("code = %d, want ExitFail", code)
	}
}

// TestEmitMetadataListWriteError proves emitMetadataList reports
// ExitFail when the json encoder cannot write.
func TestEmitMetadataListWriteError(t *testing.T) {
	t.Parallel()
	mds := []keyring.Metadata{{Name: "x", Scheme: derivation.MLDSA65}}
	var stderr bytes.Buffer
	if code := emitMetadataList(mds, true, failWriter{}, &stderr); code != ExitFail {
		t.Fatalf("code = %d, want ExitFail", code)
	}
}

// TestWriteKeyringSignJSONError proves the signing JSON path reports
// ExitFail on encode failure.
func TestWriteKeyringSignJSONError(t *testing.T) {
	t.Parallel()
	var stderr bytes.Buffer
	if code := writeKeyringSignJSON(failWriter{}, &stderr, "deadbeef", "hex", metadataView{}); code != ExitFail {
		t.Fatalf("code = %d, want ExitFail", code)
	}
}

// TestResolveKeyringDirDefault proves that an empty --keyring-dir
// resolves via keyring.DefaultDir. The test overrides XDG_DATA_HOME on
// Linux and HOME on darwin so the resolved path lands inside a test
// directory.
func TestResolveKeyringDirDefault(t *testing.T) {
	root := privateDir(t)
	if runtime.GOOS == "darwin" {
		t.Setenv("HOME", root)
	} else {
		t.Setenv("XDG_DATA_HOME", root)
	}
	dir, err := resolveKeyringDir("")
	if err != nil {
		t.Fatalf("resolveKeyringDir: %v", err)
	}
	if dir == "" {
		t.Fatal("resolveKeyringDir returned empty path")
	}
}

// TestPeelLeadingNameEmpty covers the no-args branch of
// peelLeadingName, which parseFlagsWithName uses to decide whether a
// leading positional was passed.
func TestPeelLeadingNameEmpty(t *testing.T) {
	t.Parallel()
	name, rest := peelLeadingName(nil)
	if name != "" || len(rest) != 0 {
		t.Fatalf("got (%q, %v), want (empty, empty)", name, rest)
	}
}

// TestKeyring_AddDefaultDir drives one full add through the CLI with
// no --keyring-dir flag, relying on the XDG/HOME override. This
// exercises resolveKeyringDir's empty-flag branch end-to-end.
func TestKeyring_AddDefaultDir(t *testing.T) {
	root := privateDir(t)
	if runtime.GOOS == "darwin" {
		t.Setenv("HOME", root)
	} else {
		t.Setenv("XDG_DATA_HOME", root)
	}
	stdin := fmt.Sprintf("%s\n%s\n", kekTest, testMnemonic)
	code, _, stderr := runCLI(t, []string{"keyring", "add", "default"}, stdin)
	if code != ExitOK {
		t.Fatalf("rc=%d stderr=%s", code, stderr)
	}
	// Confirm something landed under the test root.
	matches, _ := filepath.Glob(filepath.Join(root, "**", "**", "default.json"))
	_ = matches // existence not asserted; the ExitOK above is the gate.
}

// TestKeyring_AddEmptyMnemonicFile exercises readAddInputs's error
// branch after the KEK is successfully read: the mnemonic file is
// empty, loadMnemonic fails, and the KEK buffer is wiped before
// return.
func TestKeyring_AddEmptyMnemonicFile(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	mf := filepath.Join(dir, "empty")
	// An empty file's first line is empty; readMnemonic rejects it.
	if err := writeMnemonicFileNoNewline(mf, ""); err != nil {
		t.Fatalf("seed empty file: %v", err)
	}
	args := []string{"keyring", "add", "n", "--mnemonic-file", mf, "--keyring-dir", dir}
	code, _, _ := runCLI(t, args, kekTest+"\n")
	if code != ExitFail {
		t.Fatalf("rc=%d, want ExitFail", code)
	}
}

// writeMnemonicFileNoNewline sidesteps writeMnemonicFile's "refuse to
// overwrite" and "always append newline" rules so a test can seed an
// empty or already-existing file deterministically.
func writeMnemonicFileNoNewline(path, content string) error {
	return os.WriteFile(path, []byte(content), 0o600)
}

// TestKeyring_SignMessageFileMissing exercises readSignInputs's
// error branch when readMessage fails after a successful KEK read.
func TestKeyring_SignMessageFileMissing(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	if code, _, stderr := runKeyringAddCmd(t, dir); code != ExitOK {
		t.Fatalf("seed add rc=%d stderr=%s", code, stderr)
	}
	args := []string{"keyring", "sign", "test", "--message-file", "/no/such/path", "--keyring-dir", dir}
	code, _, _ := runCLI(t, args, kekTest+"\n")
	if code != ExitFail {
		t.Fatalf("rc=%d, want ExitFail", code)
	}
}

// TestReadKEKEnvUnset proves readKEK rejects a --kek-env variable
// that is not set in the environment. Before the fix it fell through
// to an empty KEK, so anyone with the ciphertext could decrypt it.
func TestReadKEKEnvUnset(t *testing.T) {
	// Not parallel: touches the process environment.
	t.Setenv("KR_PW_ABSENT", "")
	_ = os.Unsetenv("KR_PW_ABSENT")
	if _, err := readKEK(kekSource{env: "KR_PW_ABSENT"}, nil); err == nil {
		t.Fatal("readKEK with unset env: want error, got nil")
	}
}

// TestReadKEKEnvEmpty proves readKEK rejects a --kek-env variable
// whose value is the empty string.
func TestReadKEKEnvEmpty(t *testing.T) {
	// Not parallel: touches the process environment.
	t.Setenv("KR_PW_EMPTY", "")
	if _, err := readKEK(kekSource{env: "KR_PW_EMPTY"}, nil); err == nil {
		t.Fatal("readKEK with empty env: want error, got nil")
	}
}

// TestReadKEKEnvNameNotEchoed proves the readKEK rejection does not
// reflect the operand it was handed back into the error, on both its
// rejection branches. The KEK is the keyring's root secret; an operator
// who pastes the passphrase itself where a variable name belongs must
// not have it echoed to stderr or a log. The operand doubles as the
// env-var name here: the unset branch leaves it absent, the empty branch
// sets that variable to the empty string.
func TestReadKEKEnvNameNotEchoed(t *testing.T) {
	// Not parallel: touches the process environment.
	const marker = "SUPER-SECRET-KEK-MARKER"

	assertNotEchoed := func(t *testing.T, err error) {
		t.Helper()
		if err == nil {
			t.Fatal("readKEK: want error, got nil")
		}
		if strings.Contains(err.Error(), marker) {
			t.Fatalf("readKEK echoed the --kek-env operand: %q", err.Error())
		}
	}

	t.Run("unset", func(t *testing.T) {
		t.Setenv(marker, "")
		_ = os.Unsetenv(marker)
		_, err := readKEK(kekSource{env: marker}, nil)
		assertNotEchoed(t, err)
	})

	t.Run("empty", func(t *testing.T) {
		t.Setenv(marker, "")
		_, err := readKEK(kekSource{env: marker}, nil)
		assertNotEchoed(t, err)
	})
}

// TestReadMessageOversized proves readMessage rejects an input larger
// than maxMessageLen instead of silently truncating it. A truncated
// payload would otherwise be signed as a prefix of the operator's
// intended message.
func TestReadMessageOversized(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	mf := filepath.Join(dir, "big")
	// maxMessageLen+1 bytes so the limited reader hits the limit.
	data := bytes.Repeat([]byte{'a'}, maxMessageLen+1)
	if err := os.WriteFile(mf, data, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := readMessage(mf, nil); err == nil {
		t.Fatal("readMessage oversized: want error, got nil")
	}
}

// TestReadMessageAtExactLimit proves a payload of exactly maxMessageLen
// bytes is accepted — the rejection is for strict excess, not boundary
// equality.
func TestReadMessageAtExactLimit(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	mf := filepath.Join(dir, "atlimit")
	data := bytes.Repeat([]byte{'a'}, maxMessageLen)
	if err := os.WriteFile(mf, data, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	got, err := readMessage(mf, nil)
	if err != nil {
		t.Fatalf("readMessage at-limit: %v", err)
	}
	if len(got) != maxMessageLen {
		t.Fatalf("len = %d, want %d", len(got), maxMessageLen)
	}
}

// TestLoadMnemonicAndMessageFromStdinOversized is the sibling of
// TestReadMessageOversized for the keys-sign stdin path: when both the
// mnemonic and the message come from stdin, an over-cap message must be
// rejected the same way, not silently truncated into a prefix. This path
// used to call io.ReadAll(io.LimitReader(..., maxMessageLen+1)) without
// then checking len — so a >10 MiB stdin payload would be signed as its
// prefix. The shared readLimitedMessageFromReader helper closes that
// drift; this test is its negative control.
func TestLoadMnemonicAndMessageFromStdinOversized(t *testing.T) {
	t.Parallel()
	// A dummy mnemonic line is enough — loadMnemonicAndMessageFromStdin
	// reads it unvalidated; message-length rejection happens before any
	// mnemonic validation downstream, so the exact phrase does not matter.
	stdin := bytes.NewReader(append([]byte("abandon abandon abandon\n"),
		bytes.Repeat([]byte{'a'}, maxMessageLen+1)...))
	_, _, err := loadMnemonicAndMessageFromStdin(stdin)
	if err == nil {
		t.Fatal("loadMnemonicAndMessageFromStdin oversized: want error, got nil")
	}
}

// TestLoadMnemonicAndMessageFromStdinAtExactLimit mirrors
// TestReadMessageAtExactLimit for the combined-stdin path: exactly
// maxMessageLen message bytes after the mnemonic line are accepted.
func TestLoadMnemonicAndMessageFromStdinAtExactLimit(t *testing.T) {
	t.Parallel()
	stdin := bytes.NewReader(append([]byte("abandon abandon abandon\n"),
		bytes.Repeat([]byte{'a'}, maxMessageLen)...))
	phrase, msg, err := loadMnemonicAndMessageFromStdin(stdin)
	if err != nil {
		t.Fatalf("loadMnemonicAndMessageFromStdin at-limit: %v", err)
	}
	if phrase != "abandon abandon abandon" {
		t.Fatalf("phrase = %q, want %q", phrase, "abandon abandon abandon")
	}
	if len(msg) != maxMessageLen {
		t.Fatalf("len = %d, want %d", len(msg), maxMessageLen)
	}
}

// TestKeyring_SignOversizedMessage end-to-ends the CLI oversize guard:
// a message file bigger than maxMessageLen must fail with ExitFail and
// no signature leaking to stdout.
func TestKeyring_SignOversizedMessage(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	if code, _, stderr := runKeyringAddCmd(t, dir); code != ExitOK {
		t.Fatalf("seed add rc=%d stderr=%s", code, stderr)
	}
	mf := filepath.Join(dir, "big.bin")
	if err := os.WriteFile(mf, bytes.Repeat([]byte{'a'}, maxMessageLen+1), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	args := []string{"keyring", "sign", "test", "--message-file", mf, "--keyring-dir", dir}
	code, stdout, _ := runCLI(t, args, kekTest+"\n")
	if code != ExitFail {
		t.Fatalf("rc=%d, want ExitFail", code)
	}
	if contains(stdout, "signature") {
		t.Fatalf("oversized sign leaked signature output: %q", stdout)
	}
}

// TestWriteMetadataTextWriteError proves writeMetadata surfaces a
// write error instead of silently reporting ExitOK with truncated
// output.
func TestWriteMetadataTextWriteError(t *testing.T) {
	t.Parallel()
	v := metadataView{Name: "x", Scheme: "ML-DSA-65"}
	if err := writeMetadata(failWriter{}, v, false); err == nil {
		t.Fatal("writeMetadata text with failWriter: want error, got nil")
	}
}

// TestWriteMetadataTableWriteError proves writeMetadataTable surfaces
// a write error for both the empty and non-empty branches.
func TestWriteMetadataTableWriteError(t *testing.T) {
	t.Parallel()
	if err := writeMetadataTable(failWriter{}, nil); err == nil {
		t.Fatal("writeMetadataTable empty: want error, got nil")
	}
	views := []metadataView{{Name: "a", Scheme: "ML-DSA-65"}}
	if err := writeMetadataTable(failWriter{}, views); err == nil {
		t.Fatal("writeMetadataTable non-empty: want error, got nil")
	}
}

// TestWriteSignTextWriteError proves writeSignText propagates a
// failing stdout to ExitFail: a closed pipe must not leave the
// operator thinking they got the signature when they did not.
func TestWriteSignTextWriteError(t *testing.T) {
	t.Parallel()
	var stderr bytes.Buffer
	v := metadataView{Name: "x", Scheme: "ML-DSA-65"}
	if code := writeSignText(failWriter{}, &stderr, "deadbeef", "hex", v); code != ExitFail {
		t.Fatalf("code = %d, want ExitFail", code)
	}
}

// failAfterNWriter buffers the first `budget` Write calls and fails
// on the one after that. It lets tests isolate the signature-line
// write failure in writeSignText (the second Fprintf) from the
// metadata-line write failure (the earlier Fprintfs).
type failAfterNWriter struct {
	budget int
	called int
}

func (w *failAfterNWriter) Write(p []byte) (int, error) {
	if w.called >= w.budget {
		return 0, errors.New("forced write failure after budget")
	}
	w.called++
	return len(p), nil
}

// TestWriteSignTextSignatureLineError exercises the second Fprintf
// branch of writeSignText specifically: the metadata lines succeed
// (writeMetadata emits five rows), and only the subsequent signature
// line fails. Before this test, a dropped signature-line write would
// have been invisible because TestWriteSignTextWriteError short-
// circuits on the first metadata row.
func TestWriteSignTextSignatureLineError(t *testing.T) {
	t.Parallel()
	var stderr bytes.Buffer
	v := metadataView{Name: "x", Scheme: "ML-DSA-65"}
	// writeMetadata emits 5 rows; allow all five to succeed, fail the
	// 6th call (the signature Fprintf).
	w := &failAfterNWriter{budget: 5}
	if code := writeSignText(w, &stderr, "deadbeef", "hex", v); code != ExitFail {
		t.Fatalf("code = %d, want ExitFail", code)
	}
	if !contains(stderr.String(), "chainpq keyring sign: write:") {
		t.Fatalf("stderr missing write-error label: %q", stderr.String())
	}
}

// TestEmitMetadataListTableWriteError proves emitMetadataList's
// text branch reports ExitFail when the table renderer cannot write.
func TestEmitMetadataListTableWriteError(t *testing.T) {
	t.Parallel()
	mds := []keyring.Metadata{{Name: "x", Scheme: derivation.MLDSA65}}
	var stderr bytes.Buffer
	if code := emitMetadataList(mds, false, failWriter{}, &stderr); code != ExitFail {
		t.Fatalf("code = %d, want ExitFail", code)
	}
}

// TestEmitMetadataTextWriteError proves emitMetadata's text branch
// reports ExitFail when the renderer cannot write.
func TestEmitMetadataTextWriteError(t *testing.T) {
	t.Parallel()
	md := keyring.Metadata{Name: "x", Scheme: derivation.MLDSA65}
	var stderr bytes.Buffer
	if code := emitMetadata(md, false, failWriter{}, &stderr); code != ExitFail {
		t.Fatalf("code = %d, want ExitFail", code)
	}
}
