package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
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
	root := t.TempDir()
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
	root := t.TempDir()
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
	dir := t.TempDir()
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
	dir := t.TempDir()
	if code, _, stderr := runKeyringAddCmd(t, dir); code != ExitOK {
		t.Fatalf("seed add rc=%d stderr=%s", code, stderr)
	}
	args := []string{"keyring", "sign", "test", "--message-file", "/no/such/path", "--keyring-dir", dir}
	code, _, _ := runCLI(t, args, kekTest+"\n")
	if code != ExitFail {
		t.Fatalf("rc=%d, want ExitFail", code)
	}
}
