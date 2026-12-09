package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestKeysNew_StdoutWriteFailureFails proves `keys new` does not report
// success when the freshly generated mnemonic could not be written to stdout:
// that write is the only delivery of the phrase, so a failure must exit
// non-zero and say so on stderr, without echoing the phrase.
func TestKeysNew_StdoutWriteFailureFails(t *testing.T) {
	var stderr bytes.Buffer
	code := Run([]string{"keys", "new"}, strings.NewReader(""), failWriter{}, &stderr)
	if code != ExitFail {
		t.Fatalf("exit code = %d, want %d when stdout rejects the mnemonic", code, ExitFail)
	}
	if !strings.Contains(stderr.String(), "write mnemonic") {
		t.Fatalf("stderr = %q, want a write-mnemonic diagnostic", stderr.String())
	}
	if n := len(strings.Fields(stderr.String())); n > 12 {
		t.Fatalf("stderr has %d words; it must not carry a 24-word phrase", n)
	}
}

// fakeSink is a syncWriteCloser whose three operations fail on demand and
// which records that Close ran, so a test can assert the descriptor is not
// leaked on an earlier failure.
type fakeSink struct {
	writeErr, syncErr, closeErr error
	closed                      bool
}

func (s *fakeSink) Write(p []byte) (int, error) {
	if s.writeErr != nil {
		return 0, s.writeErr
	}
	return len(p), nil
}
func (s *fakeSink) Sync() error  { return s.syncErr }
func (s *fakeSink) Close() error { s.closed = true; return s.closeErr }

// TestWriteSyncClose covers each failure position of the write path and the
// success path: an error from Write, Sync, or Close alone must surface, and
// Close must run in every case.
func TestWriteSyncClose(t *testing.T) {
	t.Parallel()
	errW, errS, errC := errors.New("w"), errors.New("s"), errors.New("c")
	cases := []struct {
		name string
		sink *fakeSink
		want error
	}{
		{"ok", &fakeSink{}, nil},
		{"write", &fakeSink{writeErr: errW}, errW},
		{"sync", &fakeSink{syncErr: errS}, errS},
		{"close", &fakeSink{closeErr: errC}, errC},
	}
	for _, tc := range cases {
		err := writeSyncClose(tc.sink, "x")
		if !errors.Is(err, tc.want) {
			t.Fatalf("%s: err = %v, want %v", tc.name, err, tc.want)
		}
		if tc.want == nil && err != nil {
			t.Fatalf("%s: err = %v, want nil", tc.name, err)
		}
		if !tc.sink.closed {
			t.Fatalf("%s: Close was not called", tc.name)
		}
	}
}

// TestKeysNew_MnemonicFileWriteFailureFails proves `keys new --mnemonic-out`
// exits non-zero and removes the partial file when the phrase did not reach
// disk (here: Close reports the deferred write error a full disk produces).
// A zero exit there would leave an empty or truncated "backup" as the only
// record of the wallet.
func TestKeysNew_MnemonicFileWriteFailureFails(t *testing.T) {
	orig := mnemonicSink
	t.Cleanup(func() { mnemonicSink = orig })
	mnemonicSink = func(f *os.File) syncWriteCloser {
		_ = f.Close()
		return &fakeSink{closeErr: errors.New("close: forced failure")}
	}

	path := filepath.Join(privateDir(t), "backup.txt")
	code, stdout, stderr := runCLI(t, []string{"keys", "new", "--mnemonic-out", path}, "")
	if code != ExitFail {
		t.Fatalf("exit code = %d, want %d", code, ExitFail)
	}
	if !strings.Contains(stderr, "write mnemonic") {
		t.Fatalf("stderr = %q, want a write-mnemonic diagnostic", stderr)
	}
	if strings.Contains(stdout, "mnemonic written to") {
		t.Fatalf("stdout announced a backup that was not written: %q", stdout)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("partial mnemonic file left behind (stat err = %v)", err)
	}
}

// TestReadLineBytesNamesItsInput proves the over-length error names the input
// being read, so a keyring-passphrase failure is not reported as a mnemonic
// failure.
func TestReadLineBytesNamesItsInput(t *testing.T) {
	t.Parallel()
	_, err := readLineBytes(strings.NewReader("abcdef\n"), 3, "keyring passphrase")
	if err == nil || !strings.Contains(err.Error(), "keyring passphrase input exceeds 3 bytes") {
		t.Fatalf("err = %v, want it to name the keyring passphrase", err)
	}
	if strings.Contains(err.Error(), "mnemonic") {
		t.Fatalf("err = %v, must not mention the mnemonic", err)
	}
}
