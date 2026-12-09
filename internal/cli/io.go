package cli

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// maxMnemonicLen is the maximum length in bytes the CLI accepts for a mnemonic
// line. A 24-word English BIP-39 mnemonic fits in well under 256 bytes; the
// cap exists only to bound memory and refuse obviously bogus input early.
const maxMnemonicLen = 1024

// readMnemonic reads bytes from src up to and including the first newline (or
// EOF), strips surrounding whitespace, and returns the result as the candidate
// mnemonic. It rejects an empty phrase and any line longer than maxMnemonicLen
// bytes. If src is a file it is the caller's job to close it.
//
// It deliberately avoids bufio: when stdin carries both the mnemonic and
// (after a newline) the message bytes to sign, buffering would swallow message
// bytes into the buffer, leaving a subsequent io.ReadAll on src empty.
// Byte-at-a-time keeps the underlying stream in sync with what we consumed.
//
// The returned string is secret. Never log it, never embed it in an error.
func readMnemonic(src io.Reader) (string, error) {
	buf, err := readLineBytes(src, maxMnemonicLen, "mnemonic")
	if err != nil {
		return "", err
	}
	trimmed := strings.TrimSpace(string(buf))
	if trimmed == "" {
		return "", fmt.Errorf("mnemonic is empty")
	}
	return trimmed, nil
}

// readLineBytes reads from src one byte at a time until '\n' or EOF, returning
// the bytes before the newline. It rejects any line whose body exceeds maxLen.
// what names the input in error messages ("mnemonic", "keyring passphrase"),
// so a failure reading one secret is never reported as the other.
func readLineBytes(src io.Reader, maxLen int, what string) ([]byte, error) {
	buf := make([]byte, 0, 256)
	for {
		b, eof, err := readOneByte(src)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", what, err)
		}
		if eof || b == '\n' {
			return buf, nil
		}
		if len(buf) >= maxLen {
			return nil, fmt.Errorf("%s input exceeds %d bytes", what, maxLen)
		}
		buf = append(buf, b)
	}
}

// readOneByte reads exactly one byte from src. It reports eof=true when src is
// already at end of stream (no bytes read), so readLineBytes can treat it as a
// clean termination rather than a wrapped error.
func readOneByte(src io.Reader) (b byte, eof bool, err error) {
	var buf [1]byte
	if _, e := io.ReadFull(src, buf[:]); e != nil {
		if e == io.EOF {
			return 0, true, nil
		}
		return 0, false, e
	}
	return buf[0], false, nil
}

// openMnemonicSource picks the mnemonic input: --mnemonic-file FILE, or stdin
// when the flag is empty or "-". The returned closer is nil for stdin and a
// real *os.File for a path; callers must call it in defer.
func openMnemonicSource(path string, stdin io.Reader) (io.Reader, io.Closer, error) {
	if path == "" || path == "-" {
		return stdin, nil, nil
	}
	f, err := os.Open(path) //nolint:gosec // path is operator-supplied by design.
	if err != nil {
		return nil, nil, fmt.Errorf("open mnemonic file: %w", err)
	}
	return f, f, nil
}

// readMessage returns the message bytes to sign or verify, read either from
// path or from stdin when path is empty or "-". It reads at most maxMessageLen
// bytes so a pipe cannot cause unbounded allocation, and rejects any input
// that would exceed maxMessageLen rather than silently truncating it — a
// truncated message would otherwise be signed or verified against a prefix
// of what the operator intended.
func readMessage(path string, stdin io.Reader) ([]byte, error) {
	if path == "" || path == "-" {
		return readLimitedMessageFromReader(stdin)
	}
	f, err := os.Open(path) //nolint:gosec // path is operator-supplied by design.
	if err != nil {
		return nil, fmt.Errorf("open message file: %w", err)
	}
	defer f.Close() //nolint:errcheck // read-only file, best-effort.
	return readLimitedMessageFromReader(f)
}

// readLimitedMessageFromReader reads up to maxMessageLen bytes from src,
// rejecting any input that would exceed the cap rather than silently
// truncating it. Reading one byte past the limit is what lets this function
// distinguish an input of exactly maxMessageLen (valid) from one that
// overflows it (rejected). It is shared by every CLI site that reads a
// message from either a file or an already-open stdin reader, so the cap
// cannot drift between callers.
func readLimitedMessageFromReader(src io.Reader) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(src, maxMessageLen+1))
	if err != nil {
		return nil, fmt.Errorf("read message: %w", err)
	}
	if len(data) > maxMessageLen {
		return nil, fmt.Errorf("message exceeds %d bytes", maxMessageLen)
	}
	return data, nil
}

// maxMessageLen is the maximum message size the CLI accepts for signing or
// verification. Ten megabytes is far above any transaction payload and well
// below host memory, so a stray input cannot exhaust the process.
const maxMessageLen = 10 * 1024 * 1024

// readHexFile reads a file and decodes its content as hex, ignoring surrounding
// whitespace. It is used for public keys and signatures so the CLI can round-
// trip the hex it prints without any additional glue.
func readHexFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path) //nolint:gosec // path is operator-supplied by design.
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	return hex.DecodeString(strings.Join(strings.Fields(string(data)), ""))
}

// syncWriteCloser is the subset of *os.File writeMnemonicFile needs. The
// mnemonicSink seam lets tests inject a fake whose Write, Sync, or Close fails.
type syncWriteCloser interface {
	io.Writer
	Sync() error
	Close() error
}

// mnemonicSink adapts the opened file for writeMnemonicFile. Production code
// returns the file itself; tests rebind it to force a write-path failure.
var mnemonicSink = func(f *os.File) syncWriteCloser { return f }

// writeMnemonicFile writes phrase to path with mode 0600. It returns an error
// if the file already exists, so a caller cannot accidentally overwrite an
// existing backup. The file is the only copy of a freshly generated mnemonic,
// so success is reported only once the bytes are written, synced to disk, and
// the file closed without error; on any failure the partial file is removed so
// it cannot be mistaken for a backup. The phrase is never embedded in the
// error.
func writeMnemonicFile(path, phrase string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // path is operator-supplied by design.
	if err != nil {
		return fmt.Errorf("open mnemonic-out file: %w", err)
	}
	if err := writeSyncClose(mnemonicSink(f), phrase+"\n"); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("write mnemonic: %w", err)
	}
	return nil
}

// writeSyncClose writes s, syncs, and closes f, always attempting all three so
// the descriptor is never leaked, and returns the joined errors (nil when all
// three succeed).
func writeSyncClose(f syncWriteCloser, s string) error {
	_, werr := io.WriteString(f, s)
	serr := f.Sync()
	cerr := f.Close()
	return errors.Join(werr, serr, cerr)
}
