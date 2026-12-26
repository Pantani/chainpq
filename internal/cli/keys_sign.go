package cli

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"

	"github.com/Pantani/chainpq/signature"
	"github.com/Pantani/chainpq/wallet"
)

// signArgs bundles parsed flags for runKeysSign.
type signArgs struct {
	deriv        *derivFlags
	mnemonicFile string
	messageFile  string
	context      string
	format       string
	asJSON       bool
}

func parseSignFlags(args []string, stderr io.Writer) (*signArgs, error) {
	fs := flag.NewFlagSet("chainpq keys sign", flag.ContinueOnError)
	fs.SetOutput(stderr)
	a := &signArgs{deriv: attachDerivFlags(fs)}
	fs.StringVar(&a.mnemonicFile, "mnemonic-file", "",
		"file to read mnemonic from (one line); default or '-' = stdin")
	fs.StringVar(&a.messageFile, "message-file", "",
		"file to read the message from; default or '-' = stdin (after the mnemonic, if the mnemonic also comes from stdin)")
	fs.StringVar(&a.context, "context", "",
		"FIPS 204 signing context (<=255 bytes); must match on verify")
	fs.StringVar(&a.format, "format", "hex",
		"signature output format: hex or base64")
	fs.BoolVar(&a.asJSON, "json", false, "emit output as JSON")
	if err := parseFlagsOnly(fs, args); err != nil {
		return nil, err
	}
	return a, nil
}

// runKeysSign restores a wallet, signs the message, and prints the signature
// plus the non-secret public view. If both the mnemonic and the message come
// from stdin, the first line is the mnemonic and the rest is the message.
func runKeysSign(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	a, err := parseSignFlags(args, stderr)
	if err != nil {
		return parseExit(err)
	}
	params, pass, err := resolveDerivation(a.deriv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keys sign: %v\n", err)
		return ExitUsage
	}
	phrase, msg, err := loadMnemonicAndMessage(a, stdin)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keys sign: %v\n", err)
		return ExitFail
	}
	w, err := wallet.Restore(phrase, pass, params)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keys sign: %v\n", err)
		return ExitFail
	}
	defer w.Destroy()
	sig, err := w.Sign(msg, &signature.Options{Context: a.context})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keys sign: %v\n", err)
		return ExitFail
	}
	return emitSign(a, sig, viewOf(w, params), stdout, stderr)
}

// loadMnemonicAndMessage reads the mnemonic from its configured source and the
// message from its configured source. When both default to stdin, stdin is
// read once: its first line is the mnemonic, the remainder is the message.
func loadMnemonicAndMessage(a *signArgs, stdin io.Reader) (string, []byte, error) {
	if stdinSource(a.mnemonicFile) && stdinSource(a.messageFile) {
		return loadMnemonicAndMessageFromStdin(stdin)
	}
	return loadMnemonicAndMessageSeparate(a, stdin)
}

// stdinSource reports whether path means "read from stdin" (empty or "-").
func stdinSource(path string) bool {
	return path == "" || path == "-"
}

// loadMnemonicAndMessageFromStdin reads both the mnemonic and the message
// from one stdin stream: first line as mnemonic, remainder as message. The
// message read goes through readLimitedMessageFromReader, which enforces the
// same cap readMessage enforces — a stdin message over the cap is rejected,
// never silently truncated into a prefix.
func loadMnemonicAndMessageFromStdin(stdin io.Reader) (string, []byte, error) {
	phrase, err := readMnemonic(stdin)
	if err != nil {
		return "", nil, err
	}
	msg, err := readLimitedMessageFromReader(stdin)
	if err != nil {
		return "", nil, err
	}
	return phrase, msg, nil
}

// loadMnemonicAndMessageSeparate reads the mnemonic and message from the
// configured sources independently (file or stdin, per flag).
func loadMnemonicAndMessageSeparate(a *signArgs, stdin io.Reader) (string, []byte, error) {
	phrase, err := loadMnemonic(a.mnemonicFile, stdin)
	if err != nil {
		return "", nil, err
	}
	msg, err := readMessage(a.messageFile, stdin)
	if err != nil {
		return "", nil, err
	}
	return phrase, msg, nil
}

// emitSign formats and writes the signature plus the public view.
func emitSign(a *signArgs, sig []byte, v publicView, stdout, stderr io.Writer) int {
	encoded, err := encodeSignature(sig, a.format)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keys sign: %v\n", err)
		return ExitUsage
	}
	if a.asJSON {
		return writeSignJSON(stdout, stderr, encoded, a.format, v)
	}
	if code := writeViewOrFail(stdout, stderr, "sign", v, false); code != ExitOK {
		return code
	}
	if _, err := fmt.Fprintf(stdout, "signature (%s): %s\n", a.format, encoded); err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keys sign: write signature: %v\n", err)
		return ExitFail
	}
	return ExitOK
}

func writeSignJSON(stdout, stderr io.Writer, encoded, format string, v publicView) int {
	out := signJSON{
		publicView:       v,
		SignatureFormat:  format,
		SignatureEncoded: encoded,
	}
	if err := json.NewEncoder(stdout).Encode(out); err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keys sign: encode: %v\n", err)
		return ExitFail
	}
	return ExitOK
}

// encodeSignature renders sig as hex or base64 (standard, padded).
func encodeSignature(sig []byte, format string) (string, error) {
	switch format {
	case "hex":
		return hex.EncodeToString(sig), nil
	case "base64":
		return base64.StdEncoding.EncodeToString(sig), nil
	}
	return "", fmt.Errorf("unknown signature format %q (want hex or base64)", format)
}

type signJSON struct {
	publicView
	SignatureFormat  string `json:"signature_format"`
	SignatureEncoded string `json:"signature"`
}
