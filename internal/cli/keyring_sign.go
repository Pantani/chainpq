package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"

	"github.com/Pantani/chainpq/internal/wipe"
	"github.com/Pantani/chainpq/keyring"
	"github.com/Pantani/chainpq/signature"
	"github.com/Pantani/chainpq/wallet"
)

// keyringSignArgs bundles parsed flags for runKeyringSign.
type keyringSignArgs struct {
	keyringDir  string
	kekEnv      string
	messageFile string
	context     string
	format      string
	asJSON      bool
	noAudit     bool
}

func parseKeyringSignFlags(args []string, stderr io.Writer) (*keyringSignArgs, string, error) {
	fs := flag.NewFlagSet("chainpq keyring sign", flag.ContinueOnError)
	fs.SetOutput(stderr)
	a := &keyringSignArgs{}
	fs.StringVar(&a.keyringDir, "keyring-dir", "",
		"keyring directory; empty = default per OS")
	fs.StringVar(&a.kekEnv, "kek-env", "",
		"environment variable holding the keyring passphrase (KEK); empty = read one line from stdin before the message")
	fs.StringVar(&a.messageFile, "message-file", "",
		"file to read the message from; default or '-' = stdin (after the KEK line, if the KEK also comes from stdin)")
	fs.StringVar(&a.context, "context", "",
		"FIPS 204 signing context (<=255 bytes); must match on verify")
	fs.StringVar(&a.format, "format", "hex",
		"signature output format: hex or base64")
	fs.BoolVar(&a.asJSON, "json", false, "emit output as JSON")
	attachNoAudit(fs, &a.noAudit)
	name, err := parseFlagsWithName(fs, args)
	if err != nil {
		return nil, "", err
	}
	return a, name, nil
}

// runKeyringSign decrypts the named entry and signs a message with it.
// Order of reads when KEK and message both come from stdin: KEK first
// (one line), then the message (remaining bytes, up to maxMessageLen).
func runKeyringSign(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	a, name, err := parseKeyringSignFlags(args, stderr)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keyring sign: %v\n", err)
		return ExitUsage
	}
	kek, msg, err := readSignInputs(a, stdin)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keyring sign: %v\n", err)
		return ExitFail
	}
	defer wipe.Bytes(kek)
	w, md, err := openEntry(a.keyringDir, name, kek, a.noAudit)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keyring sign: %v\n", err)
		return ExitFail
	}
	defer w.Destroy()
	return signAndEmit(a, w, md, msg, stdout, stderr)
}

// readSignInputs reads the KEK and the message in the documented order
// (KEK first, message second).
func readSignInputs(a *keyringSignArgs, stdin io.Reader) ([]byte, []byte, error) {
	kek, err := readKEK(kekSource{env: a.kekEnv}, stdin)
	if err != nil {
		return nil, nil, err
	}
	msg, err := readMessage(a.messageFile, stdin)
	if err != nil {
		wipe.Bytes(kek)
		return nil, nil, err
	}
	return kek, msg, nil
}

// openEntry opens the keyring, loads the named entry, and returns the
// reconstructed wallet with its public metadata.
func openEntry(dirFlag, name string, kek []byte, noAudit bool) (*wallet.Wallet, keyring.Metadata, error) {
	k, err := openKeyring(dirFlag, noAudit)
	if err != nil {
		return nil, keyring.Metadata{}, err
	}
	defer func() { _ = k.Close() }()
	return k.Load(name, kek)
}

// signAndEmit signs msg under w's key and prints the encoded signature
// plus the public metadata.
func signAndEmit(a *keyringSignArgs, w *wallet.Wallet, md keyring.Metadata, msg []byte, stdout, stderr io.Writer) int {
	sig, err := w.Sign(msg, &signature.Options{Context: a.context})
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keyring sign: %v\n", err)
		return ExitFail
	}
	encoded, err := encodeSignature(sig, a.format)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keyring sign: %v\n", err)
		return ExitUsage
	}
	if a.asJSON {
		return writeKeyringSignJSON(stdout, stderr, encoded, a.format, viewOfMetadata(md))
	}
	return writeSignText(stdout, stderr, encoded, a.format, viewOfMetadata(md))
}

// writeSignText emits the text-mode signing output and surfaces write
// errors as ExitFail: a closed stdout would otherwise let the command
// report success while the signature never reached the operator.
func writeSignText(stdout, stderr io.Writer, encoded, format string, v metadataView) int {
	if err := writeMetadata(stdout, v, false); err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keyring sign: write: %v\n", err)
		return ExitFail
	}
	if _, err := fmt.Fprintf(stdout, "signature (%s): %s\n", format, encoded); err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keyring sign: write: %v\n", err)
		return ExitFail
	}
	return ExitOK
}

type keyringSignJSON struct {
	metadataView
	SignatureFormat  string `json:"signature_format"`
	SignatureEncoded string `json:"signature"`
}

// writeKeyringSignJSON encodes the signing result as JSON.
func writeKeyringSignJSON(stdout, stderr io.Writer, encoded, format string, v metadataView) int {
	out := keyringSignJSON{
		metadataView:     v,
		SignatureFormat:  format,
		SignatureEncoded: encoded,
	}
	if err := json.NewEncoder(stdout).Encode(out); err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keyring sign: encode: %v\n", err)
		return ExitFail
	}
	return ExitOK
}
