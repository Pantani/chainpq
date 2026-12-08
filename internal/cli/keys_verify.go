package cli

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/signature"
)

// verifyArgs bundles parsed flags for runKeysVerify.
type verifyArgs struct {
	scheme        string
	pubkeyFile    string
	signatureFile string
	sigFormat     string
	messageFile   string
	context       string
}

func parseVerifyFlags(args []string, stderr io.Writer) (*verifyArgs, error) {
	fs := flag.NewFlagSet("chainpq keys verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	a := &verifyArgs{}
	fs.StringVar(&a.scheme, "scheme", "mldsa65",
		"signature scheme: mldsa44, mldsa65, mldsa87")
	fs.StringVar(&a.pubkeyFile, "pubkey-file", "",
		"path to a hex-encoded public key (required)")
	fs.StringVar(&a.signatureFile, "signature-file", "",
		"path to a hex- or base64-encoded signature (required)")
	fs.StringVar(&a.sigFormat, "signature-format", "hex",
		"signature file encoding: hex or base64")
	fs.StringVar(&a.messageFile, "message-file", "",
		"file to read the message from; default or '-' = stdin")
	fs.StringVar(&a.context, "context", "",
		"FIPS 204 signing context (<=255 bytes); must match the signer")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if a.pubkeyFile == "" || a.signatureFile == "" {
		return nil, fmt.Errorf("--pubkey-file and --signature-file are required")
	}
	return a, nil
}

// runKeysVerify verifies sig over message under pub for the chosen scheme.
// It exits ExitOK on a valid signature, ExitMismatch on a cryptographic
// failure, and ExitFail or ExitUsage on anything else.
func runKeysVerify(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	a, err := parseVerifyFlags(args, stderr)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keys verify: %v\n", err)
		return ExitUsage
	}
	sch, err := parseScheme(a.scheme)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keys verify: %v\n", err)
		return ExitUsage
	}
	pub, sig, msg, err := loadVerifyInputs(a, stdin)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keys verify: %v\n", err)
		return ExitFail
	}
	return reportVerify(sch, pub, sig, msg, a.context, stdout, stderr)
}

// loadVerifyInputs reads the three inputs: hex public key, signature (hex or
// base64), and the message bytes from the configured source.
func loadVerifyInputs(a *verifyArgs, stdin io.Reader) ([]byte, []byte, []byte, error) {
	pub, err := readHexFile(a.pubkeyFile)
	if err != nil {
		return nil, nil, nil, err
	}
	sig, err := readSignatureFile(a.signatureFile, a.sigFormat)
	if err != nil {
		return nil, nil, nil, err
	}
	msg, err := readMessage(a.messageFile, stdin)
	if err != nil {
		return nil, nil, nil, err
	}
	return pub, sig, msg, nil
}

// readSignatureFile reads the signature file and decodes it as hex or base64,
// ignoring surrounding whitespace.
func readSignatureFile(path, format string) ([]byte, error) {
	data, err := readSignatureBytes(path)
	if err != nil {
		return nil, err
	}
	switch format {
	case "hex":
		return hex.DecodeString(data)
	case "base64":
		return base64.StdEncoding.DecodeString(data)
	}
	return nil, fmt.Errorf("unknown signature format %q (want hex or base64)", format)
}

// readSignatureBytes reads the raw text of the signature file with whitespace
// stripped. It is split out so readSignatureFile stays under the complexity gate.
func readSignatureBytes(path string) (string, error) {
	data, err := os.ReadFile(path) //nolint:gosec // path is operator-supplied by design.
	if err != nil {
		return "", fmt.Errorf("open %s: %w", path, err)
	}
	return strings.Join(strings.Fields(string(data)), ""), nil
}

// reportVerify runs the backend verification and prints the outcome.
func reportVerify(sch derivation.Scheme, pub, sig, msg []byte, context string, stdout, stderr io.Writer) int {
	err := signature.Verify(sch, pub, msg, sig, &signature.Options{Context: context})
	if err == nil {
		_, _ = fmt.Fprintln(stdout, "OK")
		return ExitOK
	}
	if errors.Is(err, chainpq.ErrVerification) {
		_, _ = fmt.Fprintln(stdout, "INVALID")
		return ExitMismatch
	}
	_, _ = fmt.Fprintf(stderr, "chainpq keys verify: %v\n", err)
	return ExitFail
}
