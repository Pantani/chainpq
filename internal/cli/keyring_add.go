package cli

import (
	"flag"
	"fmt"
	"io"

	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/internal/wipe"
	"github.com/Pantani/chainpq/keyring"
)

// addArgs bundles parsed flags for runKeyringAdd.
type addArgs struct {
	deriv        *derivFlags
	keyringDir   string
	mnemonicFile string
	kekEnv       string
	asJSON       bool
}

func parseKeyringAddFlags(args []string, stderr io.Writer) (*addArgs, string, error) {
	fs := flag.NewFlagSet("chainpq keyring add", flag.ContinueOnError)
	fs.SetOutput(stderr)
	a := &addArgs{deriv: attachDerivFlags(fs)}
	fs.StringVar(&a.keyringDir, "keyring-dir", "",
		"keyring directory; empty = default per OS")
	fs.StringVar(&a.mnemonicFile, "mnemonic-file", "",
		"file to read mnemonic from (one line); default or '-' = stdin (after the KEK line, if the KEK also comes from stdin)")
	fs.StringVar(&a.kekEnv, "kek-env", "",
		"environment variable holding the keyring passphrase (KEK); empty = read one line from stdin before the mnemonic")
	fs.BoolVar(&a.asJSON, "json", false, "emit output as JSON")
	name, err := parseFlagsWithName(fs, args)
	if err != nil {
		return nil, "", err
	}
	return a, name, nil
}

// runKeyringAdd seals an existing mnemonic under a KEK and writes a new
// entry file. Order of reads when KEK and mnemonic both come from stdin:
// KEK first (one line), then the mnemonic (one line).
func runKeyringAdd(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	a, name, err := parseKeyringAddFlags(args, stderr)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keyring add: %v\n", err)
		return ExitUsage
	}
	params, err := a.deriv.params()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keyring add: %v\n", err)
		return ExitUsage
	}
	kek, phrase, err := readAddInputs(a, stdin)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keyring add: %v\n", err)
		return ExitFail
	}
	defer wipe.Bytes(kek)
	return storeAndEmit(a, name, params, phrase, kek, stdout, stderr)
}

// readAddInputs reads the KEK and the mnemonic in the documented order
// (KEK first, mnemonic second).
func readAddInputs(a *addArgs, stdin io.Reader) ([]byte, string, error) {
	kek, err := readKEK(kekSource{env: a.kekEnv}, stdin)
	if err != nil {
		return nil, "", err
	}
	phrase, err := loadMnemonic(a.mnemonicFile, stdin)
	if err != nil {
		wipe.Bytes(kek)
		return nil, "", err
	}
	return kek, phrase, nil
}

// storeAndEmit opens the keyring, stores the sealed entry, and prints
// the resulting metadata.
func storeAndEmit(a *addArgs, name string, params derivation.Params, phrase string, kek []byte, stdout, stderr io.Writer) int {
	dir, err := resolveKeyringDir(a.keyringDir)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keyring add: %v\n", err)
		return ExitFail
	}
	k, err := keyring.Open(dir)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keyring add: %v\n", err)
		return ExitFail
	}
	md, err := k.Store(name, params, phrase, a.deriv.passphrase(), kek)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keyring add: %v\n", err)
		return ExitFail
	}
	return emitMetadata(md, a.asJSON, stdout, stderr)
}
