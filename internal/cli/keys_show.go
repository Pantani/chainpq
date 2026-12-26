package cli

import (
	"flag"
	"fmt"
	"io"

	"github.com/Pantani/chainpq/wallet"
)

// runKeysShow restores a wallet from a mnemonic (stdin or --mnemonic-file) and
// prints its non-secret public view. It never echoes the mnemonic.
func runKeysShow(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("chainpq keys show", flag.ContinueOnError)
	fs.SetOutput(stderr)
	df := attachDerivFlags(fs)
	mnemonicFile := fs.String("mnemonic-file", "",
		"file to read mnemonic from (one line); default or '-' = stdin")
	asJSON := fs.Bool("json", false, "emit output as JSON")
	if err := parseFlagsOnly(fs, args); err != nil {
		return parseExit(err)
	}
	params, pass, err := resolveDerivation(df)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keys show: %v\n", err)
		return ExitUsage
	}
	phrase, err := loadMnemonic(*mnemonicFile, stdin)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keys show: %v\n", err)
		return ExitFail
	}
	w, err := wallet.Restore(phrase, pass, params)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keys show: %v\n", err)
		return ExitFail
	}
	defer w.Destroy()
	return writeViewOrFail(stdout, stderr, "show", viewOf(w, params), *asJSON)
}

// loadMnemonic opens the configured source, reads one line, and closes it.
func loadMnemonic(path string, stdin io.Reader) (string, error) {
	src, closer, err := openMnemonicSource(path, stdin)
	if err != nil {
		return "", err
	}
	if closer != nil {
		defer closer.Close() //nolint:errcheck // read-only file, best-effort close.
	}
	return readMnemonic(src)
}
