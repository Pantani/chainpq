package cli

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/Pantani/chainpq/mnemonic"
	"github.com/Pantani/chainpq/wallet"
)

// newMnemonic24 is a package-level seam over mnemonic.NewMnemonic24 so the
// CLI tests can simulate entropy failure without reaching into crypto/rand.
var newMnemonic24 = mnemonic.NewMnemonic24

// runKeysNew generates a fresh 24-word BIP-39 mnemonic, derives the wallet it
// implies under the chosen Params, and prints the mnemonic plus the wallet's
// public identity. The mnemonic is the one and only secret this command
// surfaces, and it is always accompanied by the loud banner.
func runKeysNew(args []string, stdout, stderr io.Writer) int {
	a, err := parseKeysNewFlags(args, stderr)
	if err != nil {
		return parseExit(err)
	}
	params, pass, err := resolveDerivation(a.deriv)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keys new: %v\n", err)
		return ExitUsage
	}
	phrase, err := newMnemonic24()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keys new: %v\n", err)
		return ExitFail
	}
	w, err := wallet.Restore(phrase, pass, params)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keys new: %v\n", err)
		return ExitFail
	}
	defer w.Destroy()
	return emitNew(a, phrase, viewOf(w, params), stdout, stderr)
}

// emitNew writes the fresh mnemonic (to stdout with a banner, or to a 0600
// file) and the wallet's public view.
func emitNew(a *newKeysArgs, phrase string, v publicView, stdout, stderr io.Writer) int {
	if a.mnemonicOut != "" {
		if err := writeMnemonicFile(a.mnemonicOut, phrase); err != nil {
			_, _ = fmt.Fprintf(stderr, "chainpq keys new: %v\n", err)
			return ExitFail
		}
		return emitNewFileMode(a, v, stdout, stderr)
	}
	return emitNewStdoutMode(a, phrase, v, stdout, stderr)
}

// emitNewFileMode announces the mnemonic file and prints the public view.
func emitNewFileMode(a *newKeysArgs, v publicView, stdout, stderr io.Writer) int {
	if a.asJSON {
		return writeJSONOrFail(stdout, stderr, newKeysFileJSON{
			MnemonicFile: a.mnemonicOut,
			publicView:   v,
		})
	}
	_, _ = fmt.Fprintf(stdout, "mnemonic written to %s (chmod 0600)\n", a.mnemonicOut)
	_, _ = fmt.Fprintln(stdout, "KEEP THIS FILE OFFLINE — anyone who reads it controls the wallet.")
	_, _ = fmt.Fprintln(stdout)
	return writeViewOrFail(stdout, stderr, "new", v, false)
}

// emitNewStdoutMode prints the mnemonic to stdout, bracketed by the warning
// banner, and then the public view.
func emitNewStdoutMode(a *newKeysArgs, phrase string, v publicView, stdout, stderr io.Writer) int {
	if a.asJSON {
		return writeJSONOrFail(stdout, stderr, newKeysStdoutJSON{
			Mnemonic:   phrase,
			publicView: v,
		})
	}
	// stdout is the only place this mnemonic exists. If the write fails
	// (closed pipe, full disk behind a redirect) the wallet was never
	// delivered, and exiting 0 would tell the caller a backup exists.
	if _, err := fmt.Fprintf(stdout, "%smnemonic:    %s\n\n", mnemonicBanner, phrase); err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keys new: write mnemonic: %v\n", err)
		return ExitFail
	}
	return writeViewOrFail(stdout, stderr, "new", v, false)
}

// writeJSONOrFail encodes v on stdout and reports any encode failure on
// stderr — never on stdout, since callers may be piping stdout and a
// diagnostic there would corrupt the consumer's JSON stream.
func writeJSONOrFail(stdout, stderr io.Writer, v any) int {
	if err := json.NewEncoder(stdout).Encode(v); err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keys new: encode: %v\n", err)
		return ExitFail
	}
	return ExitOK
}

// newKeysStdoutJSON is the JSON envelope when the fresh mnemonic is surfaced
// on stdout. Mnemonic is the only secret field.
type newKeysStdoutJSON struct {
	Mnemonic string `json:"mnemonic"`
	publicView
}

// newKeysFileJSON is the JSON envelope when the fresh mnemonic was written to
// a file; it names the file but never the phrase.
type newKeysFileJSON struct {
	MnemonicFile string `json:"mnemonic_file"`
	publicView
}
