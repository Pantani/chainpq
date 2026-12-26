package cli

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"

	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/wallet"
)

// keySubcommands is the dispatch table for `chainpq keys <subcommand>`. Every
// subcommand takes the same (args, stdin, stdout, stderr) signature; keys new
// ignores stdin because it generates a fresh mnemonic.
var keySubcommands = map[string]func([]string, io.Reader, io.Writer, io.Writer) int{
	"new": func(args []string, _ io.Reader, stdout, stderr io.Writer) int {
		return runKeysNew(args, stdout, stderr)
	},
	"show":   runKeysShow,
	"sign":   runKeysSign,
	"verify": runKeysVerify,
}

// runKeys dispatches `chainpq keys <subcommand>`.
func runKeys(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printKeysHelp(stderr)
		return ExitUsage
	}
	name := args[0]
	if isHelpArg(name) {
		printKeysHelp(stdout)
		return ExitOK
	}
	fn, ok := keySubcommands[name]
	if !ok {
		_, _ = fmt.Fprintf(stderr, "chainpq keys: unknown subcommand %q\n", name)
		printKeysHelp(stderr)
		return ExitUsage
	}
	return fn(args[1:], stdin, stdout, stderr)
}

// isHelpArg reports whether s is one of the recognized help tokens.
func isHelpArg(s string) bool {
	return s == "-h" || s == "--help" || s == "help"
}

// publicView is the non-secret identity of a derived wallet, suitable for
// human text or JSON output.
type publicView struct {
	Scheme       string `json:"scheme"`
	Path         string `json:"path"`
	Fingerprint  string `json:"fingerprint"`
	PublicKeyHex string `json:"public_key_hex"`
}

func viewOf(w *wallet.Wallet, p derivation.Params) publicView {
	return publicView{
		Scheme:       p.Scheme.String(),
		Path:         formatPQHDPath(p),
		Fingerprint:  w.Fingerprint(),
		PublicKeyHex: hex.EncodeToString(w.PublicKey()),
	}
}

// writeView emits v as human-readable text or JSON.
func writeView(w io.Writer, v publicView, asJSON bool) error {
	if asJSON {
		return writeJSON(w, v)
	}
	_, err := fmt.Fprintf(w, "scheme:      %s\npath:        %s\nfingerprint: %s\npublic_key:  %s\n",
		v.Scheme, v.Path, v.Fingerprint, v.PublicKeyHex)
	return err
}

// writeViewOrFail writes the public view and maps a write failure to ExitFail
// with a diagnostic on stderr, so a closed pipe or full disk never exits 0.
func writeViewOrFail(stdout, stderr io.Writer, cmd string, v publicView, asJSON bool) int {
	if err := writeView(stdout, v, asJSON); err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keys %s: write output: %v\n", cmd, err)
		return ExitFail
	}
	return ExitOK
}

// writeJSON writes a pretty-printed JSON object.
func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// mnemonicBanner is the loud warning printed every time the CLI surfaces a
// fresh mnemonic on stdout. It is intentionally verbose.
const mnemonicBanner = `=====================================================================
 chainpq keys new — EXPERIMENTAL (PQHD v0.1.0 draft, unaudited)
 DO NOT USE FOR REAL FUNDS.
 The 24 words below ARE YOUR WALLET. Anyone who reads them controls
 any keys derived from them. Store them offline, never commit them to
 source control, never paste them into a chat or an issue tracker.
 If your terminal is logged, this output is now in that log.
=====================================================================
`

// newKeysFlagSet builds the FlagSet for `keys new` so every flag is attached
// in exactly one place.
type newKeysArgs struct {
	deriv       *derivFlags
	mnemonicOut string
	asJSON      bool
}

func parseKeysNewFlags(args []string, stderr io.Writer) (*newKeysArgs, error) {
	fs := flag.NewFlagSet("chainpq keys new", flag.ContinueOnError)
	fs.SetOutput(stderr)
	a := &newKeysArgs{deriv: attachDerivFlags(fs)}
	fs.StringVar(&a.mnemonicOut, "mnemonic-out", "",
		"write the generated mnemonic to this new file (0600) instead of stdout; refuses to overwrite")
	fs.BoolVar(&a.asJSON, "json", false, "emit output as JSON")
	if err := parseFlagsOnly(fs, args); err != nil {
		return nil, err
	}
	return a, nil
}

const keysHelp = `Usage: chainpq keys <subcommand> [flags]

Subcommands:
  new       Generate a fresh BIP-39 mnemonic and derive a wallet
  show      Derive a wallet from an existing mnemonic (stdin or --mnemonic-file)
  sign      Sign a message with a wallet derived from an existing mnemonic
  verify    Verify a signature against a public key

Common derivation flags (new, show, sign):
  --scheme NAME         mldsa44, mldsa65 (default), mldsa87
  --coin-type N         SLIP-44 coin type, hardened (default 1 = testnet)
  --account N           BIP-44 account index, hardened (default 0)
  --index N             BIP-44 key index, hardened (default 0)
  --passphrase-env VAR  environment variable holding the BIP-39 passphrase;
                        the named variable must be set (an empty value means an
                        empty passphrase); an unset variable is an error

Secrets (mnemonic, passphrase) never come from command-line arguments. Mnemonics
are read from stdin or a file; passphrases are read from an environment variable.
`

func printKeysHelp(w io.Writer) {
	_, _ = fmt.Fprint(w, keysHelp)
}
