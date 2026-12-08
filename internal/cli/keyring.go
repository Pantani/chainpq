package cli

import (
	"fmt"
	"io"
)

// keyringSubcommands is the dispatch table for `chainpq keyring
// <subcommand>`. Every subcommand takes the same (args, stdin, stdout,
// stderr) signature so the dispatcher is uniform.
var keyringSubcommands = map[string]func([]string, io.Reader, io.Writer, io.Writer) int{
	"add":     runKeyringAdd,
	"list":    runKeyringList,
	"show":    runKeyringShow,
	"sign":    runKeyringSign,
	"delete":  runKeyringDelete,
	"upgrade": runKeyringUpgrade,
}

// runKeyring dispatches `chainpq keyring <subcommand>`.
func runKeyring(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printKeyringHelp(stderr)
		return ExitUsage
	}
	name := args[0]
	if isHelpArg(name) {
		printKeyringHelp(stdout)
		return ExitOK
	}
	fn, ok := keyringSubcommands[name]
	if !ok {
		_, _ = fmt.Fprintf(stderr, "chainpq keyring: unknown subcommand %q\n", name)
		printKeyringHelp(stderr)
		return ExitUsage
	}
	return fn(args[1:], stdin, stdout, stderr)
}

// keyringHelp is the user-facing help for the `keyring` group. It names
// the on-disk layout and the password protocol so a reader sees the
// expected flow in one screen.
const keyringHelp = `Usage: chainpq keyring <subcommand> [flags]

Subcommands:
  add       Seal an existing mnemonic into a new keyring entry
  list      List every entry (name, scheme, fingerprint, created_at)
  show      Print the public metadata of a single entry (no decryption)
  sign      Sign a message with a stored entry (prompts for KEK)
  upgrade   Re-seal an entry under the current cryptographic recipe
            (phase-1 PBKDF2+AES-GCM -> phase-2 Argon2id+XChaCha20),
            optionally rotating the KEK in the same step
  delete    Remove an entry from the keyring

Entries live at $XDG_DATA_HOME/chainpq/keyring/ by default (fallback
~/.local/share/chainpq/keyring/; on macOS ~/Library/Application Support/
chainpq/keyring/). Override with --keyring-dir DIR.

Keyring passphrase (KEK):
  The KEK is read from stdin (one line) by default. Use --kek-env VAR to read
  it from an environment variable instead. The KEK is never accepted as a
  command-line argument. 'upgrade' additionally reads a second (new) KEK from
  stdin or --new-kek-env VAR.

Audit log:
  Every write-side operation (add / sign / delete / upgrade) appends one JSON
  line to <keyring-dir>/audit.log. Disable it per-invocation with --no-audit.
  The log records only the operation, the entry name, and a coarse error
  class; it never contains the KEK, mnemonic, passphrase, or ciphertext.

Mnemonics and BIP-39 passphrases follow the same rules as the 'keys' group:
mnemonics are read from stdin or a file (--mnemonic-file), and BIP-39
passphrases are read from an environment variable (--passphrase-env).
`

func printKeyringHelp(w io.Writer) {
	_, _ = fmt.Fprint(w, keyringHelp)
}
