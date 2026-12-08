package cli

import (
	"fmt"
	"io"
)

// Exit codes returned by Run. Verify uses ExitMismatch (3) specifically for a
// cryptographic verification failure so callers can distinguish it from a
// generic runtime error.
const (
	ExitOK       = 0
	ExitFail     = 1
	ExitUsage    = 2
	ExitMismatch = 3
)

// Version is the CLI's reported version string. It is a package-level variable
// so a future release process can override it via -ldflags without rebuilding
// the CLI's source.
var Version = "v0.1.0-alpha"

// Run dispatches a chainpq CLI invocation. args is argv without the program
// name. It reads from stdin and writes human-readable output to stdout and
// error messages to stderr, returning a process exit code (ExitOK/ExitFail/
// ExitUsage/ExitMismatch).
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printTopHelp(stderr)
		return ExitUsage
	}
	switch args[0] {
	case "-h", "--help", "help":
		printTopHelp(stdout)
		return ExitOK
	case "version", "-v", "--version":
		_, _ = fmt.Fprintln(stdout, Version)
		return ExitOK
	case "keys":
		return runKeys(args[1:], stdin, stdout, stderr)
	}
	_, _ = fmt.Fprintf(stderr, "chainpq: unknown command %q\n", args[0])
	printTopHelp(stderr)
	return ExitUsage
}

// printTopHelp writes top-level usage. It describes the stateless design in one
// line so users do not expect a keyring.
func printTopHelp(w io.Writer) {
	_, _ = fmt.Fprint(w, topHelp)
}

const topHelp = `chainpq — stateless PQHD v0.1.0 + ML-DSA wallet CLI (EXPERIMENTAL)

Usage:
  chainpq <command> [flags]

Commands:
  keys new       Generate a fresh BIP-39 mnemonic and derive a wallet
  keys show      Derive a wallet from an existing mnemonic and print its public info
  keys sign      Sign a message with a wallet derived from an existing mnemonic
  keys verify    Verify a signature against a public key
  version        Print the CLI version
  help           Print this help

This CLI is STATELESS: it keeps no keyring on disk. Mnemonics are supplied by
the caller through stdin or a file; passphrases are read from an environment
variable. No mnemonic or passphrase may be passed as a command-line argument.

EXPERIMENTAL — PQHD v0.1.0 is a draft, the implementation is unaudited, and
keys produced here must not protect real funds.

Run 'chainpq keys <subcommand> -h' for per-command flags.
`
