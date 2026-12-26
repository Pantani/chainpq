package cli

import (
	"fmt"
	"io"
	"runtime/debug"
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

// devVersion is what the CLI reports when neither the release build nor the Go
// toolchain recorded a version.
const devVersion = "dev"

// Version is the release version. GoReleaser overrides it via -ldflags; any
// other build leaves it at devVersion and reports the module version instead
// (see currentVersion).
var Version = devVersion

// currentVersion returns the -ldflags version if one was injected, else the
// main module version the Go toolchain recorded, so a binary installed with
// `go install ...@vX.Y.Z` reports vX.Y.Z.
func currentVersion() string {
	if Version != devVersion {
		return Version
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return devVersion
	}
	return moduleVersion(info.Main.Version)
}

// moduleVersion maps the toolchain's "no version" markers to devVersion.
func moduleVersion(v string) string {
	if v == "" || v == "(devel)" {
		return devVersion
	}
	return v
}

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
		return writeLine(stdout, stderr, "chainpq version", currentVersion(), ExitOK)
	case "keys":
		return runKeys(args[1:], stdin, stdout, stderr)
	case "keyring":
		return runKeyring(args[1:], stdin, stdout, stderr)
	}
	_, _ = fmt.Fprintf(stderr, "chainpq: unknown command %q\n", args[0])
	printTopHelp(stderr)
	return ExitUsage
}

// writeLine prints a one-line result and returns code. If the write fails it
// says so on stderr, and a code that would claim success becomes ExitFail.
func writeLine(stdout, stderr io.Writer, cmd, line string, code int) int {
	if _, err := fmt.Fprintln(stdout, line); err != nil {
		_, _ = fmt.Fprintf(stderr, "%s: write output: %v\n", cmd, err)
		return max(code, ExitFail)
	}
	return code
}

// printTopHelp writes top-level usage. It describes the stateless design in one
// line so users do not expect a keyring.
func printTopHelp(w io.Writer) {
	_, _ = fmt.Fprint(w, topHelp)
}

const topHelp = `chainpq — PQHD v0.1.0 + ML-DSA wallet CLI (EXPERIMENTAL)

Usage:
  chainpq <command> [flags]

Commands:
  keys new         Generate a fresh BIP-39 mnemonic and derive a wallet
  keys show        Derive a wallet from an existing mnemonic and print its public info
  keys sign        Sign a message with a wallet derived from an existing mnemonic
  keys verify      Verify a signature against a public key
  keyring add      Seal an existing mnemonic into the on-disk keyring
  keyring list     List every entry in the keyring (names and metadata only)
  keyring show     Print the public metadata of a single entry
  keyring sign     Sign a message with a stored entry
  keyring delete   Remove an entry from the keyring
  version          Print the CLI version
  help             Print this help

The 'keys' group is STATELESS: no mnemonic or key is ever persisted. The
'keyring' group writes an encrypted file under $XDG_DATA_HOME/chainpq/keyring/
(or $HOME/Library/Application Support/chainpq/keyring/ on macOS). Secrets
(mnemonic, BIP-39 passphrase, keyring passphrase) never come from command-
line arguments.

EXPERIMENTAL — PQHD v0.1.0 is a draft, the implementation is unaudited, and
keys produced here must not protect real funds.

Run 'chainpq keys <subcommand> -h' or 'chainpq keyring <subcommand> -h' for
per-command flags.
`
