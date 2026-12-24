package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Pantani/chainpq/keyring"
)

// maxKEKLen caps the keyring passphrase length the CLI accepts from
// stdin. The cap is deliberately generous: a long passphrase is good,
// but an unbounded read from a pipe would let a stray input exhaust
// memory.
const maxKEKLen = 1024

// kekSource captures how a subcommand sources the KEK. --kek-env wins
// over stdin so scripts can supply the passphrase through an
// environment variable without racing against mnemonic or message
// reads.
type kekSource struct {
	env string // environment variable name, empty = read from stdin
}

// readKEK returns the KEK bytes resolved from k. When env is set the
// named variable must be present and non-empty; a missing or empty
// variable is rejected so an unset shell cannot silently fall back to
// an empty-password KEK that anyone with the ciphertext can decrypt.
// Non-empty values pass through verbatim (no trimming), so leading or
// trailing spaces intentionally set by the operator are preserved.
// Otherwise one line is read from stdin, trimmed of surrounding
// whitespace, and returned. The caller wipes the result when done.
//
// Neither the value nor the variable name is echoed in the error: the
// KEK is the keyring's root secret, and an operator who fat-fingers the
// passphrase itself into the --kek-env slot must not have it reflected
// back onto stderr or into a log. This mirrors the --passphrase-env
// path in params.go.
func readKEK(k kekSource, stdin io.Reader) ([]byte, error) {
	if k.env != "" {
		v, ok := os.LookupEnv(k.env)
		if !ok {
			return nil, errors.New("keyring passphrase environment variable named by --kek-env is not set")
		}
		if v == "" {
			return nil, errors.New("keyring passphrase environment variable named by --kek-env is empty")
		}
		return []byte(v), nil
	}
	buf, err := readLineBytes(stdin, maxKEKLen, "keyring passphrase")
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(string(buf))
	if trimmed == "" {
		return nil, fmt.Errorf("keyring passphrase is empty")
	}
	return []byte(trimmed), nil
}

// resolveKeyringDir picks the keyring directory. An explicit
// --keyring-dir flag wins; otherwise keyring.DefaultDir provides the
// per-OS default.
func resolveKeyringDir(dirFlag string) (string, error) {
	if dirFlag != "" {
		return dirFlag, nil
	}
	return keyring.DefaultDir()
}

// openKeyring resolves the keyring directory and opens a *File with
// the audit log enabled or disabled per the --no-audit flag.
// Centralizing it keeps every subcommand's Open call consistent with
// the audit flag it was passed.
func openKeyring(dirFlag string, noAudit bool) (*keyring.File, error) {
	dir, err := resolveKeyringDir(dirFlag)
	if err != nil {
		return nil, err
	}
	return keyring.OpenWithOptions(dir, keyring.Options{NoAudit: noAudit})
}

// attachNoAudit wires the --no-audit flag onto fs. Every keyring
// subcommand attaches it so operators can disable the audit log from
// any entry point with one flag spelling.
func attachNoAudit(fs *flag.FlagSet, dst *bool) {
	fs.BoolVar(dst, "no-audit", false,
		"disable the audit log for this invocation; audit.log, if present, is left untouched")
}

// parseFlagsWithName parses a NAME-plus-flags argv in either common
// order: `NAME --flag val...` or `--flag val... NAME`. It returns the
// extracted name and any parse error. Exactly one positional is
// allowed; two or more produce an error.
//
// Rationale: Go's flag package stops at the first non-flag token, so
// `add test1 --keyring-dir X` would otherwise be rejected. This helper
// peels a leading positional off the front when present and lets
// flag.Parse own the rest, then falls back to the trailing positional
// for the flags-first form.
func parseFlagsWithName(fs *flag.FlagSet, args []string) (string, error) {
	leading, rest := peelLeadingName(args)
	if err := fs.Parse(rest); err != nil {
		return "", err
	}
	return resolveName(fs, leading)
}

// peelLeadingName returns (name, remaining-args) when args starts with a
// positional NAME, and ("", args) otherwise. A "-" prefix marks a flag.
func peelLeadingName(args []string) (string, []string) {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return "", args
	}
	return args[0], args[1:]
}

// resolveName returns the final NAME after fs.Parse. When a leading
// name was already peeled, no trailing positional is allowed; otherwise
// exactly one trailing positional must be present.
func resolveName(fs *flag.FlagSet, leading string) (string, error) {
	if leading != "" {
		if fs.NArg() > 0 {
			// Do not echo the tokens: a pasted mnemonic arrives as positionals.
			return "", fmt.Errorf("unexpected %d extra argument(s); NAME is the only positional", fs.NArg())
		}
		return leading, nil
	}
	switch fs.NArg() {
	case 0:
		return "", fmt.Errorf("missing NAME argument")
	case 1:
		return fs.Arg(0), nil
	}
	return "", fmt.Errorf("unexpected %d extra argument(s); NAME is the only positional", fs.NArg()-1)
}
