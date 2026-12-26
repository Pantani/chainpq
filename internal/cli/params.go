package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Pantani/chainpq/derivation"
)

// hardenedMax is the exclusive upper bound for each hardened PQHD path level:
// coin_type, account, and index each live in [0, 2^31).
const hardenedMax = uint(1) << 31

// derivFlags bundles the four PQHD path flags plus the passphrase-env flag.
// It isolates flag parsing from subcommand logic so every subcommand attaches
// the same set in one call.
type derivFlags struct {
	scheme   string
	coinType uint
	account  uint
	index    uint
	passEnv  string
}

// attachDerivFlags registers the common derivation flags on fs and returns the
// receiver whose fields fs populates.
func attachDerivFlags(fs *flag.FlagSet) *derivFlags {
	f := &derivFlags{}
	fs.StringVar(&f.scheme, "scheme", "mldsa65",
		"signature scheme: mldsa44, mldsa65, mldsa87")
	fs.UintVar(&f.coinType, "coin-type", 1,
		"SLIP-44 coin type (1 = testnet; must be < 2^31)")
	fs.UintVar(&f.account, "account", 0,
		"BIP-44 account index (must be < 2^31)")
	fs.UintVar(&f.index, "index", 0,
		"BIP-44 key index (must be < 2^31)")
	fs.StringVar(&f.passEnv, "passphrase-env", "",
		"environment variable name holding the BIP-39 passphrase (empty = none)")
	return f
}

// params resolves the flag values into a validated derivation.Params. It
// rejects any level outside the hardened range before calling into derivation,
// so the CLI produces a clear message instead of wrapping chainpq's error.
// The uint->uint32 casts below are safe because checkHardened has already
// proven each value is below 2^31.
func (f *derivFlags) params() (derivation.Params, error) {
	sch, err := parseScheme(f.scheme)
	if err != nil {
		return derivation.Params{}, err
	}
	if err := checkHardened("coin-type", f.coinType); err != nil {
		return derivation.Params{}, err
	}
	if err := checkHardened("account", f.account); err != nil {
		return derivation.Params{}, err
	}
	if err := checkHardened("index", f.index); err != nil {
		return derivation.Params{}, err
	}
	return derivation.Params{
		CoinType: uint32(f.coinType), //nolint:gosec // bounded by checkHardened to [0, 2^31).
		Scheme:   sch,
		Account:  uint32(f.account), //nolint:gosec // bounded by checkHardened to [0, 2^31).
		Index:    uint32(f.index),   //nolint:gosec // bounded by checkHardened to [0, 2^31).
	}, nil
}

// passphrase returns the BIP-39 passphrase resolved from the configured
// environment variable. When no variable is named it returns the empty
// passphrase. When a variable is named it must exist: an unset (or misspelled)
// variable is an error, so the caller cannot silently derive or seal a wallet
// under the empty passphrase. A variable set to the empty string is accepted
// as an explicit empty BIP-39 passphrase, which is legitimate. Neither the
// value nor the variable name is logged or returned in the error: a user who
// passes the passphrase itself where a variable name is expected must not have
// it echoed back.
func (f *derivFlags) passphrase() (string, error) {
	if f.passEnv == "" {
		return "", nil
	}
	v, ok := os.LookupEnv(f.passEnv)
	if !ok {
		return "", errors.New("BIP-39 passphrase environment variable named by --passphrase-env is not set")
	}
	return v, nil
}

// resolveDerivation resolves both the validated derivation.Params and the
// BIP-39 passphrase from the flags in one step, so each subcommand has a single
// usage-error path for the two. An unset --passphrase-env variable is rejected
// here, before any derivation runs.
func resolveDerivation(f *derivFlags) (derivation.Params, string, error) {
	params, err := f.params()
	if err != nil {
		return derivation.Params{}, "", err
	}
	pass, err := f.passphrase()
	if err != nil {
		return derivation.Params{}, "", err
	}
	return params, pass, nil
}

// parseFlagsOnly parses args for a command that takes no positional
// arguments and refuses any that are left. The flag package stops at the first
// operand, so without this check every flag after a stray word is silently
// dropped and the command runs on defaults — possibly on another wallet. Like
// the flag package itself, it reports the problem on the FlagSet's output.
func parseFlagsOnly(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		return nil
	}
	// Do not echo the tokens: a pasted mnemonic arrives as positionals. Do not
	// count them either: fs.NArg includes the flags after the first one.
	err := errors.New("unexpected positional argument; the command takes only flags")
	_, _ = fmt.Fprintf(fs.Output(), "%s: %v\n", fs.Name(), err)
	return err
}

// parseExit maps an argument-parsing error to an exit code: help that was
// asked for with -h is a success, anything else is a usage error.
func parseExit(err error) int {
	if errors.Is(err, flag.ErrHelp) {
		return ExitOK
	}
	return ExitUsage
}

// reportParseError is parseExit for the commands whose parser leaves the
// message to the caller. The flag package has already printed requested help.
func reportParseError(stderr io.Writer, cmd string, err error) int {
	code := parseExit(err)
	if code != ExitOK {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", cmd, err)
	}
	return code
}

// parseScheme maps a user-facing scheme name to a derivation.Scheme. The names
// are case-insensitive and accept the dashed form ("ml-dsa-65") too.
func parseScheme(name string) (derivation.Scheme, error) {
	switch strings.ToLower(strings.ReplaceAll(name, "-", "")) {
	case "mldsa44":
		return derivation.MLDSA44, nil
	case "mldsa65":
		return derivation.MLDSA65, nil
	case "mldsa87":
		return derivation.MLDSA87, nil
	}
	return 0, fmt.Errorf("unknown scheme %q (want mldsa44, mldsa65, or mldsa87)", name)
}

// checkHardened rejects a path level that would exceed the hardened range.
func checkHardened(name string, v uint) error {
	if v >= hardenedMax {
		return fmt.Errorf("%s %d is out of the hardened range [0, 2^31)", name, v)
	}
	return nil
}

// formatPQHDPath renders the PQHD v0.1.0 derivation path, per docs/DERIVATION.md:
// m/83696968'/505153'/coin_type'/scheme'/account'/index'. Every level is
// hardened. The result is public and safe to print. derivation.Scheme is
// already a uint32 under the hood; the cast exists only to satisfy %d.
func formatPQHDPath(p derivation.Params) string {
	return fmt.Sprintf("m/83696968'/505153'/%d'/%d'/%d'/%d'",
		p.CoinType, uint32(p.Scheme), p.Account, p.Index)
}
