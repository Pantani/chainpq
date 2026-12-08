package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/Pantani/chainpq/internal/wipe"
	"github.com/Pantani/chainpq/keyring"
)

// upgradeArgs bundles parsed flags for runKeyringUpgrade.
type upgradeArgs struct {
	keyringDir string
	kekEnv     string
	newKEKEnv  string
	asJSON     bool
	noAudit    bool
}

func parseKeyringUpgradeFlags(args []string, stderr io.Writer) (*upgradeArgs, string, error) {
	fs := flag.NewFlagSet("chainpq keyring upgrade", flag.ContinueOnError)
	fs.SetOutput(stderr)
	a := &upgradeArgs{}
	fs.StringVar(&a.keyringDir, "keyring-dir", "",
		"keyring directory; empty = default per OS")
	fs.StringVar(&a.kekEnv, "kek-env", "",
		"environment variable holding the current keyring passphrase (KEK); empty = read one line from stdin before the new KEK")
	fs.StringVar(&a.newKEKEnv, "new-kek-env", "",
		"environment variable holding the new keyring passphrase; empty = read one line from stdin after the current KEK")
	fs.BoolVar(&a.asJSON, "json", false, "emit output as JSON")
	attachNoAudit(fs, &a.noAudit)
	name, err := parseFlagsWithName(fs, args)
	if err != nil {
		return nil, "", err
	}
	return a, name, nil
}

// runKeyringUpgrade re-seals the named entry under the current (v2)
// cryptographic recipe and the supplied new KEK, overwriting the file
// atomically. It is the migration path from phase-1 entries (v1:
// PBKDF2-HMAC-SHA512 + AES-256-GCM) to phase-2 entries (v2: Argon2id +
// XChaCha20-Poly1305), and the rotation path when an operator wants to
// change the keyring passphrase without re-entering the mnemonic.
// Order of reads when both KEKs come from stdin: current KEK first
// (one line), then the new KEK (one line).
func runKeyringUpgrade(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	a, name, err := parseKeyringUpgradeFlags(args, stderr)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keyring upgrade: %v\n", err)
		return ExitUsage
	}
	oldKEK, newKEK, err := readUpgradeInputs(a, stdin)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keyring upgrade: %v\n", err)
		return ExitFail
	}
	defer wipe.Bytes(oldKEK)
	defer wipe.Bytes(newKEK)
	return upgradeAndEmit(a, name, oldKEK, newKEK, stdout, stderr)
}

// readUpgradeInputs reads the current KEK and the new KEK in the
// documented order (current first, new second). Each KEK honors the
// same --kek-env / stdin selector as the other keyring subcommands;
// the two selectors are independent so an operator can mix an
// env-supplied current KEK with a stdin-supplied new one or vice
// versa.
func readUpgradeInputs(a *upgradeArgs, stdin io.Reader) ([]byte, []byte, error) {
	oldKEK, err := readKEK(kekSource{env: a.kekEnv}, stdin)
	if err != nil {
		return nil, nil, fmt.Errorf("current KEK: %w", err)
	}
	newKEK, err := readKEK(kekSource{env: a.newKEKEnv}, stdin)
	if err != nil {
		wipe.Bytes(oldKEK)
		return nil, nil, fmt.Errorf("new KEK: %w", err)
	}
	return oldKEK, newKEK, nil
}

// upgradeAndEmit opens the keyring, invokes Rekey, and prints the
// resulting metadata. It wraps a wrong-KEK rekey error with an
// operator-friendly hint while never leaking any secret material.
func upgradeAndEmit(a *upgradeArgs, name string, oldKEK, newKEK []byte, stdout, stderr io.Writer) int {
	k, err := openKeyring(a.keyringDir, a.noAudit)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keyring upgrade: %v\n", err)
		return ExitFail
	}
	md, err := k.Rekey(name, oldKEK, newKEK)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keyring upgrade: %v\n", upgradeHint(err))
		return ExitFail
	}
	if !a.asJSON {
		if _, err := fmt.Fprintf(stdout, "upgraded %q to v%d\n", name, keyring.Version); err != nil {
			_, _ = fmt.Fprintf(stderr, "chainpq keyring upgrade: write: %v\n", err)
			return ExitFail
		}
	}
	return emitMetadata(md, a.asJSON, stdout, stderr)
}

// upgradeHint adds a one-line hint to the generic ErrBadPassphrase
// message so an operator who typed the wrong current KEK sees which
// input was wrong. Non-bad-passphrase errors (not found, corrupt, name
// invalid, durability) pass through unmodified.
func upgradeHint(err error) error {
	if !errors.Is(err, keyring.ErrBadPassphrase) {
		return err
	}
	return fmt.Errorf("%w (did you type the CURRENT KEK correctly?)", err)
}
