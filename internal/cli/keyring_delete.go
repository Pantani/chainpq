package cli

import (
	"flag"
	"fmt"
	"io"
)

// deleteArgs bundles parsed flags for runKeyringDelete.
type deleteArgs struct {
	keyringDir string
	yes        bool
	noAudit    bool
}

func parseKeyringDeleteFlags(args []string, stderr io.Writer) (*deleteArgs, string, error) {
	fs := flag.NewFlagSet("chainpq keyring delete", flag.ContinueOnError)
	fs.SetOutput(stderr)
	a := &deleteArgs{}
	fs.StringVar(&a.keyringDir, "keyring-dir", "",
		"keyring directory; empty = default per OS")
	fs.BoolVar(&a.yes, "yes", false,
		"skip the interactive confirmation; required for non-interactive deletes")
	attachNoAudit(fs, &a.noAudit)
	name, err := parseFlagsWithName(fs, args)
	if err != nil {
		return nil, "", err
	}
	return a, name, nil
}

// runKeyringDelete removes a stored entry. It refuses to delete without
// --yes so a hurried shell completion cannot wipe an entry by accident.
func runKeyringDelete(args []string, _ io.Reader, stdout, stderr io.Writer) int {
	a, name, err := parseKeyringDeleteFlags(args, stderr)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keyring delete: %v\n", err)
		return ExitUsage
	}
	if !a.yes {
		// The name is not yet validated here (it could be a pasted mnemonic
		// word), so refuse without echoing it.
		_, _ = fmt.Fprintln(stderr, "chainpq keyring delete: refuses to delete without --yes")
		return ExitUsage
	}
	if err := deleteEntry(a.keyringDir, name, a.noAudit); err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keyring delete: %v\n", err)
		return ExitFail
	}
	_, _ = fmt.Fprintf(stdout, "deleted %q\n", name)
	return ExitOK
}

// deleteEntry opens the keyring and removes the named entry.
func deleteEntry(dirFlag, name string, noAudit bool) error {
	k, err := openKeyring(dirFlag, noAudit)
	if err != nil {
		return err
	}
	defer func() { _ = k.Close() }()
	return k.Delete(name)
}
