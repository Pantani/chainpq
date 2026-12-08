package cli

import (
	"flag"
	"fmt"
	"io"

	"github.com/Pantani/chainpq/keyring"
)

// deleteArgs bundles parsed flags for runKeyringDelete.
type deleteArgs struct {
	keyringDir string
	yes        bool
}

func parseKeyringDeleteFlags(args []string, stderr io.Writer) (*deleteArgs, string, error) {
	fs := flag.NewFlagSet("chainpq keyring delete", flag.ContinueOnError)
	fs.SetOutput(stderr)
	a := &deleteArgs{}
	fs.StringVar(&a.keyringDir, "keyring-dir", "",
		"keyring directory; empty = default per OS")
	fs.BoolVar(&a.yes, "yes", false,
		"skip the interactive confirmation; required for non-interactive deletes")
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
		_, _ = fmt.Fprintf(stderr, "chainpq keyring delete: refuses to delete %q without --yes\n", name)
		return ExitUsage
	}
	if err := deleteEntry(a.keyringDir, name); err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keyring delete: %v\n", err)
		return ExitFail
	}
	_, _ = fmt.Fprintf(stdout, "deleted %q\n", name)
	return ExitOK
}

// deleteEntry opens the keyring and removes the named entry.
func deleteEntry(dirFlag, name string) error {
	dir, err := resolveKeyringDir(dirFlag)
	if err != nil {
		return err
	}
	k, err := keyring.Open(dir)
	if err != nil {
		return err
	}
	return k.Delete(name)
}
