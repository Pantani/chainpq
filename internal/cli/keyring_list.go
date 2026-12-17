package cli

import (
	"flag"
	"fmt"
	"io"
)

// listArgs bundles parsed flags for runKeyringList.
type listArgs struct {
	keyringDir string
	asJSON     bool
	noAudit    bool
}

func parseKeyringListFlags(args []string, stderr io.Writer) (*listArgs, error) {
	fs := flag.NewFlagSet("chainpq keyring list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	a := &listArgs{}
	fs.StringVar(&a.keyringDir, "keyring-dir", "",
		"keyring directory; empty = default per OS")
	fs.BoolVar(&a.asJSON, "json", false, "emit output as JSON array")
	attachNoAudit(fs, &a.noAudit)
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	if fs.NArg() != 0 {
		// Do not echo the tokens: a pasted mnemonic arrives as positionals.
		return nil, fmt.Errorf("unexpected %d positional argument(s); list takes none", fs.NArg())
	}
	return a, nil
}

// runKeyringList prints every entry's non-secret metadata.
func runKeyringList(args []string, _ io.Reader, stdout, stderr io.Writer) int {
	a, err := parseKeyringListFlags(args, stderr)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keyring list: %v\n", err)
		return ExitUsage
	}
	k, err := openKeyring(a.keyringDir, a.noAudit)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keyring list: %v\n", err)
		return ExitFail
	}
	defer func() { _ = k.Close() }()
	mds, err := k.List()
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keyring list: %v\n", err)
		return ExitFail
	}
	return emitMetadataList(mds, a.asJSON, stdout, stderr)
}
