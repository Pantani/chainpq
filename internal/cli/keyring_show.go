package cli

import (
	"flag"
	"fmt"
	"io"

	"github.com/Pantani/chainpq/keyring"
)

// showArgs bundles parsed flags for runKeyringShow.
type showArgs struct {
	keyringDir string
	asJSON     bool
}

func parseKeyringShowFlags(args []string, stderr io.Writer) (*showArgs, string, error) {
	fs := flag.NewFlagSet("chainpq keyring show", flag.ContinueOnError)
	fs.SetOutput(stderr)
	a := &showArgs{}
	fs.StringVar(&a.keyringDir, "keyring-dir", "",
		"keyring directory; empty = default per OS")
	fs.BoolVar(&a.asJSON, "json", false, "emit output as JSON")
	name, err := parseFlagsWithName(fs, args)
	if err != nil {
		return nil, "", err
	}
	return a, name, nil
}

// runKeyringShow prints one entry's non-secret metadata. It never
// decrypts the ciphertext, so no KEK is required.
func runKeyringShow(args []string, _ io.Reader, stdout, stderr io.Writer) int {
	a, name, err := parseKeyringShowFlags(args, stderr)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keyring show: %v\n", err)
		return ExitUsage
	}
	md, err := loadMetadata(a.keyringDir, name)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keyring show: %v\n", err)
		return ExitFail
	}
	return emitMetadata(md, a.asJSON, stdout, stderr)
}

// loadMetadata opens the keyring and fetches one entry's metadata. It
// never decrypts and never requires a KEK.
func loadMetadata(dirFlag, name string) (keyring.Metadata, error) {
	dir, err := resolveKeyringDir(dirFlag)
	if err != nil {
		return keyring.Metadata{}, err
	}
	k, err := keyring.Open(dir)
	if err != nil {
		return keyring.Metadata{}, err
	}
	return k.Get(name)
}
