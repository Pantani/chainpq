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
	noAudit    bool
}

func parseKeyringShowFlags(args []string, stderr io.Writer) (*showArgs, string, error) {
	fs := flag.NewFlagSet("chainpq keyring show", flag.ContinueOnError)
	fs.SetOutput(stderr)
	a := &showArgs{}
	fs.StringVar(&a.keyringDir, "keyring-dir", "",
		"keyring directory; empty = default per OS")
	fs.BoolVar(&a.asJSON, "json", false, "emit output as JSON")
	attachNoAudit(fs, &a.noAudit)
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
	md, err := loadMetadata(a.keyringDir, name, a.noAudit)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "chainpq keyring show: %v\n", err)
		return ExitFail
	}
	return emitMetadata(md, a.asJSON, stdout, stderr)
}

// loadMetadata opens the keyring and fetches one entry's metadata. It
// never decrypts and never requires a KEK. The read is not audited (no
// Get event is emitted); the noAudit flag only controls the File's
// default audit setting for any later Load/Store/Delete this handle
// might see.
func loadMetadata(dirFlag, name string, noAudit bool) (keyring.Metadata, error) {
	k, err := openKeyring(dirFlag, noAudit)
	if err != nil {
		return keyring.Metadata{}, err
	}
	defer func() { _ = k.Close() }()
	return k.Get(name)
}
