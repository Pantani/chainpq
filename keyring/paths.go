package keyring

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// NameMaxLen caps the entry name length. It is well below every supported
// filesystem's filename limit and also bounds the ErrNameInvalid messages.
const NameMaxLen = 64

// Seams over runtime.GOOS and os.UserHomeDir so tests can exercise
// every DefaultDir branch regardless of the OS they run on. Production
// code binds the real values; only tests rebind them.
var (
	osGOOS      = runtime.GOOS
	userHomeDir = os.UserHomeDir
)

// DefaultDir returns the keyring directory chainpq uses by default. On
// macOS it is $HOME/Library/Application Support/chainpq/keyring/; on
// every other Unix-like OS it is $XDG_DATA_HOME/chainpq/keyring/ when
// the variable is set, and $HOME/.local/share/chainpq/keyring/
// otherwise. It does not create the directory; Open does. If no home
// directory can be resolved it returns a wrapped error.
func DefaultDir() (string, error) {
	if osGOOS == "darwin" {
		return homePath("Library", "Application Support", "chainpq", "keyring")
	}
	if dir := os.Getenv("XDG_DATA_HOME"); dir != "" {
		return filepath.Join(dir, "chainpq", "keyring"), nil
	}
	return homePath(".local", "share", "chainpq", "keyring")
}

// homePath joins parts under the user's home directory. It fails only
// when os.UserHomeDir fails; both DefaultDir call sites wrap it.
func homePath(parts ...string) (string, error) {
	home, err := userHomeDir()
	if err != nil {
		return "", fmt.Errorf("keyring: resolve HOME: %w", err)
	}
	return filepath.Join(append([]string{home}, parts...)...), nil
}

// validateName enforces the entry-name rules: non-empty, no longer than
// NameMaxLen, and composed only of ASCII letters, digits, '_' or '-'. The
// restriction is the only guard against path traversal and strange
// filenames (dotfiles, device names), so it must stay deliberately narrow.
func validateName(name string) error {
	if name == "" || len(name) > NameMaxLen {
		return fmt.Errorf("%w: length %d not in [1,%d]", ErrNameInvalid, len(name), NameMaxLen)
	}
	if i := strings.IndexFunc(name, invalidNameRune); i >= 0 {
		return fmt.Errorf("%w: invalid character at offset %d", ErrNameInvalid, i)
	}
	return nil
}

// invalidNameRune reports whether r is NOT allowed in an entry name. It
// returns true for every rune outside [A-Za-z0-9_-]; strings.IndexFunc
// then locates the first offending byte offset for the error message.
// A switch with comma-separated case expressions keeps cyclomatic
// complexity flat regardless of how many classes of character the
// policy admits.
func invalidNameRune(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z',
		r >= 'A' && r <= 'Z',
		r >= '0' && r <= '9',
		r == '_', r == '-':
		return false
	}
	return true
}
