package keyring

import (
	"errors"
	"strings"
	"testing"
)

// TestValidateName sweeps the three failure classes of validateName and
// a few happy cases that cover every allowed character class.
func TestValidateName(t *testing.T) {
	t.Parallel()
	good := []string{"a", "A", "0", "_", "-", "abc_DEF-123", strings.Repeat("x", NameMaxLen)}
	for _, n := range good {
		if err := validateName(n); err != nil {
			t.Fatalf("validateName(%q) = %v, want nil", n, err)
		}
	}
	bad := []string{
		"",
		strings.Repeat("x", NameMaxLen+1),
		".",
		"..",
		"a/b",
		"a b",
		"ação", // non-ASCII rune
	}
	for _, n := range bad {
		if err := validateName(n); !errors.Is(err, ErrNameInvalid) {
			t.Fatalf("validateName(%q) err = %v, want ErrNameInvalid", n, err)
		}
	}
}

// TestInvalidNameRune probes the fast-path branches of invalidNameRune
// so the Unicode gate and the lookup table are both exercised.
func TestInvalidNameRune(t *testing.T) {
	t.Parallel()
	if !invalidNameRune('é') {
		t.Fatal("invalidNameRune(non-ASCII) = false, want true")
	}
	if invalidNameRune('_') {
		t.Fatal("invalidNameRune('_') = true, want false")
	}
}

// TestDefaultDirDarwin exercises the darwin branch of DefaultDir
// regardless of the host OS by rebinding the osGOOS seam.
func TestDefaultDirDarwin(t *testing.T) {
	origGOOS, origHome := osGOOS, userHomeDir
	t.Cleanup(func() { osGOOS = origGOOS; userHomeDir = origHome })
	osGOOS = "darwin"
	userHomeDir = func() (string, error) { return "/users/h", nil }
	dir, err := DefaultDir()
	if err != nil {
		t.Fatalf("DefaultDir: %v", err)
	}
	if !strings.Contains(dir, "Application Support") {
		t.Fatalf("darwin DefaultDir = %q, want Library/Application Support", dir)
	}
}

// TestDefaultDirXDG exercises the Linux XDG_DATA_HOME branch by
// rebinding osGOOS to a non-darwin value and setting the env var.
func TestDefaultDirXDG(t *testing.T) {
	origGOOS := osGOOS
	t.Cleanup(func() { osGOOS = origGOOS })
	osGOOS = "linux"
	t.Setenv("XDG_DATA_HOME", "/tmp/xdg-test")
	dir, err := DefaultDir()
	if err != nil {
		t.Fatalf("DefaultDir: %v", err)
	}
	if !strings.HasPrefix(dir, "/tmp/xdg-test/") {
		t.Fatalf("DefaultDir = %q, want XDG prefix", dir)
	}
}

// TestDefaultDirHomeFallback exercises the no-XDG Linux branch via
// the osGOOS seam.
func TestDefaultDirHomeFallback(t *testing.T) {
	origGOOS, origHome := osGOOS, userHomeDir
	t.Cleanup(func() { osGOOS = origGOOS; userHomeDir = origHome })
	osGOOS = "linux"
	userHomeDir = func() (string, error) { return "/users/h", nil }
	t.Setenv("XDG_DATA_HOME", "")
	dir, err := DefaultDir()
	if err != nil {
		t.Fatalf("DefaultDir: %v", err)
	}
	if !strings.Contains(dir, ".local/share/chainpq") {
		t.Fatalf("DefaultDir = %q, want to contain \".local/share/chainpq\"", dir)
	}
}

// TestDefaultDirHomeError exercises the error branch when
// os.UserHomeDir fails. Both the darwin and Linux call sites share
// homePath, so one test covers both branches' error path.
func TestDefaultDirHomeError(t *testing.T) {
	origGOOS, origHome := osGOOS, userHomeDir
	t.Cleanup(func() { osGOOS = origGOOS; userHomeDir = origHome })
	osGOOS = "linux"
	userHomeDir = func() (string, error) { return "", errHome }
	t.Setenv("XDG_DATA_HOME", "")
	if _, err := DefaultDir(); err == nil {
		t.Fatal("DefaultDir home-error branch: want error, got nil")
	}
}

// errHome is a package-level sentinel that plays the role of a failed
// os.UserHomeDir in TestDefaultDirHomeError.
var errHome = &homeError{}

type homeError struct{}

func (*homeError) Error() string { return "test: no home" }
