package keyring

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Pantani/chainpq/derivation"
)

const leftoverSuffix = ".0123456789abcdef"

// storeForLeftover stores name with fixed parameters.
func storeForLeftover(k *File, name string) error {
	_, err := k.Store(name, derivation.Params{CoinType: 1, Scheme: derivation.MLDSA65},
		testMnemonicValid, "", []byte("pw"))
	return err
}

// plant writes a file into the keyring directory.
func plant(t *testing.T, k *File, base string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(k.Dir, base), []byte("x"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
}

// present reports whether base exists in the keyring directory.
func present(k *File, base string) bool {
	_, err := os.Lstat(filepath.Join(k.Dir, base))
	return err == nil
}

// TestDeleteRemovesLeftoverLink reproduces a Store killed between the link and
// the removal of the temporary name: the leftover is a second link to the
// entry, and Delete must not leave it.
func TestDeleteRemovesLeftoverLink(t *testing.T) {
	t.Parallel()
	k := newInternalKeyring(t)
	if err := storeForLeftover(k, "victim"); err != nil {
		t.Fatalf("Store: %v", err)
	}
	if err := os.Link(k.pathOf("victim"), filepath.Join(k.Dir, ".victim"+leftoverSuffix)); err != nil {
		t.Fatalf("Link: %v", err)
	}
	if err := k.Delete("victim"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	assertDirHasOnlyAudit(t, k.Dir)
}

// TestDeleteLeftoverWithoutEntry covers a Store killed before the link: there
// is no entry to delete, but the temporary file goes.
func TestDeleteLeftoverWithoutEntry(t *testing.T) {
	t.Parallel()
	k := newInternalKeyring(t)
	plant(t, k, ".victim"+leftoverSuffix)
	if err := k.Delete("victim"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Delete err = %v, want ErrNotFound", err)
	}
	assertDirHasOnlyAudit(t, k.Dir)
}

// TestDeleteKeepsUnrelatedFiles checks that only names tempName can produce
// for the deleted entry are removed.
func TestDeleteKeepsUnrelatedFiles(t *testing.T) {
	t.Parallel()
	k := newInternalKeyring(t)
	if err := storeForLeftover(k, "a"); err != nil {
		t.Fatalf("Store: %v", err)
	}
	keep := []string{".ab" + leftoverSuffix, ".a.0123", ".a.0123456789abcdeg", ".a.0123456789ABCDEF", "a" + leftoverSuffix, "b.json"}
	for _, base := range keep {
		plant(t, k, base)
	}
	dir := ".a.fedcba9876543210"
	if err := os.Mkdir(filepath.Join(k.Dir, dir), 0o700); err != nil {
		t.Fatalf("Mkdir: %v", err)
	}
	if err := k.Delete("a"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	for _, base := range append(keep, dir) {
		if !present(k, base) {
			t.Errorf("Delete removed unrelated %q", base)
		}
	}
}

// TestDeleteOtherSpelling checks that Delete under another capitalization
// never removes the entry while its leftover copy stays. A case-insensitive
// filesystem finds the entry and must refuse; a case-sensitive one does not.
func TestDeleteOtherSpelling(t *testing.T) {
	t.Parallel()
	k := newInternalKeyring(t)
	if err := storeForLeftover(k, "victim"); err != nil {
		t.Fatalf("Store: %v", err)
	}
	plant(t, k, ".victim"+leftoverSuffix)
	want := ErrNotFound
	if present(k, "VICTIM.json") {
		want = ErrNameMismatch
	}
	if err := k.Delete("VICTIM"); !errors.Is(err, want) {
		t.Fatalf("Delete err = %v, want %v", err, want)
	}
	if !present(k, "victim.json") {
		t.Fatal("Delete removed an entry with another spelling")
	}
	if err := k.Delete("victim"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	assertDirHasOnlyAudit(t, k.Dir)
}

// TestDeleteFailsWhenLeftoverStays checks that Delete does not report success,
// or hide the entry, while a sealed copy remains.
func TestDeleteFailsWhenLeftoverStays(t *testing.T) {
	k := newInternalKeyring(t)
	if err := storeForLeftover(k, "a"); err != nil {
		t.Fatalf("Store: %v", err)
	}
	plant(t, k, ".a"+leftoverSuffix)
	skipIfRoot(t)
	if err := os.Chmod(k.Dir, 0o500); err != nil { //nolint:gosec // directory needs the search bit.
		t.Fatalf("Chmod: %v", err)
	}
	err := k.Delete("a")
	if cerr := os.Chmod(k.Dir, 0o700); cerr != nil { //nolint:gosec // restore the keyring mode.
		t.Fatalf("Chmod: %v", cerr)
	}
	if err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("Delete err = %v, want a removal failure", err)
	}
	if !present(k, "a.json") {
		t.Fatal("entry vanished although its leftover copy stayed")
	}
}

// skipIfRoot skips a test that relies on directory permissions.
func skipIfRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
}

// TestStoreRemovesLeftovers checks that repeating the add cleans up, whether
// or not the killed one had published its entry.
func TestStoreRemovesLeftovers(t *testing.T) {
	t.Parallel()
	k := newInternalKeyring(t)
	for _, want := range []error{nil, ErrExists} {
		plant(t, k, ".victim"+leftoverSuffix)
		if err := storeForLeftover(k, "victim"); !errors.Is(err, want) {
			t.Fatalf("Store err = %v, want %v", err, want)
		}
		if present(k, ".victim"+leftoverSuffix) {
			t.Fatalf("leftover survived a Store that returned %v", want)
		}
	}
}

// TestStoreLoserSweptByWinner covers a Store whose temporary file was swept by
// the concurrent Store that took the name: it must still report ErrExists.
// With the name free, a missing temporary file is an ordinary failure.
func TestStoreLoserSweptByWinner(t *testing.T) {
	orig := osLink
	t.Cleanup(func() { osLink = orig })
	k := newInternalKeyring(t)
	winner := false
	osLink = func(r *os.Root, oldname, newname string) error {
		if winner {
			plant(t, k, newname)
		}
		if err := r.Remove(oldname); err != nil {
			return err
		}
		return orig(r, oldname, newname)
	}
	if err := storeForLeftover(k, "race"); err == nil || errors.Is(err, ErrExists) {
		t.Fatalf("Store err = %v, want a publish failure while the name is free", err)
	}
	winner = true
	if err := storeForLeftover(k, "race"); !errors.Is(err, ErrExists) {
		t.Fatalf("Store err = %v, want ErrExists", err)
	}
}
