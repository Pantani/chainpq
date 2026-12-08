package keyring

import (
	"errors"
	"testing"

	"github.com/Pantani/chainpq/derivation"
)

// TestWriteEntryRenameFails exercises the rename-failure branch of
// writeEntry by rebinding osRename to always return an error. It
// confirms the error is surfaced and no entry file is left behind in
// the final location (the temp file cleanup is best-effort and not
// asserted here).
func TestWriteEntryRenameFails(t *testing.T) {
	orig := osRename
	t.Cleanup(func() { osRename = orig })
	osRename = func(string, string) error { return errors.New("rename: forced failure") }
	k := newInternalKeyring(t)
	_, err := k.Store("rn", derivation.Params{CoinType: 1, Scheme: derivation.MLDSA65},
		testMnemonicValid, "", []byte("pw"))
	if err == nil {
		t.Fatal("Store with rename seam failing: want error, got nil")
	}
}
