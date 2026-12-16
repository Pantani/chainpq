package keyring

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/wallet"
)

// internalParams is the derivation the integrity tests store under.
var internalParams = derivation.Params{CoinType: 1, Scheme: derivation.MLDSA65}

// writeSealedEntry seals the test mnemonic under kek with md as the bound
// metadata and writes it as name.json, bypassing Store's own checks.
func writeSealedEntry(t *testing.T, dir, name string, md Metadata, kek []byte) {
	t.Helper()
	aad, err := canonicalMetadata(md)
	if err != nil {
		t.Fatalf("canonicalMetadata: %v", err)
	}
	blob, err := sealPayload(testMnemonicValid, "", kek, aad)
	if err != nil {
		t.Fatalf("sealPayload: %v", err)
	}
	data, err := marshalEntry(entryFile{Metadata: md, Sealed: blob})
	if err != nil {
		t.Fatalf("marshalEntry: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, name+".json"), data, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
}

// lastAuditLine returns the raw last line of the audit log.
func lastAuditLine(t *testing.T, dir string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, AuditFileName))
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	return lines[len(lines)-1]
}

// TestReadsRejectCopiedEntry proves an entry file copied over another name is
// refused by Load, Get, and List instead of answering for the wrong wallet.
func TestReadsRejectCopiedEntry(t *testing.T) {
	t.Parallel()
	k := newInternalKeyring(t)
	kek := []byte("pw")
	if _, err := k.Store("a", internalParams, testMnemonicValid, "", kek); err != nil {
		t.Fatalf("Store: %v", err)
	}
	raw, err := os.ReadFile(k.pathOf("a"))
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if err := os.WriteFile(k.pathOf("b"), raw, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if w, _, err := k.Load("b", kek); !errors.Is(err, ErrNameMismatch) || w != nil {
		t.Fatalf("Load = (%v, %v), want (nil, ErrNameMismatch)", w, err)
	}
	if line := lastAuditLine(t, k.Dir); !strings.Contains(line, `"err":"name_mismatch"`) {
		t.Fatalf("audit line = %s, want class name_mismatch", line)
	}
	if _, err := k.Get("b"); !errors.Is(err, ErrNameMismatch) {
		t.Fatalf("Get err = %v, want ErrNameMismatch", err)
	}
	if _, err := k.List(); !errors.Is(err, ErrNameMismatch) {
		t.Fatalf("List err = %v, want ErrNameMismatch", err)
	}
	if _, _, err := k.Load("a", kek); err != nil {
		t.Fatalf("Load of the original entry: %v", err)
	}
}

// TestLoadRejectsFingerprintMismatch proves Load refuses an authentic entry
// whose derived wallet is not the stored one, and destroys that wallet.
func TestLoadRejectsFingerprintMismatch(t *testing.T) {
	// Not parallel: rebinds the restoreWallet seam.
	orig := restoreWallet
	t.Cleanup(func() { restoreWallet = orig })
	var restored *wallet.Wallet
	restoreWallet = func(m, p string, params derivation.Params) (*wallet.Wallet, error) {
		w, err := orig(m, p, params)
		restored = w
		return w, err
	}
	k := newInternalKeyring(t)
	kek := []byte("pw")
	md := Metadata{Name: "old", Scheme: derivation.MLDSA65, CoinType: 1, Fingerprint: "0000000000000000"}
	writeSealedEntry(t, k.Dir, "old", md, kek)
	w, _, err := k.Load("old", kek)
	if !errors.Is(err, ErrFingerprintMismatch) || w != nil {
		t.Fatalf("Load = (%v, %v), want (nil, ErrFingerprintMismatch)", w, err)
	}
	if line := lastAuditLine(t, k.Dir); !strings.Contains(line, `"err":"fingerprint_mismatch"`) {
		t.Fatalf("audit line = %s, want class fingerprint_mismatch", line)
	}
	if _, err := restored.Sign([]byte("m"), nil); err == nil {
		t.Fatal("the rejected wallet can still sign; want it destroyed")
	}
}

// TestStoreRejectsEmptyKEK proves Store refuses a nil or zero-length KEK and
// writes no entry, while an entry already sealed that way stays loadable.
func TestStoreRejectsEmptyKEK(t *testing.T) {
	t.Parallel()
	k := newInternalKeyring(t)
	for _, kek := range [][]byte{nil, {}} {
		if _, err := k.Store("e", internalParams, testMnemonicValid, "", kek); !errors.Is(err, ErrEmptyKEK) {
			t.Fatalf("Store with empty KEK: err = %v, want ErrEmptyKEK", err)
		}
	}
	if line := lastAuditLine(t, k.Dir); !strings.Contains(line, `"err":"empty_kek"`) {
		t.Fatalf("audit line = %s, want class empty_kek", line)
	}
	assertDirHasOnlyAudit(t, k.Dir)

	md, err := k.deriveMetadata("legacy", internalParams, testMnemonicValid, "")
	if err != nil {
		t.Fatalf("deriveMetadata: %v", err)
	}
	writeSealedEntry(t, k.Dir, "legacy", md, nil)
	w, _, err := k.Load("legacy", nil)
	if err != nil {
		t.Fatalf("Load of an existing empty-KEK entry: %v", err)
	}
	w.Destroy()
}

// TestReadEntryCapsFileSize proves a file over the limit is refused as corrupt
// and one exactly at the limit is still read.
func TestReadEntryCapsFileSize(t *testing.T) {
	t.Parallel()
	k := newInternalKeyring(t)
	kek := []byte("pw")
	if _, err := k.Store("big", internalParams, testMnemonicValid, "", kek); err != nil {
		t.Fatalf("Store: %v", err)
	}
	raw, err := os.ReadFile(k.pathOf("big"))
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	// Trailing whitespace keeps the JSON valid, so only the size can fail.
	padded := append(raw, bytes.Repeat([]byte(" "), maxEntryBytes-len(raw))...)
	if err := os.WriteFile(k.pathOf("big"), padded, 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := k.Get("big"); err != nil {
		t.Fatalf("Get at the size limit: %v", err)
	}
	if err := os.WriteFile(k.pathOf("big"), append(padded, ' '), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, err := k.Get("big"); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("Get over the size limit: err = %v, want ErrCorrupt", err)
	}
}

// TestStoreRejectsOversizedEntry proves Store never publishes an entry the
// reader would then refuse: a lost backup must fail at Store, not at Load.
func TestStoreRejectsOversizedEntry(t *testing.T) {
	t.Parallel()
	k := newInternalKeyring(t)
	pass := strings.Repeat("p", maxEntryBytes)
	_, err := k.Store("huge", internalParams, testMnemonicValid, pass, []byte("pw"))
	if err == nil {
		t.Fatal("Store of an oversized entry: want error, got nil")
	}
	if strings.Contains(err.Error(), "ppp") {
		t.Fatal("the error carries passphrase bytes")
	}
	assertDirHasOnlyAudit(t, k.Dir)
}

// TestOpenRejectsForeignOwner proves Open refuses a 0700 directory owned by
// another user. The seam stands in for a different effective uid.
func TestOpenRejectsForeignOwner(t *testing.T) {
	// Not parallel: rebinds the currentEUID seam.
	orig := currentEUID
	t.Cleanup(func() { currentEUID = orig })
	dir := privateDir(t)
	currentEUID = func() int { return orig() + 1 }
	if _, err := Open(dir); !errors.Is(err, ErrInsecureDir) {
		t.Fatalf("Open err = %v, want ErrInsecureDir", err)
	}
	currentEUID = orig
	if _, err := Open(dir); err != nil {
		t.Fatalf("Open on an owned directory: %v", err)
	}
}
