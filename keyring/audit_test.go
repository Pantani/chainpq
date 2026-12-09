package keyring_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Pantani/chainpq/keyring"
)

// auditEntry is a projection of the on-disk audit record just rich
// enough for the assertions below. The real file carries exactly these
// four fields plus a trailing newline.
type auditEntry struct {
	TS   string `json:"ts"`
	Op   string `json:"op"`
	Name string `json:"name"`
	Err  string `json:"err,omitempty"`
}

// readAuditLog reads every JSON record out of <dir>/audit.log. Each
// record occupies one line. The helper never consults ErrNotExist
// because every test here either enables the audit log before acting
// or explicitly disables it and asserts the file is absent.
func readAuditLog(t *testing.T, dir string) []auditEntry {
	t.Helper()
	path := filepath.Join(dir, keyring.AuditFileName)
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open audit.log: %v", err)
	}
	defer func() { _ = f.Close() }()
	var out []auditEntry
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e auditEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			t.Fatalf("parse audit line %q: %v", sc.Text(), err)
		}
		out = append(out, e)
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan audit.log: %v", err)
	}
	return out
}

// TestAuditLogRecordsStoreLoadDelete proves the three operations each
// append one line to audit.log with the right op code and no error
// class on a happy path.
func TestAuditLogRecordsStoreLoadDelete(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	k, err := keyring.Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	kek := []byte("pw")
	if _, err := k.Store("a", defaultParams(), testMnemonic, "", kek); err != nil {
		t.Fatalf("Store: %v", err)
	}
	w, _, err := k.Load("a", kek)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	w.Destroy()
	if err := k.Delete("a"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	entries := readAuditLog(t, dir)
	wantOps := []string{"store", "load", "delete"}
	if len(entries) != len(wantOps) {
		t.Fatalf("audit lines = %d, want %d: %+v", len(entries), len(wantOps), entries)
	}
	for i, op := range wantOps {
		if entries[i].Op != op {
			t.Fatalf("audit[%d].Op = %q, want %q", i, entries[i].Op, op)
		}
		if entries[i].Name != "a" {
			t.Fatalf("audit[%d].Name = %q, want %q", i, entries[i].Name, "a")
		}
		if entries[i].Err != "" {
			t.Fatalf("audit[%d].Err = %q, want empty on happy path", i, entries[i].Err)
		}
		if _, err := time.Parse(time.RFC3339Nano, entries[i].TS); err != nil {
			t.Fatalf("audit[%d].TS %q not RFC3339Nano: %v", i, entries[i].TS, err)
		}
	}
}

// TestAuditLogRecordsLoadFailedOnBadKEK proves a failed load records
// the "bad_passphrase" sentinel class without leaking the KEK or the
// decoded error text.
func TestAuditLogRecordsLoadFailedOnBadKEK(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	k, err := keyring.Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := k.Store("a", defaultParams(), testMnemonic, "", []byte("right-pw")); err != nil {
		t.Fatalf("Store: %v", err)
	}
	if _, _, err := k.Load("a", []byte("wrong-pw")); !errors.Is(err, keyring.ErrBadPassphrase) {
		t.Fatalf("Load err = %v, want ErrBadPassphrase", err)
	}
	entries := readAuditLog(t, dir)
	if len(entries) != 2 {
		t.Fatalf("audit lines = %d, want 2: %+v", len(entries), entries)
	}
	if entries[1].Op != "load" || entries[1].Err != "bad_passphrase" {
		t.Fatalf("audit[1] = %+v, want load/bad_passphrase", entries[1])
	}
}

// TestAuditLogRecordsSentinelErrClasses walks every error branch
// Store/Load/Delete can hit, proving each maps to a coarse grep-able
// class.
func TestAuditLogRecordsSentinelErrClasses(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	k, err := keyring.Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	// name_invalid
	if _, err := k.Store("../evil", defaultParams(), testMnemonic, "", []byte("pw")); !errors.Is(err, keyring.ErrNameInvalid) {
		t.Fatalf("Store bad name err = %v", err)
	}
	// seed + exists
	if _, err := k.Store("a", defaultParams(), testMnemonic, "", []byte("pw")); err != nil {
		t.Fatalf("seed Store: %v", err)
	}
	if _, err := k.Store("a", defaultParams(), testMnemonic, "", []byte("pw")); !errors.Is(err, keyring.ErrExists) {
		t.Fatalf("dup Store err = %v", err)
	}
	// not_found on Load and Delete
	if _, _, err := k.Load("ghost", []byte("pw")); !errors.Is(err, keyring.ErrNotFound) {
		t.Fatalf("Load missing err = %v", err)
	}
	if err := k.Delete("ghost"); !errors.Is(err, keyring.ErrNotFound) {
		t.Fatalf("Delete missing err = %v", err)
	}
	// corrupt on Load (write junk over the entry)
	if err := os.WriteFile(filepath.Join(dir, "a.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if _, _, err := k.Load("a", []byte("pw")); !errors.Is(err, keyring.ErrCorrupt) {
		t.Fatalf("Load corrupt err = %v", err)
	}
	entries := readAuditLog(t, dir)
	got := make(map[string]int)
	for _, e := range entries {
		got[e.Op+":"+e.Err]++
	}
	want := map[string]int{
		"store:name_invalid": 1,
		"store:":             1, // seed store succeeded
		"store:exists":       1,
		"load:not_found":     1,
		"delete:not_found":   1,
		"load:corrupt":       1,
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("audit class counts %+v, want %+v", got, want)
		}
	}
}

// TestAuditLogNeverContainsSecret proves the audit log never carries a
// stored mnemonic, passphrase, or KEK. The test uses a well-known
// mnemonic-token substring and asserts the raw file bytes do not
// contain it.
func TestAuditLogNeverContainsSecret(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	k, err := keyring.Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	kek := []byte("very-distinct-kek-token-123")
	bip39Pass := "very-distinct-passphrase-token-123"
	if _, err := k.Store("a", defaultParams(), testMnemonic, bip39Pass, kek); err != nil {
		t.Fatalf("Store: %v", err)
	}
	if _, _, err := k.Load("a", []byte("wrong")); err == nil {
		t.Fatal("Load wrong KEK: want error")
	}
	raw, err := os.ReadFile(filepath.Join(dir, keyring.AuditFileName))
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	// The test mnemonic is 24 words of "abandon ... art"; a single
	// word is enough to assert nothing BIP-39-shaped leaks.
	for _, needle := range []string{
		string(kek),
		bip39Pass,
		"abandon abandon",
		"art",
	} {
		if bytes.Contains(raw, []byte(needle)) {
			t.Fatalf("audit.log contains secret substring %q: %s", needle, raw)
		}
	}
}

// TestAuditLogDisabledByOption proves OpenWithOptions{NoAudit: true}
// writes no audit.log at all. The file must be absent after a
// successful Store.
func TestAuditLogDisabledByOption(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	k, err := keyring.OpenWithOptions(dir, keyring.Options{NoAudit: true})
	if err != nil {
		t.Fatalf("OpenWithOptions: %v", err)
	}
	if _, err := k.Store("a", defaultParams(), testMnemonic, "", []byte("pw")); err != nil {
		t.Fatalf("Store: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, keyring.AuditFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("audit.log present with NoAudit: Stat err = %v", err)
	}
}

// TestAuditLogAppendsAcrossOpens proves the audit log is append-only:
// reopening the keyring and performing another operation adds to the
// same file instead of truncating it.
func TestAuditLogAppendsAcrossOpens(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	open := func() *keyring.File {
		t.Helper()
		k, err := keyring.Open(dir)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		return k
	}
	k1 := open()
	if _, err := k1.Store("a", defaultParams(), testMnemonic, "", []byte("pw")); err != nil {
		t.Fatalf("Store 1: %v", err)
	}
	k2 := open()
	if err := k2.Delete("a"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	entries := readAuditLog(t, dir)
	if len(entries) != 2 {
		t.Fatalf("audit lines across Opens = %d, want 2: %+v", len(entries), entries)
	}
	if entries[0].Op != "store" || entries[1].Op != "delete" {
		t.Fatalf("audit order %+v, want [store, delete]", entries)
	}
}

// TestAuditLogFilePermsAre0600 proves the audit file inherits the same
// restrictive mode as entry files.
func TestAuditLogFilePermsAre0600(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	k, err := keyring.Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := k.Store("a", defaultParams(), testMnemonic, "", []byte("pw")); err != nil {
		t.Fatalf("Store: %v", err)
	}
	st, err := os.Stat(filepath.Join(dir, keyring.AuditFileName))
	if err != nil {
		t.Fatalf("Stat audit: %v", err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("audit.log mode %#o, want 0600", perm)
	}
}

// TestAuditLogEntryListIgnoresAuditFile proves List does not report
// audit.log as a bogus entry (its basename is not a valid entry name,
// so the filter must drop it).
func TestAuditLogEntryListIgnoresAuditFile(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	k, err := keyring.Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if _, err := k.Store("a", defaultParams(), testMnemonic, "", []byte("pw")); err != nil {
		t.Fatalf("Store: %v", err)
	}
	mds, err := k.List()
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	for _, md := range mds {
		if strings.Contains(md.Name, "audit") {
			t.Fatalf("List surfaced audit record: %+v", md)
		}
	}
}

// TestAuditLogRedactsInvalidName proves a name that failed validation
// never reaches audit.log verbatim. If an operator fat-fingers and
// passes a mnemonic (or any other secret) as the name, validateName
// rejects the operand before anything else runs; the audit record for
// that attempt carries a fixed redaction marker, not the rejected
// bytes. The project's non-negotiable is that no mnemonic, passphrase,
// seed, xi, or private key reaches a log, and this test holds the
// audit layer to that rule.
func TestAuditLogRedactsInvalidName(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	k, err := keyring.Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	const secretLike = "abandon abandon abandon abandon abandon abandon abandon abandon " +
		"abandon abandon abandon abandon abandon abandon abandon abandon " +
		"abandon abandon abandon abandon abandon abandon abandon art"
	// Store with an invalid (too-long, contains spaces) name.
	if _, err := k.Store(secretLike, defaultParams(), testMnemonic, "", []byte("pw")); !errors.Is(err, keyring.ErrNameInvalid) {
		t.Fatalf("Store name_invalid err = %v, want ErrNameInvalid", err)
	}
	// Same for Load and Delete so every op surface is covered.
	if _, _, err := k.Load(secretLike, []byte("pw")); !errors.Is(err, keyring.ErrNameInvalid) {
		t.Fatalf("Load name_invalid err = %v, want ErrNameInvalid", err)
	}
	if err := k.Delete(secretLike); !errors.Is(err, keyring.ErrNameInvalid) {
		t.Fatalf("Delete name_invalid err = %v, want ErrNameInvalid", err)
	}
	entries := readAuditLog(t, dir)
	if len(entries) != 3 {
		t.Fatalf("audit lines = %d, want 3: %+v", len(entries), entries)
	}
	auditBytes, err := os.ReadFile(filepath.Join(dir, keyring.AuditFileName))
	if err != nil {
		t.Fatalf("read audit.log: %v", err)
	}
	if bytes.Contains(auditBytes, []byte("abandon")) {
		t.Fatalf("audit.log leaked the rejected name: %s", auditBytes)
	}
	for _, e := range entries {
		if e.Err != "name_invalid" {
			t.Fatalf("audit %+v: want err class name_invalid", e)
		}
		if e.Name == secretLike || strings.Contains(e.Name, "abandon") {
			t.Fatalf("audit %+v leaked rejected name", e)
		}
	}
}
