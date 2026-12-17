package keyring

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// TestErrClassMap walks errClass over every sentinel and a bare
// non-sentinel error so the map stays exhaustive. A failing branch
// here would silently reclassify a sentinel as "other", which would
// poison the audit log's grep taxonomy.
func TestErrClassMap(t *testing.T) {
	t.Parallel()
	cases := []struct {
		in   error
		want string
	}{
		{nil, auditErrNone},
		{ErrBadPassphrase, auditErrBadPassphrase},
		{ErrNotFound, auditErrNotFound},
		{ErrExists, auditErrExists},
		{ErrNameInvalid, auditErrNameInvalid},
		{ErrPublishedNotDurable, auditErrPublishedNotDurable},
		{ErrMemoryBudgetExceeded, auditErrMemoryBudget},
		{ErrCorrupt, auditErrCorrupt},
		{ErrNameMismatch, auditErrNameMismatch},
		{ErrFingerprintMismatch, auditErrFingerprintMismatch},
		{ErrEmptyKEK, auditErrEmptyKEK},
		{errors.New("some other error"), auditErrOther},
	}
	for _, tc := range cases {
		if got := errClass(tc.in); got != tc.want {
			t.Fatalf("errClass(%v) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// TestAppendAuditNilReceiver proves the nil-receiver fast path is
// safe: a library caller holding a zero-value File does not panic on
// appendAudit. Store/Load/Delete always go through a real *File, so
// the branch is defensive.
func TestAppendAuditNilReceiver(t *testing.T) {
	t.Parallel()
	var k *File
	k.appendAudit(auditOpStore, "nope", nil)
}

// TestAppendAuditDisabled proves a File with audit disabled writes
// nothing — and does not create audit.log on first call.
func TestAppendAuditDisabled(t *testing.T) {
	t.Parallel()
	dir := privateDir(t)
	k := &File{Dir: dir, audit: false}
	k.appendAudit(auditOpStore, "x", nil)
	if _, err := os.Stat(filepath.Join(dir, AuditFileName)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("appendAudit disabled still created audit.log: Stat err = %v", err)
	}
}

// TestWriteAuditRecordUnknownDir proves writeAuditRecord surfaces the
// OpenFile error when the directory handle can no longer open the audit
// file. appendAudit swallows this error in production; here we drive
// writeAuditRecord directly, against a closed root, to observe it.
func TestWriteAuditRecordUnknownDir(t *testing.T) {
	t.Parallel()
	root, err := os.OpenRoot(privateDir(t))
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	_ = root.Close()
	if err := writeAuditRecord(root, auditRecord{Op: "store", Name: "x"}); err == nil {
		t.Fatal("writeAuditRecord on closed root: want error, got nil")
	}
}

// TestWriteAuditLineFlockFailure exercises the flock-EX seam so the
// error branch has direct coverage.
func TestWriteAuditLineFlockFailure(t *testing.T) {
	orig := auditFlockEx
	t.Cleanup(func() { auditFlockEx = orig })
	auditFlockEx = func(int) error { return errors.New("forced flock-ex failure") }
	root, err := os.OpenRoot(privateDir(t))
	if err != nil {
		t.Fatalf("OpenRoot: %v", err)
	}
	t.Cleanup(func() { _ = root.Close() })
	if err := writeAuditLine(root, []byte("{}\n")); err == nil {
		t.Fatal("writeAuditLine with forced flock-ex failure: want error, got nil")
	}
}
