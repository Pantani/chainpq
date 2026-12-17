package keyring

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"
)

// AuditFileName is the file every keyring writes audit records into
// when audit logging is enabled. The file lives in the keyring
// directory alongside the entry files at mode 0600, append-only.
const AuditFileName = "audit.log"

// Audit op classes. One of these appears in the "op" field of each
// audit record so operators can grep by action.
const (
	auditOpStore  = "store"
	auditOpLoad   = "load"
	auditOpDelete = "delete"
)

// Audit error classes. Each sentinel error maps to one coarse,
// grep-able class so the audit log carries structured outcome data
// without leaking a decoded error message. A nil error writes the empty
// string (and the JSON encoder omits the field).
const (
	auditErrNone                = ""
	auditErrBadPassphrase       = "bad_passphrase"
	auditErrNotFound            = "not_found"
	auditErrExists              = "exists"
	auditErrCorrupt             = "corrupt"
	auditErrNameInvalid         = "name_invalid"
	auditErrPublishedNotDurable = "published_not_durable"
	auditErrMemoryBudget        = "memory_budget_exceeded"
	auditErrNameMismatch        = "name_mismatch"
	auditErrFingerprintMismatch = "fingerprint_mismatch"
	auditErrEmptyKEK            = "empty_kek"
	auditErrDerivationMismatch  = "derivation_mismatch"
	auditErrOther               = "other"
)

// auditRedactedName is the placeholder that replaces an operand that
// failed name validation. A caller that fumbles and passes a mnemonic
// (or any other secret) as the entry name trips validateName before
// anything else runs; recording the rejected bytes verbatim would land
// that secret in audit.log. The name is instead reported as a fixed
// marker alongside the name_invalid class.
const auditRedactedName = "<redacted:invalid>"

// auditRecord is one line of the audit log. Fields are deliberately
// coarse — op, name, and an error class — so no secret material and no
// decoded error text reaches the log. The timestamp is RFC3339Nano in
// UTC so a `sort audit.log` returns a correct timeline.
type auditRecord struct {
	TS   string `json:"ts"`
	Op   string `json:"op"`
	Name string `json:"name"`
	Err  string `json:"err,omitempty"`
}

// auditClassTable maps each keyring sentinel to its grep-able class.
// Keeping it as a slice (not a map) gives deterministic iteration
// order and keeps errClass's cyclomatic complexity flat regardless of
// how many sentinels get added.
var auditClassTable = []struct {
	sentinel error
	class    string
}{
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
	{ErrDerivationMismatch, auditErrDerivationMismatch},
}

// errClass maps an operation error to the coarse class recorded in the
// audit log. A nil error returns the empty string; any error that does
// not match one of the keyring's sentinels is recorded as "other" so
// the log is forward-compatible with new error types without ever
// leaking Error() text.
func errClass(err error) string {
	if err == nil {
		return auditErrNone
	}
	for _, c := range auditClassTable {
		if errors.Is(err, c.sentinel) {
			return c.class
		}
	}
	return auditErrOther
}

// Seams over the audit-write syscalls so tests can exercise the write
// / lock / sync failure branches without a real filesystem disaster.
// Production code binds the real functions; tests rebind them.
var (
	auditFlockEx = flockExclusive
	auditFlockUn = flockUnlock
)

// appendAudit writes one record to <Dir>/audit.log. It is a no-op when
// audit logging is disabled (a File opened with Options{NoAudit: true},
// or a nil receiver used by a direct library caller who did not go
// through Open). Audit writes are best-effort: a failed write is
// silently dropped so a full disk or an evicted lock never turns a
// successful store or load into a failure. The call time is captured
// at entry so a slow write records the event's real time, not the
// write's.
func (k *File) appendAudit(op, name string, err error) {
	if k == nil || !k.audit || k.root == nil {
		return
	}
	class := errClass(err)
	if class == auditErrNameInvalid {
		name = auditRedactedName
	}
	rec := auditRecord{
		TS:   time.Now().UTC().Format(time.RFC3339Nano),
		Op:   op,
		Name: name,
		Err:  class,
	}
	_ = writeAuditRecord(k.root, rec)
}

// writeAuditRecord marshals rec and appends the resulting line to
// <dir>/audit.log, holding an exclusive flock on the audit file for
// the write + fsync so concurrent audits from this process (or another
// chainpq process sharing the keyring dir) never interleave. It
// returns the first error it encounters; appendAudit discards it.
func writeAuditRecord(r *os.Root, rec auditRecord) error {
	line, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("keyring: marshal audit record: %w", err)
	}
	line = append(line, '\n')
	return writeAuditLine(r, line)
}

// writeAuditLine opens the audit file at mode 0600, acquires an
// exclusive flock, appends one JSON line, fsyncs the file, syncs the
// containing directory so a first-ever write of audit.log is also
// durable, releases the flock, and closes the handle. The directory
// must already exist and be owned by the keyring (Open guarantees
// this). The directory sync is cheap (dir metadata is tiny) and
// matters only on the write that creates the file; running it every
// time avoids the TOCTOU of a "did we just create it?" check without
// hurting steady-state audit throughput. The file is opened through the
// keyring's directory handle with O_NOFOLLOW, so a symlink planted at
// audit.log is refused rather than followed to another file.
func writeAuditLine(r *os.Root, line []byte) error {
	f, err := r.OpenFile(AuditFileName, os.O_APPEND|os.O_CREATE|os.O_WRONLY|openNoFollow, 0o600)
	if err != nil {
		return fmt.Errorf("keyring: open audit: %w", err)
	}
	defer f.Close() //nolint:errcheck // the Sync above is the authoritative write; a close failure here does not unflush data.
	if err := auditFlockEx(int(f.Fd())); err != nil {
		return fmt.Errorf("keyring: audit flock: %w", err)
	}
	defer func() { _ = auditFlockUn(int(f.Fd())) }()
	if _, err := f.Write(line); err != nil {
		return fmt.Errorf("keyring: write audit: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("keyring: sync audit: %w", err)
	}
	if err := osSyncDir(r); err != nil {
		return fmt.Errorf("keyring: sync audit dir: %w", err)
	}
	return nil
}
