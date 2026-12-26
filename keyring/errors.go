package keyring

import "errors"

// Sentinel errors returned by the keyring. Callers use errors.Is to match
// each one; none of them carry secret material (mnemonic, passphrase, KEK,
// ciphertext, DEK), so they are safe to log and to embed in CLI output.
var (
	// ErrNotFound reports that no entry with the given name exists.
	ErrNotFound = errors.New("keyring: entry not found")

	// ErrExists reports that an entry with the given name already exists.
	// Delete it first if replacement is intended; Store never silently
	// overwrites an existing entry.
	ErrExists = errors.New("keyring: entry already exists")

	// ErrBadPassphrase reports that the supplied KEK did not decrypt the
	// entry. It never distinguishes between a wrong KEK, a tampered
	// ciphertext, and tampered metadata (the Metadata is bound into the
	// AEAD as additional data; a changed name is caught earlier, as
	// ErrNameMismatch), because the AEAD's tag check cannot tell
	// them apart and surfacing either would leak a signal to an attacker.
	ErrBadPassphrase = errors.New("keyring: wrong passphrase or ciphertext integrity failure")

	// ErrCorrupt reports that an entry file is unreadable: malformed JSON,
	// a field outside its declared range, a file over the size
	// limit, or a version this build does not
	// recognize. The error wraps the underlying parse error; it never
	// carries ciphertext or key material.
	ErrCorrupt = errors.New("keyring: entry file is corrupt or has an unsupported version")

	// ErrNameInvalid reports that the entry name is empty, longer than
	// NameMaxLen, or contains characters outside [A-Za-z0-9_-]. The
	// restriction mirrors the on-disk layout: one entry maps to one
	// <name>.json file, so the name must be safe on every supported
	// filesystem and must not enable path traversal.
	ErrNameInvalid = errors.New("keyring: invalid entry name")

	// ErrNameMismatch reports that an entry file holds an entry stored
	// under a different name: the file was copied or renamed inside the
	// keyring directory, or its metadata was edited. Load, Get, and List
	// refuse it so a request for one wallet never returns another. Delete
	// returns it when a case-insensitive filesystem resolves the name to an
	// entry spelled differently. The error names the requested entry only.
	ErrNameMismatch = errors.New("keyring: entry file was stored under a different name")

	// ErrFingerprintMismatch reports that an entry decrypted correctly
	// but the wallet derived from it is not the one that was stored: this
	// build derives a different key from the same inputs (a changed PQHD
	// draft, for example). Load destroys that wallet and returns this
	// error. The entry itself is intact and the build that wrote it can
	// still open it.
	ErrFingerprintMismatch = errors.New("keyring: derived wallet does not match the stored fingerprint")

	// ErrEmptyKEK reports that Store was called with a nil or zero-length
	// KEK, which would leave the entry open to anyone who can read it.
	ErrEmptyKEK = errors.New("keyring: empty key-encryption key")

	// ErrMemoryBudgetExceeded reports that an entry's stored
	// Argon2id memory parameter exceeds the caller's configured
	// budget (Options.MaxArgon2MemKiB). The entry file itself is
	// well-formed and within the format ceiling; the rejection is a
	// per-call policy decision so an operator on a constrained host
	// can refuse to let Load allocate more memory than they planned
	// for. Raise Options.MaxArgon2MemKiB to let the entry through;
	// the format ceiling (256 MiB) is the ultimate upper bound.
	ErrMemoryBudgetExceeded = errors.New("keyring: entry's argon2id memory exceeds caller budget")

	// ErrInsecureDir reports that the keyring directory already exists
	// with a mode that grants group or other access, or that another user
	// owns it. Open refuses it rather than changing a directory it did
	// not create; the owner narrows it (chmod 700) and retries. The error
	// names the directory and the reason, neither of which is secret.
	ErrInsecureDir = errors.New("keyring: directory is not private to the current user")

	// ErrUnsupportedPlatform reports that the keyring refuses to run on
	// this operating system. Its guarantees (0700 directory, 0600 entry
	// files, flock-serialized audit log) rest on Unix semantics; it is
	// supported on Linux, macOS, and the BSDs only.
	ErrUnsupportedPlatform = errors.New("keyring: unsupported operating system (Linux, macOS, and BSD only)")

	// ErrPublishedNotDurable reports a narrow, post-publication failure in
	// Store: the entry file is already visible under its final name
	// (Load will find it) but the directory fsync that would make the
	// rename durable did not succeed. A later Store of a different
	// entry, or a filesystem-level fsync, may be enough to fix it; a
	// power loss before either happens could still lose the entry.
	// Callers who care about the distinction match this with
	// errors.Is; the plain Store error already names the directory
	// so operators can retry at their discretion.
	ErrPublishedNotDurable = errors.New("keyring: entry published but durability not confirmed")

	// ErrDerivationMismatch reports that an entry was written under a
	// key-derivation revision this build does not implement (its stored
	// derivation identifier is neither empty nor DerivationPQHDv010).
	// Because keys change across PQHD draft revisions, Load refuses it
	// before spending Argon2id rather than deriving a different key. Open
	// it with the build that wrote it and re-store it under this one.
	ErrDerivationMismatch = errors.New("keyring: entry derivation differs from this build")

	// ErrNotOpen reports that a File was used without being prepared
	// through Open or OpenWithOptions: it has no directory handle, so no
	// operation can run. It guards a zero-value File a direct caller built
	// by hand; the fix is to call Open.
	ErrNotOpen = errors.New("keyring: file is not open (use Open)")
)

// errAuditLockBusy reports that the audit log's advisory lock could not be
// taken within the bounded retry budget. It is internal: the audit write
// runs after the operation already succeeded, so appendAudit drops the
// record instead of surfacing this to the caller.
var errAuditLockBusy = errors.New("keyring: audit log is locked by another holder")
