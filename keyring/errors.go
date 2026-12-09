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
	// AEAD as additional data), because the AEAD's tag check cannot tell
	// them apart and surfacing either would leak a signal to an attacker.
	ErrBadPassphrase = errors.New("keyring: wrong passphrase or ciphertext integrity failure")

	// ErrCorrupt reports that an entry file is unreadable: malformed JSON,
	// a field outside its declared range, or a version this build does not
	// recognize. The error wraps the underlying parse error; it never
	// carries ciphertext or key material.
	ErrCorrupt = errors.New("keyring: entry file is corrupt or has an unsupported version")

	// ErrNameInvalid reports that the entry name is empty, longer than
	// NameMaxLen, or contains characters outside [A-Za-z0-9_-]. The
	// restriction mirrors the on-disk layout: one entry maps to one
	// <name>.json file, so the name must be safe on every supported
	// filesystem and must not enable path traversal.
	ErrNameInvalid = errors.New("keyring: invalid entry name")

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
	// with a mode that grants group or other access. Open refuses it
	// rather than changing the mode of a directory it did not create;
	// the owner narrows it (chmod 700) and retries. The error names the
	// directory and its mode, neither of which is secret.
	ErrInsecureDir = errors.New("keyring: directory is accessible to group or other")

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
)
