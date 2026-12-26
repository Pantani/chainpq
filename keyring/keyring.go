package keyring

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/internal/wipe"
	"github.com/Pantani/chainpq/wallet"
)

// Seams over the OS calls whose failure modes are otherwise
// unreachable in CI. Production code binds the real functions; tests
// rebind them to exercise the wrapped-error paths. Every file operation
// is expressed relative to the keyring's *os.Root so a symlink planted in
// the directory cannot redirect a read, write, link, or remove outside it.
var (
	osLink           = func(r *os.Root, oldname, newname string) error { return r.Link(oldname, newname) }
	checkPlatform    = platformSupported
	osSyncDir        = syncDir
	currentEUID      = os.Geteuid
	restoreWallet    = wallet.Restore
	osCreateTempFile = func(r *os.Root, rel string) (tempFile, error) {
		return r.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL|openNoFollow, 0o600)
	}
)

// maxEntryBytes caps the size of an entry file, on write and on read. A
// normal entry is under 2 KiB; the cap leaves ample room for a very long
// BIP-39 passphrase while keeping a planted file from exhausting memory.
const maxEntryBytes = 1 << 20

// tempFile is the subset of *os.File writeTempFile needs. The
// osCreateTempFile seam lets tests inject a fake whose Write, Sync, or
// Close returns a forced error so the three cleanup branches have
// direct coverage without a filesystem disaster.
type tempFile interface {
	io.Writer
	Sync() error
	Close() error
}

// File is an on-disk keyring whose entries live under Dir. Each entry is
// a standalone <name>.json file created at mode 0600 in a directory
// created at mode 0700. A File carries two bits of configuration beyond
// its root — whether the audit log is enabled and the caller's Argon2id
// memory budget for Load — and is otherwise safe to use concurrently
// from a single process when operations target different names. A read
// never mutates the entry file.
type File struct {
	Dir string

	// root is the open directory handle every file operation goes
	// through. os.Root refuses a path that escapes the directory via a
	// symlink or "..", so a symlink planted in the keyring cannot
	// redirect a read, write, link, or remove. It is set by
	// OpenWithOptions after checkDir; a File built directly by a caller
	// (not through Open) has a nil root and fails closed in k.r(). Close
	// releases it.
	root *os.Root

	// audit says whether Store, Load, and Delete append a line to
	// <Dir>/audit.log. Set by Options.NoAudit in OpenWithOptions;
	// defaults to true in Open.
	audit bool

	// maxArgon2MemKiB is the per-Load memory budget: Load rejects
	// any entry whose stored memory_kib exceeds this value with
	// ErrMemoryBudgetExceeded, before Argon2id allocates. The
	// format ceiling (argon2MemMaxKiB, 256 MiB) still applies
	// independently so no accepted budget can let a tampered file
	// request more than the ceiling. Set from
	// Options.MaxArgon2MemKiB; defaults to argon2MemKiB (64 MiB,
	// the shipped Store default) when the option is zero so
	// operators read today's entries without extra config and
	// larger memory costs require explicit opt-in.
	maxArgon2MemKiB uint32
}

// Options configures a File at Open time. The zero value enables every
// default: the audit log is written to <Dir>/audit.log alongside every
// Store, Load, and Delete, and the Argon2id memory budget for Load is
// the shipped Store default (64 MiB).
type Options struct {
	// NoAudit disables the audit log for this File. A disabled audit
	// writes nothing; existing audit.log content, if any, is left in
	// place.
	NoAudit bool

	// MaxArgon2MemKiB is the per-Load Argon2id memory budget, in
	// KiB. When an entry on disk declares a memory_kib larger than
	// this value, Load returns ErrMemoryBudgetExceeded instead of
	// invoking argon2.IDKey — the caller's host is spared an
	// allocation they did not plan for. Zero (the Options zero
	// value) means "the shipped Store default" (64 MiB), so a
	// default-Open reads every entry this build writes with no
	// extra config; non-zero values must sit in [8 MiB, 256 MiB]
	// (the format bounds) and let an operator either tighten the
	// budget below 64 MiB (knowing today's shipped entries will
	// then be rejected) or raise it above 64 MiB to accept a
	// future Store that writes at a higher memory setting.
	MaxArgon2MemKiB uint32
}

// Open prepares a File rooted at dir with audit logging enabled,
// creating the directory at mode 0700 if it does not already exist. It
// is a shorthand for OpenWithOptions(dir, Options{}).
func Open(dir string) (*File, error) {
	return OpenWithOptions(dir, Options{})
}

// OpenWithOptions prepares a File rooted at dir, creating the
// directory at mode 0700 if it does not already exist. OpenWithOptions
// always finishes by Stat-ing dir and refusing it, with a wrapped
// ErrInsecureDir, if its mode grants any group/other bit or another user
// owns it, so the on-disk invariant the docs promise — a 0700 directory containing 0600
// entry files — holds whether the directory was pre-existing or
// materialised through a TOCTOU race between OpenWithOptions's own Stat
// and its own MkdirAll. It never changes the mode of a directory it did
// not create: opening a keyring, including for a read, must not alter
// permissions on a path the caller may have pointed at by mistake. A
// non-directory at dir is rejected with a clear error. On an operating
// system where those guarantees cannot be kept (anything but Linux,
// macOS, and the BSDs) it returns ErrUnsupportedPlatform.
func OpenWithOptions(dir string, opts Options) (*File, error) {
	if dir == "" {
		return nil, fmt.Errorf("keyring: empty directory path")
	}
	// Strip trailing separators before any check: Lstat("link/") follows a
	// directory symlink (a trailing slash forces directory resolution), which
	// would slip a symlinked keyring directory past inspectDir and on into
	// OpenRoot. Clean makes inspectDir and OpenRoot see the link itself.
	dir = filepath.Clean(dir)
	if err := checkPlatform(); err != nil {
		return nil, err
	}
	budget, err := resolveArgon2Budget(opts.MaxArgon2MemKiB)
	if err != nil {
		return nil, err
	}
	if err := ensureDir(dir); err != nil {
		return nil, err
	}
	f, err := checkDir(dir)
	if err != nil {
		return nil, err
	}
	f.audit = !opts.NoAudit
	f.maxArgon2MemKiB = budget
	return f, nil
}

// r returns the keyring's directory handle. It fails closed with
// ErrNotOpen when the File was not prepared through Open/OpenWithOptions
// (a zero-value File a direct caller built), so no operation silently
// falls back to a path-based syscall that would re-resolve symlinks.
func (k *File) r() (*os.Root, error) {
	if k == nil || k.root == nil {
		return nil, ErrNotOpen
	}
	return k.root, nil
}

// Close releases the directory handle. A File should be closed when the
// caller is done with it; the CLI does so with defer. Close is idempotent
// and safe on a File that was never opened.
func (k *File) Close() error {
	if k == nil || k.root == nil {
		return nil
	}
	err := k.root.Close()
	k.root = nil
	return err
}

// resolveArgon2Budget turns the caller's Options.MaxArgon2MemKiB into
// the budget the File will enforce on Load. Zero resolves to the
// shipped Store default (argon2MemKiB, 64 MiB) so a default-Open reads
// every entry this build writes. A non-zero value must sit inside the
// format bounds [argon2MemMinKiB, argon2MemMaxKiB]; anything outside
// is a programming error and OpenWithOptions returns a wrapped error
// instead of silently clamping.
func resolveArgon2Budget(opt uint32) (uint32, error) {
	if opt == 0 {
		return argon2MemKiB, nil
	}
	if opt < argon2MemMinKiB || opt > argon2MemMaxKiB {
		return 0, fmt.Errorf("keyring: MaxArgon2MemKiB %d KiB not in [%d, %d]",
			opt, argon2MemMinKiB, argon2MemMaxKiB)
	}
	return opt, nil
}

// ensureDir creates dir (and parents) at mode 0700 when nothing is
// there. A pre-existing non-directory is caught here with a clear
// error.
func ensureDir(dir string) error {
	info, err := os.Stat(dir)
	switch {
	case err == nil:
		if !info.IsDir() {
			return fmt.Errorf("keyring: %s is not a directory", dir)
		}
		return nil
	case errors.Is(err, fs.ErrNotExist):
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("keyring: mkdir %s: %w", dir, err)
		}
		return nil
	default:
		return fmt.Errorf("keyring: stat %s: %w", dir, err)
	}
}

// checkDir re-stats dir after ensureDir and refuses it when any
// group/other bit is set or when the process's effective user does not
// own it: an owner can widen the mode or replace entries at any time, so
// 0700 only protects the caller when the caller is the owner. The
// re-stat is deliberate: another process could have created dir with a permissive mode between ensureDir's
// Stat and its MkdirAll, and os.MkdirAll accepts an already-present
// directory without changing its mode. A directory ensureDir created
// itself is 0700 (the umask can only clear bits), so a permissive mode
// here always means the directory came from somewhere else, and the
// owner — not this call — decides whether to narrow it.
func checkDir(dir string) (*File, error) {
	if err := inspectDir(dir); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("keyring: open root %s: %w", dir, err)
	}
	return &File{Dir: dir, root: root}, nil
}

// inspectDir lstats dir and refuses it unless it is a real directory
// (not a symlink) that the current user owns with no group/other access.
// Lstat, not Stat: a symlinked leaf must be refused outright, not
// silently followed to wherever it points. os.OpenRoot still resolves
// symlinks in the parent path (so the usual /var -> /private/var on macOS
// is fine); it is only the keyring directory itself that must be real.
func inspectDir(dir string) error {
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("keyring: stat %s: %w", dir, err)
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s is a symbolic link", ErrInsecureDir, dir)
	}
	if !info.IsDir() {
		return fmt.Errorf("keyring: %s is not a directory", dir)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return fmt.Errorf("%w: %s has mode %#o; remove group/other access (chmod 700)",
			ErrInsecureDir, dir, perm)
	}
	if !ownedBy(info, currentEUID()) {
		return fmt.Errorf("%w: %s is owned by another user", ErrInsecureDir, dir)
	}
	return nil
}

// Store seals mnemonic and bip39Pass under kek, derives the resulting
// wallet to compute its public fingerprint, and writes a new entry file
// for name.
//
// It returns ErrNameInvalid when name is unsafe, ErrEmptyKEK when kek is
// empty, ErrExists when name is already taken, and a wrapped
// derivation/wallet error when the inputs do not produce a valid wallet (bad mnemonic, scheme unsupported by
// this build). On success it returns the Metadata written.
//
// Failure modes. When Store fails before the entry is published under its
// final name, no file is left behind: the temporary file is removed and the
// keyring directory is unchanged. A process killed in that window cannot
// clean up; its temporary file is never listed or loaded as an entry, and
// the next Store or Delete of the same name removes it. For Store that
// cleanup is best-effort and a failure is not reported; Delete reports it.
// Publication is a hard link, which the
// filesystem refuses when the name is already taken, so two concurrent
// Stores of one name yield exactly one success and one ErrExists and
// never replace an entry. After publication the entry is visible on disk but may not yet be
// durable; Store then fsyncs the directory and, if that fsync fails,
// returns an error wrapping ErrPublishedNotDurable so the caller can
// distinguish a half-landed write from a never-published one. Neither
// kek, mnemonic nor bip39Pass is embedded in any error.
func (k *File) Store(name string, params derivation.Params, mnemonic, bip39Pass string, kek []byte) (Metadata, error) {
	md, err := k.storeInner(name, params, mnemonic, bip39Pass, kek)
	k.appendAudit(auditOpStore, name, err)
	return md, err
}

// storeInner is the implementation of Store; Store itself is a thin
// wrapper that audits the outcome. Keeping the audit call in one place
// around the full operation keeps the audit record aligned with what
// the caller saw (success or the exact error class) and keeps Store's
// cyclomatic complexity within the project budget.
func (k *File) storeInner(name string, params derivation.Params, mnemonic, bip39Pass string, kek []byte) (Metadata, error) {
	if err := validateStoreInput(name, kek); err != nil {
		return Metadata{}, err
	}
	md, err := k.deriveMetadata(name, params, mnemonic, bip39Pass)
	if err != nil {
		return Metadata{}, err
	}
	aad, err := canonicalMetadata(md)
	if err != nil {
		return Metadata{}, err
	}
	blob, err := sealPayload(mnemonic, bip39Pass, kek, aad)
	if err != nil {
		return Metadata{}, err
	}
	if err := k.writeEntry(name, entryFile{Metadata: md, Sealed: blob}); err != nil {
		return Metadata{}, err
	}
	return md, nil
}

// validateStoreInput rejects an unsafe name and an empty KEK before Store
// touches any secret. Load has no matching KEK check, so an entry that an
// earlier build sealed under an empty KEK can still be opened and moved.
func validateStoreInput(name string, kek []byte) error {
	if err := validateName(name); err != nil {
		return err
	}
	if len(kek) == 0 {
		return ErrEmptyKEK
	}
	return nil
}

// canonicalMetadata produces the deterministic AAD seal and open bind
// into the AEAD tag. Using the Metadata's own MarshalJSON means every
// public field — name, scheme, coin_type, account, index, fingerprint,
// created_at — participates in authentication; tampering with any of
// them on disk makes open return ErrBadPassphrase rather than decrypt
// under the swapped derivation parameters.
func canonicalMetadata(md Metadata) ([]byte, error) {
	aad, err := json.Marshal(md)
	if err != nil {
		return nil, fmt.Errorf("keyring: canonical metadata: %w", err)
	}
	return aad, nil
}

// deriveMetadata restores the wallet in memory solely to compute its
// fingerprint, then destroys it before returning. The restored wallet
// exists just long enough to read its public key.
func (k *File) deriveMetadata(name string, params derivation.Params, mnemonic, bip39Pass string) (Metadata, error) {
	w, err := wallet.Restore(mnemonic, bip39Pass, params)
	if err != nil {
		return Metadata{}, fmt.Errorf("keyring: restore for fingerprint: %w", err)
	}
	defer w.Destroy()
	return Metadata{
		Name:          name,
		Scheme:        params.Scheme,
		CoinType:      params.CoinType,
		Account:       params.Account,
		Index:         params.Index,
		Fingerprint:   w.Fingerprint(),
		CreatedAt:     time.Now().UTC().Truncate(time.Second),
		FormatVersion: FormatVersion,
		Derivation:    DerivationPQHDv010,
	}, nil
}

// sealPayload marshals the secret pair into JSON and encrypts it with
// aad bound into the AEAD tag. The plaintext buffer is wiped before
// return so the JSON representation of the mnemonic does not outlive
// this function.
func sealPayload(mnemonic, bip39Pass string, kek, aad []byte) (sealedBlob, error) {
	pt, err := json.Marshal(sealedPayload{Mnemonic: mnemonic, Passphrase: bip39Pass})
	if err != nil {
		return sealedBlob{}, fmt.Errorf("keyring: marshal payload: %w", err)
	}
	defer wipe.Bytes(pt)
	return seal(pt, kek, aad)
}

// writeEntry writes the entry file atomically with mode 0600, through
// the keyring's directory handle so no step can escape it via a symlink.
// The sequence is tempfile + write + fsync + link + dir fsync: the two
// fsyncs matter on Linux: the file contents and the directory entry are
// durable storage only after they have both been synced to disk, and a
// power loss between link and fsync-dir can otherwise leave the backup
// missing or incomplete. On any failure the tempfile is best-effort
// removed so the directory is left clean. An existing name — even one
// occupied by a symlink — is rejected with ErrExists: publish links atomically
// and link(2) fails with EEXIST rather than ever replacing an entry.
func (k *File) writeEntry(name string, e entryFile) error {
	r, err := k.r()
	if err != nil {
		return err
	}
	data, err := marshalEntry(e)
	if err != nil {
		return err
	}
	tmpRel, err := k.writeTempFile(name, data)
	if err != nil {
		return err
	}
	if err := publish(r, tmpRel, name+".json", name); err != nil {
		return err
	}
	// After publish, the entry is already visible under its final
	// name. A directory-sync failure from here on is a durability
	// problem, not a publication one — the file is on disk and Load
	// will find it; it may just not survive a power loss until the
	// next successful fsync of the directory. Mark the error so a
	// caller can tell the two states apart with errors.Is.
	if err := osSyncDir(r); err != nil {
		return fmt.Errorf("%w: keyring: sync dir: %w", ErrPublishedNotDurable, err)
	}
	return nil
}

// publish gives the fully written tempfile its final name without ever
// replacing an existing entry, then removes the temporary name, along with
// any that a killed Store of the same name left behind. Both
// names are relative to the keyring's directory handle. It uses a hard
// link rather than a rename because rename(2) silently replaces its
// target: with a check-then-rename, two concurrent Stores of the same
// name both pass the check and the second rename destroys the first
// entry. link(2) fails with EEXIST instead, atomically — including when
// the target name is already occupied by a symlink, which it leaves
// untouched — so the loser gets ErrExists and the winner's entry is
// unharmed. The keyring directory must therefore live on a filesystem
// that supports hard links.
func publish(r *os.Root, tmpRel, nameRel, name string) error {
	err := osLink(r, tmpRel, nameRel)
	_ = r.Remove(tmpRel)
	if err != nil && !nameTaken(r, nameRel, err) {
		return fmt.Errorf("keyring: publish: %w", err)
	}
	// The name is taken now, by this Store or an earlier one, so every
	// other tempfile for it is an orphan or belongs to a Store that can
	// only end in ErrExists. Removing them here, and not before the link,
	// is what keeps concurrent Stores of one name from sweeping away the
	// tempfile of the one that would have won.
	// The sweep is best-effort: a failure does not change whether the entry
	// was published, and the next Store or Delete of the name tries again.
	_ = removeTempFiles(r, name)
	if err != nil {
		return fmt.Errorf("%w: %q", ErrExists, name)
	}
	return nil
}

// nameTaken reports whether a failed link means that the entry name is in
// use. Besides the plain EEXIST, that is the case when the tempfile is gone
// because a concurrent Store of the same name won and swept it.
func nameTaken(r *os.Root, nameRel string, linkErr error) bool {
	if errors.Is(linkErr, fs.ErrExist) {
		return true
	}
	if !errors.Is(linkErr, fs.ErrNotExist) {
		return false
	}
	_, err := r.Lstat(nameRel)
	return err == nil
}

// removeTempFiles removes every tempfile written for name. Each holds the
// sealed wallet, or part of it, and may be a second hard link to the entry,
// so removing <name>.json alone would leave a copy that still opens. It tries
// all of them and returns the joined failures.
func removeTempFiles(r *os.Root, name string) error {
	entries, err := fs.ReadDir(r.FS(), ".")
	if err != nil {
		return err
	}
	var errs []error
	for _, ent := range entries {
		if !ent.IsDir() && isTempNameOf(ent.Name(), name) {
			errs = append(errs, removeIfPresent(r, ent.Name()))
		}
	}
	return errors.Join(errs...)
}

// removeIfPresent removes rel, treating an already missing file as success.
func removeIfPresent(r *os.Root, rel string) error {
	if err := r.Remove(rel); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// writeTempFile creates a temp file inside the keyring directory, writes
// data, fsyncs it to disk, closes it, and returns its relative name. On
// any failure it best-effort removes the file so the directory does not
// accumulate half-written tempfiles. The fsync is the first half of the
// two-step durability handshake writeEntry performs (file then
// directory). os.Root has no CreateTemp, so the name carries 8 random
// bytes (hex) for uniqueness, behind a leading dot so List ignores it.
func (k *File) writeTempFile(name string, data []byte) (string, error) {
	r, err := k.r()
	if err != nil {
		return "", err
	}
	tmpRel, err := tempName(name)
	if err != nil {
		return "", err
	}
	tmp, err := osCreateTempFile(r, tmpRel)
	if err != nil {
		return "", fmt.Errorf("keyring: create temp: %w", err)
	}
	if err := writeTempContents(tmp, data); err != nil {
		_ = r.Remove(tmpRel)
		return "", err
	}
	return tmpRel, nil
}

// tempName returns a hidden, randomly-suffixed relative name for a temp
// entry file. The leading dot keeps List from ever reporting it; the 8
// random bytes make it unique within the directory, which os.Root cannot
// do for us.
func tempName(name string) (string, error) {
	var b [tempSuffixBytes]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("keyring: temp name: %w", err)
	}
	return "." + name + "." + hex.EncodeToString(b[:]), nil
}

// tempSuffixBytes is the number of random bytes in a tempfile name.
const tempSuffixBytes = 8

// isTempNameOf reports whether base is a name tempName could have returned
// for name. Entry names cannot contain a dot, so a tempfile never matches
// another entry's name.
func isTempNameOf(base, name string) bool {
	suffix, ok := strings.CutPrefix(base, "."+name+".")
	if !ok || len(suffix) != hex.EncodedLen(tempSuffixBytes) {
		return false
	}
	raw, err := hex.DecodeString(suffix)
	// DecodeString also accepts uppercase, which tempName never writes.
	return err == nil && hex.EncodeToString(raw) == suffix
}

// writeTempContents writes data to tmp, fsyncs, and closes it. On a write
// or sync failure it closes the handle before returning the wrapped
// error; the caller removes the temp file either way.
func writeTempContents(tmp tempFile, data []byte) error {
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("keyring: write temp: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("keyring: sync temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("keyring: close temp: %w", err)
	}
	return nil
}

// syncDir fsyncs the keyring directory so a successful link into it
// becomes durable, through the directory handle itself. Errors are
// surfaced; the caller wraps them.
func syncDir(r *os.Root) error {
	d, err := r.Open(".")
	if err != nil {
		return err
	}
	defer d.Close() //nolint:errcheck // read-only directory handle.
	return d.Sync()
}

// Load reads the named entry, decrypts it with kek, and returns a
// reconstructed wallet plus the public Metadata. The reconstructed
// wallet is owned by the caller; call Destroy on it when done. The
// decrypted mnemonic and passphrase never leave this function.
//
// Load returns ErrNameMismatch when the file holds an entry stored under
// another name, and ErrFingerprintMismatch when the entry decrypts but
// this build derives a different wallet from it.
func (k *File) Load(name string, kek []byte) (*wallet.Wallet, Metadata, error) {
	w, md, err := k.loadInner(name, kek)
	k.appendAudit(auditOpLoad, name, err)
	return w, md, err
}

// loadInner is the implementation of Load; Load itself is a thin
// wrapper that audits the outcome.
func (k *File) loadInner(name string, kek []byte) (*wallet.Wallet, Metadata, error) {
	if err := validateName(name); err != nil {
		return nil, Metadata{}, err
	}
	e, err := k.readEntry(name)
	if err != nil {
		return nil, Metadata{}, err
	}
	if err := checkEntryCompat(e.Metadata); err != nil {
		return nil, Metadata{}, err
	}
	if e.Sealed.KDF.Memory > k.maxArgon2MemKiB {
		return nil, Metadata{}, fmt.Errorf("%w: entry asks for %d KiB, budget is %d KiB",
			ErrMemoryBudgetExceeded, e.Sealed.KDF.Memory, k.maxArgon2MemKiB)
	}
	w, err := unsealAndRestore(e, kek)
	if err != nil {
		return nil, Metadata{}, err
	}
	return w, e.Metadata, nil
}

// checkEntryCompat refuses an entry this build cannot safely open: one
// written in a newer on-disk format, or under a derivation revision this
// build does not implement. Both fields are public and AAD-bound, so the
// check runs before Argon2id and spares the caller that cost on a
// derivation mismatch. FormatVersion 0 is a legacy v0 entry (keys
// unchanged) and is accepted; an empty Derivation is likewise legacy.
func checkEntryCompat(md Metadata) error {
	if md.FormatVersion > FormatVersion {
		return fmt.Errorf("%w: format version %d is newer than this build (%d)",
			ErrCorrupt, md.FormatVersion, FormatVersion)
	}
	if md.Derivation != "" && md.Derivation != DerivationPQHDv010 {
		return fmt.Errorf("%w: entry %q was written by %s, this build derives %s",
			ErrDerivationMismatch, md.Name, md.Derivation, DerivationPQHDv010)
	}
	return nil
}

// unsealAndRestore decrypts the sealed payload and rebuilds the wallet.
// The AAD bound into the AEAD tag is the canonical form of the loaded
// Metadata, so any tampering with a visible field (name, scheme, coin
// type, account, index, fingerprint, created_at) fails the tag check
// and surfaces as ErrBadPassphrase. It is factored out of Load so Load
// stays within the complexity budget and so the payload wipe happens
// in one place.
func unsealAndRestore(e entryFile, kek []byte) (*wallet.Wallet, error) {
	aad, err := canonicalMetadata(e.Metadata)
	if err != nil {
		return nil, err
	}
	pt, err := open(e.Sealed, kek, aad)
	if err != nil {
		return nil, err
	}
	defer wipe.Bytes(pt)
	var payload sealedPayload
	if err := json.Unmarshal(pt, &payload); err != nil {
		// The JSON error is deliberately not wrapped: it describes
		// decrypted plaintext and may quote a fragment of it.
		return nil, fmt.Errorf("%w: payload", ErrCorrupt)
	}
	w, err := restoreWallet(payload.Mnemonic, payload.Passphrase, e.Metadata.Params())
	if err != nil {
		return nil, fmt.Errorf("keyring: restore %q: %w", e.Metadata.Name, err)
	}
	return matchFingerprint(w, e.Metadata)
}

// matchFingerprint returns w when it is the wallet md describes. Otherwise
// it destroys w and returns ErrFingerprintMismatch. Both fingerprints are
// public, so the comparison need not be constant-time.
func matchFingerprint(w *wallet.Wallet, md Metadata) (*wallet.Wallet, error) {
	got := w.Fingerprint()
	if got == md.Fingerprint {
		return w, nil
	}
	w.Destroy()
	if md.Derivation != "" {
		return nil, fmt.Errorf("%w: entry %q written by %s has %q, this build (%s) derives %q",
			ErrFingerprintMismatch, md.Name, md.Derivation, md.Fingerprint, DerivationPQHDv010, got)
	}
	return nil, fmt.Errorf("%w: entry %q has %q, this build derives %q",
		ErrFingerprintMismatch, md.Name, md.Fingerprint, got)
}

// Get returns the public Metadata of the named entry without decrypting
// the sealed payload. It returns ErrNotFound when no such entry exists,
// ErrCorrupt when the file cannot be parsed or is too large, and
// ErrNameMismatch when it holds an entry stored under another name. Get
// has no KEK, so it cannot authenticate the metadata it returns.
func (k *File) Get(name string) (Metadata, error) {
	if err := validateName(name); err != nil {
		return Metadata{}, err
	}
	e, err := k.readEntry(name)
	if err != nil {
		return Metadata{}, err
	}
	return e.Metadata, nil
}

// readEntry reads and parses one entry file by name, and refuses a file
// whose own metadata names a different entry. The error names only the
// requested entry: the stored name is unauthenticated file content.
func (k *File) readEntry(name string) (entryFile, error) {
	r, err := k.r()
	if err != nil {
		return entryFile{}, err
	}
	data, err := readCapped(r, name+".json")
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return entryFile{}, fmt.Errorf("%w: %q", ErrNotFound, name)
		}
		return entryFile{}, fmt.Errorf("keyring: read %q: %w", name, err)
	}
	e, err := unmarshalEntry(data)
	if err != nil {
		return entryFile{}, fmt.Errorf("keyring: read %q: %w", name, err)
	}
	if e.Metadata.Name != name {
		return entryFile{}, fmt.Errorf("%w: %q", ErrNameMismatch, name)
	}
	return e, nil
}

// refuseLeafSymlink refuses rel when it exists inside r as a symbolic link.
// os.Root follows an in-root symlink even when OpenFile is given O_NOFOLLOW:
// the Root does its own per-component resolution and only guarantees the
// result stays inside the root, so the explicit O_NOFOLLOW the open paths pass
// stops an out-of-root link but not one whose target is another file in the
// keyring directory. The leaf must therefore be checked directly. A missing
// leaf is not an error — callers that open with O_CREATE rely on that. There
// is a TOCTOU window between this Lstat and the open, but the keyring
// directory is owner-only (inspectDir), so anyone who could win the race could
// write the file directly instead.
func refuseLeafSymlink(r *os.Root, rel string) error {
	fi, err := r.Lstat(rel)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s is a symbolic link", ErrInsecureDir, rel)
	}
	return nil
}

// readCapped reads the entry file named rel inside the keyring directory,
// refusing more than maxEntryBytes with ErrCorrupt. It refuses a symlink at
// the leaf (refuseLeafSymlink, since os.Root would otherwise follow an in-root
// link) and limits the read itself rather than trusting a Stat, so a file that
// grows meanwhile is still bounded.
func readCapped(r *os.Root, rel string) ([]byte, error) {
	if err := refuseLeafSymlink(r, rel); err != nil {
		return nil, err
	}
	f, err := r.OpenFile(rel, os.O_RDONLY|openNoFollow, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close() //nolint:errcheck // read-only handle.
	data, err := io.ReadAll(io.LimitReader(f, maxEntryBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxEntryBytes {
		return nil, fmt.Errorf("%w: larger than %d bytes", ErrCorrupt, maxEntryBytes)
	}
	return data, nil
}

// List returns every entry's Metadata in deterministic alphabetical
// order by name. Non-entry files in the directory (temp files,
// dotfiles, non-.json files) are ignored. One bad file fails the whole
// call with an error that names the entry, so it is reported rather than
// silently left out: ErrCorrupt when
// it cannot be parsed, ErrNameMismatch when it holds an entry stored
// under another name.
func (k *File) List() ([]Metadata, error) {
	r, err := k.r()
	if err != nil {
		return nil, err
	}
	entries, err := fs.ReadDir(r.FS(), ".")
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("keyring: readdir: %w", err)
	}
	names := collectEntryNames(entries)
	sort.Strings(names)
	out := make([]Metadata, 0, len(names))
	for _, name := range names {
		e, err := k.readEntry(name)
		if err != nil {
			return nil, err
		}
		out = append(out, e.Metadata)
	}
	return out, nil
}

// collectEntryNames keeps only files that match the <name>.json pattern
// and whose name component is a valid entry name. The dot-prefix guard
// rejects our own tempfiles (CreateTemp pattern ".<name>.<rand>") so
// List never reports a half-written entry.
func collectEntryNames(entries []fs.DirEntry) []string {
	names := make([]string, 0, len(entries))
	for _, ent := range entries {
		if name, ok := entryNameFrom(ent); ok {
			names = append(names, name)
		}
	}
	return names
}

// entryNameFrom returns (name, true) when ent is an entry file and the
// name decodes cleanly; otherwise ("", false). It is the single place
// the keyring maps a directory entry to a logical name.
func entryNameFrom(ent fs.DirEntry) (string, bool) {
	if ent.IsDir() {
		return "", false
	}
	base := ent.Name()
	if base == "" || base[0] == '.' || filepath.Ext(base) != ".json" {
		return "", false
	}
	name := base[:len(base)-len(".json")]
	if validateName(name) != nil {
		return "", false
	}
	return name, true
}

// Delete removes the named entry together with any temporary file that a
// killed Store of the same name left behind, since such a file is another
// copy of the sealed wallet. The temporary files go first: if one cannot be
// removed, Delete fails and the entry stays visible, so the caller can retry.
// It returns ErrNotFound when no such entry exists, also when it removed a
// leftover temporary file. On a case-insensitive filesystem it returns
// ErrNameMismatch, and keeps the entry, when name differs from the entry's
// name only in case: the temporary files carry the entry's own spelling.
func (k *File) Delete(name string) error {
	err := k.deleteInner(name)
	k.appendAudit(auditOpDelete, name, err)
	return err
}

// deleteInner is the implementation of Delete; Delete itself is a thin
// wrapper that audits the outcome.
func (k *File) deleteInner(name string) error {
	if err := validateName(name); err != nil {
		return err
	}
	r, err := k.r()
	if err != nil {
		return err
	}
	if err := removeTempFiles(r, name); err != nil {
		return fmt.Errorf("keyring: delete %q: remove temporary files: %w", name, err)
	}
	return removeEntry(r, name)
}

// removeEntry removes the entry file of name, provided the directory holds
// it under exactly that spelling.
func removeEntry(r *os.Root, name string) error {
	if err := checkSpelling(r, name); err != nil {
		return err
	}
	if err := r.Remove(name + ".json"); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%w: %q", ErrNotFound, name)
		}
		return fmt.Errorf("keyring: delete %q: %w", name, err)
	}
	return nil
}

// checkSpelling returns ErrNameMismatch when name reaches an entry file that
// the directory lists under another spelling, as a case-insensitive
// filesystem allows. A missing entry is left for the caller to report.
func checkSpelling(r *os.Root, name string) error {
	base := name + ".json"
	if _, err := r.Lstat(base); err != nil {
		return nil //nolint:nilerr // the removal that follows reports it.
	}
	entries, err := fs.ReadDir(r.FS(), ".")
	if err != nil {
		return fmt.Errorf("keyring: delete %q: %w", name, err)
	}
	for _, ent := range entries {
		if ent.Name() == base {
			return nil
		}
	}
	return fmt.Errorf("%w: %q", ErrNameMismatch, name)
}

// pathOf returns the entry file path for a name. Callers must have
// validated the name; pathOf does not revalidate.
func (k *File) pathOf(name string) string {
	return filepath.Join(k.Dir, name+".json")
}
