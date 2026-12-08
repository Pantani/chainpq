package keyring

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/internal/wipe"
	"github.com/Pantani/chainpq/wallet"
)

// Seams over the OS calls whose failure modes are otherwise
// unreachable in CI. Production code binds the real functions; tests
// rebind them to exercise the wrapped-error paths.
var (
	osRename         = os.Rename
	osSyncDir        = syncDir
	osCreateTempFile = func(dir, pattern string) (tempFile, error) {
		return os.CreateTemp(dir, pattern)
	}
)

// tempFile is the subset of *os.File writeTempFile needs. The
// osCreateTempFile seam lets tests inject a fake whose Write, Sync, or
// Close returns a forced error so the three cleanup branches have
// direct coverage without a filesystem disaster.
type tempFile interface {
	io.Writer
	Name() string
	Sync() error
	Close() error
}

// File is an on-disk keyring whose entries live under Dir. Each entry is
// a standalone <name>.json file created at mode 0600 in a directory
// created at mode 0700. A File carries one bit of configuration beyond
// its root — whether the audit log is enabled — and is otherwise safe to
// use concurrently from a single process when operations target
// different names. A read never mutates the entry file.
type File struct {
	Dir string

	// audit says whether Store, Load, Delete, and Rekey append a line
	// to <Dir>/audit.log. Set by Options.NoAudit in OpenWithOptions;
	// defaults to true in Open.
	audit bool
}

// Options configures a File at Open time. The zero value enables every
// default: the audit log is written to <Dir>/audit.log alongside every
// Store, Load, Delete, and Rekey.
type Options struct {
	// NoAudit disables the audit log for this File. A disabled audit
	// writes nothing; existing audit.log content, if any, is left in
	// place.
	NoAudit bool
}

// Open prepares a File rooted at dir with audit logging enabled,
// creating the directory at mode 0700 if it does not already exist. It
// is a shorthand for OpenWithOptions(dir, Options{}).
func Open(dir string) (*File, error) {
	return OpenWithOptions(dir, Options{})
}

// OpenWithOptions prepares a File rooted at dir, creating the
// directory at mode 0700 if it does not already exist. OpenWithOptions
// always finishes by Stat-ing dir and tightening it if its mode leaks
// any group/other bits so the on-disk invariant the docs promise — a
// 0700 directory containing 0600 entry files — holds whether the
// directory was pre-existing, is freshly created, or materialised
// through a TOCTOU race between OpenWithOptions's own Stat and its own
// MkdirAll. A non-directory at dir is rejected with a clear error.
func OpenWithOptions(dir string, opts Options) (*File, error) {
	if dir == "" {
		return nil, fmt.Errorf("keyring: empty directory path")
	}
	if err := ensureDir(dir); err != nil {
		return nil, err
	}
	f, err := tightenDir(dir)
	if err != nil {
		return nil, err
	}
	f.audit = !opts.NoAudit
	return f, nil
}

// ensureDir creates dir (and parents) at mode 0700 when nothing is
// there. A pre-existing non-directory is caught here with a clear
// error so Open does not attempt to tighten a regular file.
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

// tightenDir re-stats dir after ensureDir and chmods it back to 0700
// when any group/other bit is set. The re-stat is deliberate: another
// process could have created dir with a permissive mode between
// ensureDir's Stat and its MkdirAll, and os.MkdirAll accepts an
// already-present directory without changing its mode. Enforcing
// 0700 here closes that window.
func tightenDir(dir string) (*File, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("keyring: stat %s: %w", dir, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("keyring: %s is not a directory", dir)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		if err := os.Chmod(dir, perm&^fs.FileMode(0o077)); err != nil {
			return nil, fmt.Errorf("keyring: tighten %s to 0700: %w", dir, err)
		}
	}
	return &File{Dir: dir}, nil
}

// Store seals mnemonic and bip39Pass under kek, derives the resulting
// wallet to compute its public fingerprint, and writes a new entry file
// for name.
//
// It returns ErrNameInvalid when name is unsafe, ErrExists when name is
// already taken, and a wrapped derivation/wallet error when the inputs
// do not produce a valid wallet (bad mnemonic, scheme unsupported by
// this build). On success it returns the Metadata written.
//
// Failure modes. Before the atomic rename, no file is left behind: the
// temporary file is removed and the keyring directory is unchanged.
// After the rename, the entry is visible on disk but may not yet be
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
	if err := validateName(name); err != nil {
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
	if err := k.writeEntry(name, entryFile{Version: Version, Metadata: md, Sealed: blob}, false); err != nil {
		return Metadata{}, err
	}
	return md, nil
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
		Name:        name,
		Scheme:      params.Scheme,
		CoinType:    params.CoinType,
		Account:     params.Account,
		Index:       params.Index,
		Fingerprint: w.Fingerprint(),
		CreatedAt:   time.Now().UTC().Truncate(time.Second),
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

// writeEntry writes the entry file atomically with mode 0600. The
// sequence is tempfile + write + fsync + rename + dir fsync; CreateTemp
// already creates the file at mode 0600 on Unix, so no explicit chmod
// is needed. The two fsyncs matter on Linux: the file contents and the
// directory entry are durable storage only after they have both been
// synced to disk, and a power loss between rename and fsync-dir can
// otherwise leave the backup missing or incomplete. On any failure the
// tempfile is best-effort removed so the directory is left clean. When
// overwrite is false (the Store path), an existing entry under the
// same name is rejected with ErrExists; when overwrite is true (the
// Rekey path), the rename atomically replaces the old file.
func (k *File) writeEntry(name string, e entryFile, overwrite bool) error {
	data, err := marshalEntry(e)
	if err != nil {
		return err
	}
	path := k.pathOf(name)
	if err := k.guardOverwrite(name, path, overwrite); err != nil {
		return err
	}
	tmpName, err := writeTempFile(k.Dir, name, data)
	if err != nil {
		return err
	}
	if err := osRename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("keyring: rename: %w", err)
	}
	// After the rename, the entry is already visible under its final
	// name. A directory-sync failure from here on is a durability
	// problem, not a publication one — the file is on disk and Load
	// will find it; it may just not survive a power loss until the
	// next successful fsync of the directory. Mark the error so a
	// caller can tell the two states apart with errors.Is.
	if err := osSyncDir(k.Dir); err != nil {
		return fmt.Errorf("%w: keyring: sync dir: %w", ErrPublishedNotDurable, err)
	}
	return nil
}

// guardOverwrite refuses the Store path's silent overwrite: when
// overwrite is false and an entry already exists under name, it
// returns ErrExists; when overwrite is true (the Rekey path), it
// returns nil whether or not the file is there. Factored out of
// writeEntry so that function stays at the ≤6 cyclomatic budget.
func (k *File) guardOverwrite(name, path string, overwrite bool) error {
	if overwrite {
		return nil
	}
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%w: %q", ErrExists, name)
	}
	return nil
}

// writeTempFile creates a temp file in dir, writes data, fsyncs it to
// disk, closes it, and returns its path. On any failure it best-effort
// removes the file so the directory does not accumulate half-written
// tempfiles. The fsync is the first half of the two-step durability
// handshake writeEntry performs (file then directory).
func writeTempFile(dir, name string, data []byte) (string, error) {
	tmp, err := osCreateTempFile(dir, "."+name+".*")
	if err != nil {
		return "", fmt.Errorf("keyring: create temp: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return "", fmt.Errorf("keyring: write temp: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return "", fmt.Errorf("keyring: sync temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return "", fmt.Errorf("keyring: close temp: %w", err)
	}
	return tmp.Name(), nil
}

// syncDir fsyncs dir so a successful rename into it becomes durable.
// Opening a directory for reading is legal on every supported Unix.
// Errors are surfaced; the caller wraps them.
func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // dir is the keyring's own root, validated at Open.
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
	w, err := unsealAndRestore(e, kek)
	if err != nil {
		return nil, Metadata{}, err
	}
	return w, e.Metadata, nil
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
		return nil, fmt.Errorf("%w: payload: %w", ErrCorrupt, err)
	}
	w, err := wallet.Restore(payload.Mnemonic, payload.Passphrase, e.Metadata.Params())
	if err != nil {
		return nil, fmt.Errorf("keyring: restore %q: %w", e.Metadata.Name, err)
	}
	return w, nil
}

// Get returns the public Metadata of the named entry without decrypting
// the sealed payload. It returns ErrNotFound when no such entry exists
// and ErrCorrupt when the file cannot be parsed.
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

// readEntry reads and parses one entry file by name.
func (k *File) readEntry(name string) (entryFile, error) {
	data, err := os.ReadFile(k.pathOf(name))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return entryFile{}, fmt.Errorf("%w: %q", ErrNotFound, name)
		}
		return entryFile{}, fmt.Errorf("keyring: read %q: %w", name, err)
	}
	return unmarshalEntry(data)
}

// List returns every entry's Metadata in deterministic alphabetical
// order by name. Non-entry files in the directory (temp files,
// dotfiles, non-.json files) are ignored. A corrupt entry file returns
// ErrCorrupt wrapping the file name, so one bad file is reported
// instead of silently hiding the rest.
func (k *File) List() ([]Metadata, error) {
	entries, err := os.ReadDir(k.Dir)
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

// Delete removes the named entry. It returns ErrNotFound when no such
// entry exists; a successful Delete removes the file in one syscall.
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
	if err := os.Remove(k.pathOf(name)); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%w: %q", ErrNotFound, name)
		}
		return fmt.Errorf("keyring: delete %q: %w", name, err)
	}
	return nil
}

// Rekey decrypts the named entry with kekOld, re-seals it with kekNew
// under the current (v2) cryptographic recipe, and atomically replaces
// the entry file. It is the one path in the public API that overwrites
// an existing entry; Store always refuses to. The Metadata never
// changes (same name, same derivation parameters, same fingerprint,
// same CreatedAt), so links from other systems keyed on the
// fingerprint continue to resolve. Rekey is the migration path for
// entries sealed by phase-1 chainpq (PBKDF2-HMAC-SHA512 + AES-256-GCM,
// Version 1): calling Rekey with kekOld == kekNew re-seals the stored
// plaintext under Argon2id + XChaCha20-Poly1305 without changing the
// passphrase.
//
// On success it returns the (unchanged) Metadata. On a wrong kekOld it
// returns ErrBadPassphrase; on a missing entry, ErrNotFound; on a
// corrupt file, ErrCorrupt; on an invalid name, ErrNameInvalid. The
// audit log records the attempt (rekey) with the resulting error class.
func (k *File) Rekey(name string, kekOld, kekNew []byte) (Metadata, error) {
	md, err := k.rekeyInner(name, kekOld, kekNew)
	k.appendAudit(auditOpRekey, name, err)
	return md, err
}

// rekeyInner is the implementation of Rekey; Rekey itself is a thin
// wrapper that audits the outcome.
func (k *File) rekeyInner(name string, kekOld, kekNew []byte) (Metadata, error) {
	if err := validateName(name); err != nil {
		return Metadata{}, err
	}
	e, err := k.readEntry(name)
	if err != nil {
		return Metadata{}, err
	}
	blob, err := reseal(e, kekOld, kekNew)
	if err != nil {
		return Metadata{}, err
	}
	if err := k.writeEntry(name, entryFile{Version: Version, Metadata: e.Metadata, Sealed: blob}, true); err != nil {
		return Metadata{}, err
	}
	return e.Metadata, nil
}

// reseal decrypts an existing entry's sealed payload with kekOld and
// re-seals it under kekNew, with the same canonical metadata AAD, so
// the resulting blob is tied to the same visible Metadata and the same
// derivation parameters. The decrypted plaintext is wiped on return;
// no secret material outlives this function. Factored out of
// rekeyInner so that function stays at the ≤6 cyclomatic budget.
func reseal(e entryFile, kekOld, kekNew []byte) (sealedBlob, error) {
	aad, err := canonicalMetadata(e.Metadata)
	if err != nil {
		return sealedBlob{}, err
	}
	pt, err := open(e.Sealed, kekOld, aad)
	if err != nil {
		return sealedBlob{}, err
	}
	defer wipe.Bytes(pt)
	return seal(pt, kekNew, aad)
}

// pathOf returns the entry file path for a name. Callers must have
// validated the name; pathOf does not revalidate.
func (k *File) pathOf(name string) string {
	return filepath.Join(k.Dir, name+".json")
}
