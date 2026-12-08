package keyring

import (
	"encoding/json"
	"errors"
	"fmt"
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
	osRename = os.Rename
)

// File is an on-disk keyring whose entries live under Dir. Each entry is
// a standalone <name>.json file created at mode 0600 in a directory
// created at mode 0700. A File carries no state beyond its root; it is
// safe to use concurrently from a single process when operations target
// different names, and a read never mutates the file.
type File struct {
	Dir string
}

// Open prepares a File rooted at dir, creating the directory at mode
// 0700 if it does not already exist. It is a no-op when dir already
// exists at a suitable mode. It does not open any entry file.
func Open(dir string) (*File, error) {
	if dir == "" {
		return nil, fmt.Errorf("keyring: empty directory path")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("keyring: mkdir %s: %w", dir, err)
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
// On failure no file is left behind: the temporary file is removed and
// the keyring directory is unchanged. Neither kek, mnemonic nor bip39Pass
// is embedded in any error.
func (k *File) Store(name string, params derivation.Params, mnemonic, bip39Pass string, kek []byte) (Metadata, error) {
	if err := validateName(name); err != nil {
		return Metadata{}, err
	}
	md, err := k.deriveMetadata(name, params, mnemonic, bip39Pass)
	if err != nil {
		return Metadata{}, err
	}
	blob, err := sealPayload(mnemonic, bip39Pass, kek)
	if err != nil {
		return Metadata{}, err
	}
	if err := k.writeEntry(name, entryFile{Version: Version, Metadata: md, Sealed: blob}); err != nil {
		return Metadata{}, err
	}
	return md, nil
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

// sealPayload marshals the secret pair into JSON and encrypts it. The
// plaintext buffer is wiped before return so the JSON representation of
// the mnemonic does not outlive this function.
func sealPayload(mnemonic, bip39Pass string, kek []byte) (sealedBlob, error) {
	pt, err := json.Marshal(sealedPayload{Mnemonic: mnemonic, Passphrase: bip39Pass})
	if err != nil {
		return sealedBlob{}, fmt.Errorf("keyring: marshal payload: %w", err)
	}
	defer wipe.Bytes(pt)
	return seal(pt, kek)
}

// writeEntry writes the entry file atomically with mode 0600, refusing
// to overwrite an existing entry. The sequence is tempfile + write +
// rename; CreateTemp already creates the file at mode 0600 on Unix, so
// no explicit chmod is needed. On any failure the tempfile is removed
// so the directory is left clean.
func (k *File) writeEntry(name string, e entryFile) error {
	data, err := marshalEntry(e)
	if err != nil {
		return err
	}
	path := k.pathOf(name)
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%w: %q", ErrExists, name)
	}
	tmpName, err := writeTempFile(k.Dir, name, data)
	if err != nil {
		return err
	}
	if err := osRename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("keyring: rename: %w", err)
	}
	return nil
}

// writeTempFile creates a temp file in dir, writes data, closes it,
// and returns its path. On any failure it best-effort removes the
// file so the directory does not accumulate half-written tempfiles.
func writeTempFile(dir, name string, data []byte) (string, error) {
	tmp, err := os.CreateTemp(dir, "."+name+".*")
	if err != nil {
		return "", fmt.Errorf("keyring: create temp: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return "", fmt.Errorf("keyring: write temp: %w", err)
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return "", fmt.Errorf("keyring: close temp: %w", err)
	}
	return tmp.Name(), nil
}

// Load reads the named entry, decrypts it with kek, and returns a
// reconstructed wallet plus the public Metadata. The reconstructed
// wallet is owned by the caller; call Destroy on it when done. The
// decrypted mnemonic and passphrase never leave this function.
func (k *File) Load(name string, kek []byte) (*wallet.Wallet, Metadata, error) {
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
// It is factored out of Load so Load stays within the complexity budget
// and so the payload wipe happens in one place.
func unsealAndRestore(e entryFile, kek []byte) (*wallet.Wallet, error) {
	pt, err := open(e.Sealed, kek)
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

// pathOf returns the entry file path for a name. Callers must have
// validated the name; pathOf does not revalidate.
func (k *File) pathOf(name string) string {
	return filepath.Join(k.Dir, name+".json")
}
