package keyring

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/Pantani/chainpq/derivation"
)

// Version is the entry-file format version this build writes. Bump it
// whenever the on-disk layout or cryptographic recipe changes;
// unmarshalEntry refuses every version outside versionMin..Version.
const Version = 2

// versionMin is the lowest entry-file version this build still reads.
// v1 (PBKDF2-HMAC-SHA512 + AES-256-GCM) remains readable so entries
// sealed before the v2 migration keep decrypting; Store never writes a
// v1 entry. Upgrade in-place with File.Rekey or `chainpq keyring
// upgrade NAME`.
const versionMin = 1

// Metadata is the public, non-secret description of a stored wallet. The
// fingerprint identifies the derived wallet without revealing the key, so
// Metadata is safe to print, log, or marshal to JSON. Rendering a
// Metadata value never touches the ciphertext or the KEK.
type Metadata struct {
	Name        string
	Scheme      derivation.Scheme
	CoinType    uint32
	Account     uint32
	Index       uint32
	Fingerprint string
	CreatedAt   time.Time
}

// Params rebuilds the derivation.Params this Metadata was stored under.
// It is the public inverse of Store: given a Metadata value, callers can
// re-derive the wallet after decrypting the sealed mnemonic and
// passphrase.
func (m Metadata) Params() derivation.Params {
	return derivation.Params{
		CoinType: m.CoinType,
		Scheme:   m.Scheme,
		Account:  m.Account,
		Index:    m.Index,
	}
}

// metadataWire is the JSON shape of Metadata on disk. Scheme is written as
// its human-readable name ("ML-DSA-65") so the file is legible without
// the derivation package open; MarshalJSON / UnmarshalJSON on Metadata
// translate between the two.
type metadataWire struct {
	Name        string    `json:"name"`
	Scheme      string    `json:"scheme"`
	CoinType    uint32    `json:"coin_type"`
	Account     uint32    `json:"account"`
	Index       uint32    `json:"index"`
	Fingerprint string    `json:"fingerprint"`
	CreatedAt   time.Time `json:"created_at"`
}

// MarshalJSON writes Metadata with the scheme as a readable name string.
func (m Metadata) MarshalJSON() ([]byte, error) {
	return json.Marshal(metadataWire{
		Name:        m.Name,
		Scheme:      m.Scheme.String(),
		CoinType:    m.CoinType,
		Account:     m.Account,
		Index:       m.Index,
		Fingerprint: m.Fingerprint,
		CreatedAt:   m.CreatedAt,
	})
}

// UnmarshalJSON reads the wire form and re-parses the scheme name back
// into a derivation.Scheme. An unknown name returns ErrCorrupt so the
// loader rejects entries this build cannot derive.
func (m *Metadata) UnmarshalJSON(data []byte) error {
	var w metadataWire
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}
	sch, err := schemeFromString(w.Scheme)
	if err != nil {
		return err
	}
	*m = Metadata{
		Name:        w.Name,
		Scheme:      sch,
		CoinType:    w.CoinType,
		Account:     w.Account,
		Index:       w.Index,
		Fingerprint: w.Fingerprint,
		CreatedAt:   w.CreatedAt,
	}
	return nil
}

// schemeFromString parses the metadata wire form of Scheme back to its
// typed value. It accepts only the names scheme.String emits; anything
// else is ErrCorrupt.
func schemeFromString(name string) (derivation.Scheme, error) {
	switch name {
	case derivation.MLDSA44.String():
		return derivation.MLDSA44, nil
	case derivation.MLDSA65.String():
		return derivation.MLDSA65, nil
	case derivation.MLDSA87.String():
		return derivation.MLDSA87, nil
	}
	return 0, fmt.Errorf("%w: unknown scheme %q", ErrCorrupt, name)
}

// entryFile is the on-disk JSON shape of a single keyring entry. It
// combines the non-secret Metadata with the sealed ciphertext; nothing
// secret appears outside the sealed blob.
type entryFile struct {
	Version  int        `json:"version"`
	Metadata Metadata   `json:"metadata"`
	Sealed   sealedBlob `json:"sealed"`
}

// sealedPayload is the JSON plaintext inside the AEAD ciphertext: the
// mnemonic and the optional BIP-39 passphrase. It never reaches disk in
// the clear and never leaves open() without being wiped by the caller.
type sealedPayload struct {
	Mnemonic   string `json:"mnemonic"`
	Passphrase string `json:"passphrase"`
}

// marshalEntry renders an entryFile. json.MarshalIndent keeps the file
// diffable by eye and small enough to inspect without tools.
func marshalEntry(e entryFile) ([]byte, error) {
	out, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("keyring: marshal entry: %w", err)
	}
	return append(out, '\n'), nil
}

// unmarshalEntry parses an entry file and enforces the version gate. It
// accepts any version in [versionMin, Version] so a read path can
// decrypt both v1 (phase-1 PBKDF2+AES-GCM) and v2 (phase-2
// Argon2id+XChaCha20) entries; Store only ever writes a Version entry.
// Any parse failure or an out-of-range version wraps ErrCorrupt so
// callers can distinguish a malformed file from a missing one with
// errors.Is.
func unmarshalEntry(data []byte) (entryFile, error) {
	var e entryFile
	if err := json.Unmarshal(data, &e); err != nil {
		return entryFile{}, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	if e.Version < versionMin || e.Version > Version {
		return entryFile{}, fmt.Errorf("%w: version %d (want %d..%d)", ErrCorrupt, e.Version, versionMin, Version)
	}
	return e, nil
}
