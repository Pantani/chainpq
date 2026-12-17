package keyring

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/Pantani/chainpq/derivation"
)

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

	// FormatVersion is the on-disk entry format. New entries carry
	// FormatVersion (1); an entry written before versioning was added
	// has 0 and is treated as legacy v0. It is read from disk and bound
	// into the AEAD, so a tampered value fails the tag check.
	FormatVersion uint32

	// Derivation identifies the key-derivation revision that produced
	// the entry (DerivationPQHDv010 for new entries; "" on a legacy v0
	// entry). Because keys change across PQHD draft revisions, Load
	// refuses an entry whose Derivation this build does not implement,
	// before spending Argon2id. It is public and AAD-bound.
	Derivation string
}

// Entry-format constants. FormatVersion is the on-disk format this build
// writes and is the newest it will open. DerivationPQHDv010 names the
// pinned PQHD v0.1.0 draft derivation (see docs/DERIVATION.md); it moves
// as a unit with the pin, so an entry written under a different revision
// is refused rather than opened with the wrong key.
const (
	FormatVersion      uint32 = 1
	DerivationPQHDv010        = "pqhd-v0.1.0"
)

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

	// The versioning fields come last and are omitempty, so a legacy v0
	// Metadata (both zero) marshals to the exact byte string earlier
	// builds produced. That keeps the AAD — json.Marshal(Metadata) —
	// identical, so entries sealed before versioning still open.
	FormatVersion uint32 `json:"format_version,omitempty"`
	Derivation    string `json:"derivation,omitempty"`
}

// MarshalJSON writes Metadata with the scheme as a readable name string.
func (m Metadata) MarshalJSON() ([]byte, error) {
	return json.Marshal(metadataWire{
		Name:          m.Name,
		Scheme:        m.Scheme.String(),
		CoinType:      m.CoinType,
		Account:       m.Account,
		Index:         m.Index,
		Fingerprint:   m.Fingerprint,
		CreatedAt:     m.CreatedAt,
		FormatVersion: m.FormatVersion,
		Derivation:    m.Derivation,
	})
}

// UnmarshalJSON reads the wire form and re-parses the scheme name back
// into a derivation.Scheme. An unknown name returns ErrCorrupt so the
// loader rejects entries this build cannot derive.
func (m *Metadata) UnmarshalJSON(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var w metadataWire
	if err := dec.Decode(&w); err != nil {
		return fmt.Errorf("%w: metadata: %w", ErrCorrupt, err)
	}
	sch, err := schemeFromString(w.Scheme)
	if err != nil {
		return err
	}
	*m = Metadata{
		Name:          w.Name,
		Scheme:        sch,
		CoinType:      w.CoinType,
		Account:       w.Account,
		Index:         w.Index,
		Fingerprint:   w.Fingerprint,
		CreatedAt:     w.CreatedAt,
		FormatVersion: w.FormatVersion,
		Derivation:    w.Derivation,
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
// combines the non-secret Metadata — which carries the format_version and
// derivation identifier — with the sealed ciphertext; nothing secret
// appears outside the sealed blob.
type entryFile struct {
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
// diffable by eye and small enough to inspect without tools. It refuses
// an entry larger than maxEntryBytes, which only an extremely long BIP-39
// passphrase can produce, so Store never writes a file Load would reject.
func marshalEntry(e entryFile) ([]byte, error) {
	out, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("keyring: marshal entry: %w", err)
	}
	if len(out) >= maxEntryBytes {
		return nil, fmt.Errorf("keyring: entry exceeds %d bytes; shorten the BIP-39 passphrase", maxEntryBytes)
	}
	return append(out, '\n'), nil
}

// unmarshalEntry parses an entry file. It rejects an unknown top-level
// field and any trailing JSON value, so a planted file cannot smuggle an
// ignored key (for example a future "version" today's build would silently
// drop) past the loader. A parse failure wraps ErrCorrupt so callers can
// distinguish a malformed file from a missing one with errors.Is.
func unmarshalEntry(data []byte) (entryFile, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var e entryFile
	if err := dec.Decode(&e); err != nil {
		return entryFile{}, fmt.Errorf("%w: %w", ErrCorrupt, err)
	}
	// Reject trailing bytes: a second decode must hit EOF, not another
	// value or garbage.
	var rest json.RawMessage
	if err := dec.Decode(&rest); !errors.Is(err, io.EOF) {
		return entryFile{}, fmt.Errorf("%w: trailing data after entry", ErrCorrupt)
	}
	return e, nil
}
