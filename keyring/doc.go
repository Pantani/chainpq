// Package keyring is an on-disk, password-encrypted store for chainpq wallet
// backups. Each entry seals the 24-word BIP-39 mnemonic and the optional
// BIP-39 passphrase under a user-chosen key-encryption key (KEK); loading
// an entry decrypts those secrets and returns a reconstructed
// *wallet.Wallet along with the public metadata (scheme, derivation path,
// fingerprint, created_at).
//
// # Threat model
//
// The KEK is the whole story: anyone who knows it and can read the keyring
// directory recovers every wallet in it. Entries live at
// $XDG_DATA_HOME/chainpq/keyring/ on Linux (fallback
// $HOME/.local/share/chainpq/keyring/) and $HOME/Library/Application
// Support/chainpq/keyring/ on macOS, each file at mode 0600 in a 0700
// directory. Filesystem ACLs are the only barrier between other local users
// and the ciphertext. Store and Load write no KEK material to disk; they
// derive a DEK from the supplied kek slice, wipe the DEK before returning,
// and do not themselves modify the caller's kek buffer. The caller owns
// that buffer and must wipe it when done — chainpq/internal/wipe.Bytes is
// one option. The CLI handles this for its own flows; direct callers that
// reuse the same buffer (benchmarks, test loops) rely on the library not
// touching it. The AEAD binds the visible Metadata as additional data, so
// tampering with any public field on disk (name, scheme, coin type,
// account, index, fingerprint, created_at, format_version, derivation)
// fails the tag check rather than decrypting the sealed mnemonic under a
// swapped derivation path. Reads also refuse a file stored under a
// different name, and Load refuses a wallet whose fingerprint is not the
// stored one.
//
// Each entry records its on-disk format version (FormatVersion) and the
// derivation revision that produced it (DerivationPQHDv010). Load refuses
// an entry written in a newer format, and refuses one whose derivation
// this build does not implement with ErrDerivationMismatch, before
// Argon2id runs. Entries written before versioning carry neither field
// and open as legacy format 0; because both are omitempty their AAD is
// unchanged. The loader also rejects an unknown or trailing JSON field.
//
// After the directory is validated (it must be a real, owner-only
// directory, not a symlink), every read, write, link, and remove runs
// through an os.Root handle on it with O_NOFOLLOW, so a symlink planted
// inside the directory cannot redirect an operation outside it. This
// guards the directory's contents, not its parents, which must be
// owner-controlled. A File holds that handle; call Close when done (the
// CLI does so with defer). An operation on an unopened or closed File
// fails with ErrNotOpen rather than a path-based syscall.
//
// # Cryptographic recipe
//
// Each entry carries its own 16-byte random salt and 24-byte random
// XChaCha20-Poly1305 nonce, drawn from crypto/rand. The KEK is stretched
// with Argon2id (OWASP 2023 defaults: time=3, memory=64 MiB,
// parallelism=4, bounded at load time so a tampered file cannot force
// unbounded derivation) to a 32-byte data-encryption key (DEK); the DEK
// then encrypts a JSON object {"mnemonic":..., "passphrase":...} with
// XChaCha20-Poly1305, with the canonical JSON of the entry's public
// Metadata bound as AEAD additional data. Salt, nonce and ciphertext are
// stored verbatim next to the non-secret metadata. No primitive is
// hand-rolled: Argon2id comes from golang.org/x/crypto/argon2,
// XChaCha20-Poly1305 from golang.org/x/crypto/chacha20poly1305, and
// entropy from crypto/rand.
//
// # Audit log
//
// Every Store, Load, and Delete appends one JSON line to
// <keyring-dir>/audit.log at mode 0600, append-only (O_NOFOLLOW),
// fsynced per line, serialized through a non-blocking flock with a
// bounded (~1s) retry — a write that cannot take the lock is dropped
// rather than hanging an operation that already succeeded. Fields are
// coarse — timestamp, op, name, sentinel error class — and never contain
// the KEK, mnemonic, passphrase, salt, nonce, ciphertext, or derived key.
// Disable per-File with keyring.OpenWithOptions(dir, Options{NoAudit: true}).
//
// # Experimental
//
// chainpq is EXPERIMENTAL (PQHD v0.1.0 draft, unaudited). The keyring stores
// keys produced by that derivation and inherits the same caveat: do not use
// it to protect real funds.
package keyring
