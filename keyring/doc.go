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
// and the ciphertext. The KEK never reaches disk and is wiped best-effort
// by every call that touches it.
//
// # Cryptographic recipe
//
// Each entry carries its own 32-byte random salt and 12-byte random AES-GCM
// nonce, drawn from crypto/rand. The KEK is stretched with PBKDF2-HMAC-SHA512
// (600,000 iterations) to a 32-byte data-encryption key (DEK); the DEK then
// encrypts a JSON object {"mnemonic":..., "passphrase":...} with
// AES-256-GCM. Salt, nonce and ciphertext are stored verbatim next to the
// non-secret metadata. No primitive is hand-rolled — every byte comes from
// crypto/rand, crypto/aes, crypto/cipher, crypto/pbkdf2, crypto/sha512 and
// encoding/json.
//
// # Experimental
//
// chainpq is EXPERIMENTAL (PQHD v0.1.0 draft, unaudited). The keyring stores
// keys produced by that derivation and inherits the same caveat: do not use
// it to protect real funds.
package keyring
