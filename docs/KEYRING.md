# chainpq Keyring (`keyring`)

A password-encrypted, on-disk store for chainpq wallet backups. It is a
peer of the stateless `chainpq keys` flow: `keys` keeps nothing on disk,
`keyring` keeps exactly what you ask it to — the 24-word BIP-39 mnemonic
and the optional BIP-39 passphrase — sealed under a user-chosen
key-encryption key (KEK).

> **Status: EXPERIMENTAL.** PQHD v0.1.0 is a draft, the implementation
> is unaudited, and keys produced here must not protect real funds. See
> [`SECURITY.md`](SECURITY.md).

## Where entries live

| OS         | Default directory                                              |
| ---------- | -------------------------------------------------------------- |
| Linux/BSD  | `$XDG_DATA_HOME/chainpq/keyring/` (fallback `~/.local/share/chainpq/keyring/`) |
| macOS      | `~/Library/Application Support/chainpq/keyring/`               |

Each entry is a standalone `<name>.json` file at mode `0600` inside a
`0700` directory. Override the location with `--keyring-dir DIR` on any
subcommand; the directory is created on demand.

## Threat model

- The KEK is the whole story. Anyone who knows it and can read the
  keyring directory recovers every wallet inside. Filesystem ACLs are
  the only barrier between other local users and the ciphertext.
- The KEK **never reaches disk**. It is read from stdin or from a named
  environment variable, consumed in-place, and wiped best-effort after
  use. It is **never** accepted as a command-line argument.
- The stored plaintext (mnemonic + BIP-39 passphrase) never touches
  disk in the clear. It lives transiently in memory during Store/Load
  and is wiped best-effort when done.
- `chainpq` is **not** a hardware wallet: a keylogger, a swap file, or
  a core dump on a host compromised at this very moment can read the
  secrets the keyring touches. Treat the keyring as "a convenience
  over `keys`", not as an air-gapped vault.

## Cryptographic recipe

Each entry carries its own random salt and AES-GCM nonce drawn from
`crypto/rand`:

```
dek   := PBKDF2-HMAC-SHA512(password = KEK, salt = 32B, iters = 600_000, dkLen = 32)
ct    := AES-256-GCM(key = dek, nonce = 12B).Seal({"mnemonic": ..., "passphrase": ...})
entry := {version: 1, metadata: {...}, sealed: {kdf: ..., aead: {nonce, ciphertext}}}
```

- `600_000` PBKDF2 iterations exceed the OWASP 2023 SHA-512
  recommendation (`210_000`) and keep the per-unlock cost around one
  second on current hardware.
- No primitive is hand-rolled. Every byte comes from `crypto/rand`,
  `crypto/aes`, `crypto/cipher`, `crypto/pbkdf2`, `crypto/sha512`, and
  `encoding/json`.
- A wrong KEK and a tampered ciphertext are indistinguishable at the
  API boundary (both return `ErrBadPassphrase`): AES-GCM's tag check
  cannot tell the two apart, and surfacing either would leak a signal
  to an attacker.

## Entry name rules

Names are `[A-Za-z0-9_-]{1,64}`. The restriction is the only guard
against path traversal and strange filenames; it is deliberately
narrow.

## CLI reference

All subcommands live under `chainpq keyring`. Flags may be passed
before or after the entry `NAME`; secrets are never accepted as flags.

### `chainpq keyring add NAME`

Seal an existing mnemonic into a new entry.

```bash
printf '%s\n%s\n' "$KEK" "$MNEMONIC" | chainpq keyring add primary
```

- `--mnemonic-file FILE` — read the mnemonic from `FILE` instead of
  stdin. Default or `-` means stdin.
- `--kek-env VAR` — read the keyring passphrase from the named
  environment variable instead of stdin.
- `--passphrase-env VAR` — BIP-39 passphrase source (optional). Its
  value is stored inside the AEAD alongside the mnemonic, so later
  `sign` calls do not need it again.
- Common derivation flags: `--scheme`, `--coin-type`, `--account`,
  `--index`.
- `--keyring-dir DIR`, `--json`.

### `chainpq keyring list`

```bash
chainpq keyring list
```

Prints one row per entry (name, scheme, fingerprint, created_at). Use
`--json` for a machine-readable array. Non-entry files in the
directory (dotfiles, temp files, anything whose basename is not a
valid entry name) are ignored.

### `chainpq keyring show NAME`

Prints the non-secret metadata of one entry. It **never** decrypts, so
no KEK is required.

### `chainpq keyring sign NAME`

Decrypts the entry and signs a message with its ML-DSA key.

```bash
printf '%s\n%s' "$KEK" "$MESSAGE" | chainpq keyring sign primary
```

- `--message-file FILE` — read the message from `FILE`.
- `--context STR` — FIPS 204 signing context (≤255 bytes).
- `--format hex|base64`, `--kek-env VAR`, `--keyring-dir DIR`, `--json`.

### `chainpq keyring delete NAME`

Removes the entry file. Requires `--yes` so a hurried shell completion
cannot wipe an entry by accident.

## Programmatic use

```go
import "github.com/Pantani/chainpq/keyring"

k, err := keyring.Open(keyring.MustDefaultDir())
if err != nil { ... }

md, err := k.Store("primary", params, mnemonic, "" /* bip39 passphrase */, []byte(kek))
// md.Fingerprint is public; the mnemonic is now sealed on disk.

wallet, _, err := k.Load("primary", []byte(kek))
if err != nil { ... }
defer wallet.Destroy()
```

`Store`, `Load`, `Get`, `List` and `Delete` are the whole public API.
Errors are wrapped sentinels — compare with `errors.Is` against
`ErrNotFound`, `ErrExists`, `ErrBadPassphrase`, `ErrCorrupt`, and
`ErrNameInvalid`. No error carries secret material.

## Limits and what the keyring is **not**

- **Not FIPS-validated.** The `signature` package runs ML-DSA inside
  the CMVP-validated Go Cryptographic Module when built with
  `GOFIPS140=v1.26.0`, but the keyring's own PBKDF2-SHA512 + AES-GCM
  recipe is not covered by that certification.
- **Not a hardware wallet.** Keys never leave the host; a compromised
  host trivially recovers them on the next unlock.
- **Not BIP-39 passphrase separation.** By design, the BIP-39
  passphrase is stored inside the AEAD alongside the mnemonic so
  `sign` does not re-prompt. If plausible deniability matters,
  continue using the stateless `keys` flow and hold the passphrase in
  your head.
- **Not an audit log.** The keyring does not record access, loads, or
  failures. A future revision may add one.
- **Not a hardware KDF.** PBKDF2 is memory-weak; a passphrase short
  enough to brute-force on a GPU farm is not safe here. Use a long,
  high-entropy phrase.
