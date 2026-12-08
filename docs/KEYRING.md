# chainpq Keyring (`keyring`)

A password-encrypted, on-disk store for chainpq wallet backups. It is a
peer of the stateless `chainpq keys` flow: `keys` keeps nothing on
disk, `keyring` keeps exactly what you ask it to — the 24-word BIP-39
mnemonic and the optional BIP-39 passphrase — sealed under a
user-chosen key-encryption key (KEK).

> **Status: EXPERIMENTAL.** PQHD v0.1.0 is a draft, the implementation
> is unaudited, and keys produced here must not protect real funds. See
> [`SECURITY.md`](SECURITY.md).

## Where entries live

| OS         | Default directory                                              |
| ---------- | -------------------------------------------------------------- |
| Linux/BSD  | `$XDG_DATA_HOME/chainpq/keyring/` (fallback `~/.local/share/chainpq/keyring/`) |
| macOS      | `~/Library/Application Support/chainpq/keyring/`               |

Each entry is a standalone `<name>.json` file at mode `0600` inside a
`0700` directory. Override the location with `--keyring-dir DIR` on
any subcommand; the directory is created on demand. An `audit.log`
sits alongside the entry files; see [Audit log](#audit-log) below.

## Threat model

- The KEK is the whole story. Anyone who knows it and can read the
  keyring directory recovers every wallet inside. Filesystem ACLs are
  the only barrier between other local users and the ciphertext.
- The KEK **never reaches disk** via the keyring. The CLI reads it
  from stdin or from a named environment variable and wipes its own
  working buffer after use. Full wiping is best-effort: a
  `--kek-env` value stays live in the process environment until the
  process exits, and a stdin read goes through intermediate buffers
  the CLI cannot reach back into. The library (`keyring.Store`,
  `keyring.Load`, `keyring.Rekey`) wipes the derived key and the
  sealed plaintext but leaves the caller-supplied `kek` slice
  untouched — callers own that buffer and must wipe it themselves
  (`internal/wipe.Bytes` is one option).
- The KEK is **never** accepted as a command-line argument: the CLI
  rejects a missing or empty `--kek-env` variable so a shell with the
  variable unset cannot silently fall back to an empty-password KEK.
- The stored plaintext (mnemonic + BIP-39 passphrase) never touches
  disk in the clear. It lives transiently in memory during
  Store/Load/Rekey and is wiped best-effort when done.
- The visible metadata (name, scheme, coin type, account, index,
  fingerprint, created_at) is bound as AEAD additional data at seal
  time, so tampering with any of those fields on disk fails the tag
  check at Load rather than decrypting the sealed mnemonic under a
  swapped derivation path.
- `chainpq` is **not** a hardware wallet: a keylogger, a swap file, or
  a core dump on a host compromised at this very moment can read the
  secrets the keyring touches. Treat the keyring as "a convenience
  over `keys`", not as an air-gapped vault.

## Cryptographic recipe (v2, current)

Each v2 entry carries its own random salt and XChaCha20-Poly1305 nonce
drawn from `crypto/rand`:

```
aad   := json.Marshal(entry.metadata)       // canonical, deterministic
dek   := Argon2id(password = KEK, salt = 16B, time = 3, memory = 64 MiB, threads = 4, dkLen = 32)
ct    := XChaCha20-Poly1305(key = dek, nonce = 24B).Seal({"mnemonic": ..., "passphrase": ...}, aad)
entry := {version: 2, metadata: {...}, sealed: {kdf: {algorithm, salt, time, memory_kib, threads},
                                                aead: {algorithm, nonce, ciphertext}}}
```

- **Argon2id** replaces the phase-1 PBKDF2-HMAC-SHA512. Argon2id is
  memory-hard: increasing its memory parameter forces an attacker's
  GPU or ASIC to allocate RAM per guess, which is the one knob
  PBKDF2 lacks. The shipped defaults — `time = 3`, `memory = 64
  MiB`, `threads = 4` — follow the OWASP 2023 guidance and land
  per-unlock cost near one second on current laptop hardware. All
  three parameters are stored per-entry so a future Store can raise
  them without breaking existing files; the loader rejects values
  outside `time ∈ [1, 10]`, `memory ∈ [8 MiB, 1 GiB]`,
  `threads ∈ [1, 32]` so a tampered file cannot force a
  minutes-long derivation or exhaust the host's RAM before the AEAD
  can reject the wrong KEK.
- **XChaCha20-Poly1305** replaces AES-256-GCM. Its 24-byte nonce has
  enough random bits that every seal draws a fresh one from
  `crypto/rand` without a counter and the (key, nonce) collision
  probability stays negligible over any realistic number of unlocks.
  The AEAD remains tag-authenticating, with the canonical JSON of
  the entry's metadata bound as additional data.
- The visible metadata is bound into the AEAD tag as additional data.
  Any change to the stored metadata (name, scheme, coin type,
  account, index, fingerprint, created_at) makes `Load` fail with
  `ErrBadPassphrase` rather than decrypt under swapped derivation
  parameters.
- Writes are atomic and fsynced: the tempfile is written, synced,
  renamed into place, and the containing directory is synced before
  the call returns. A power loss after `Store` returns leaves the
  entry intact; a crash during the write leaves no half-written file
  behind.
- No primitive is hand-rolled. Every byte comes from `crypto/rand`,
  `golang.org/x/crypto/argon2`, `golang.org/x/crypto/chacha20poly1305`,
  and `encoding/json`.
- A wrong KEK, a tampered ciphertext, and tampered metadata are
  indistinguishable at the API boundary (all return
  `ErrBadPassphrase`): the AEAD's tag check cannot tell them apart,
  and surfacing any of them would leak a signal to an attacker.

### Phase-1 (v1) compatibility

Entries sealed by the phase-1 build remain **readable** by this
build: the loader dispatches on `version`, accepts both v1
(PBKDF2-HMAC-SHA512 + AES-256-GCM, iters ∈ [100 000, 10 000 000]) and
v2 entries, and never rewrites a v1 entry under the hood. v1 Store is
removed — no new v1 entries can be created.

To migrate an entry, see [Upgrading from v1](#upgrading-from-v1).

### Why not a smaller Argon2 memory setting

A memory parameter under 32 MiB loses most of Argon2id's advantage
over PBKDF2 — it can be brute-forced on a mid-range GPU. CI
environments with tight memory budgets can lower the default per-entry
by calling `Rekey` with reduced parameters once that path is exposed
(current builds hardcode the defaults in `seal`; a future knob will
surface them). The loader still accepts memory down to 8 MiB so a
future lower default stays readable.

## Entry name rules

Names are `[A-Za-z0-9_-]{1,64}`. The restriction is the only guard
against path traversal and strange filenames; it is deliberately
narrow.

## Audit log

Every write-side operation (Store, Load, Delete, Rekey) appends one
JSON line to `<keyring-dir>/audit.log`:

```json
{"ts":"2026-12-08T13:04:05.123456789Z","op":"store","name":"primary","err":""}
{"ts":"2026-12-08T13:04:17.001Z","op":"load","name":"primary","err":"bad_passphrase"}
{"ts":"2026-12-08T13:12:00.000Z","op":"rekey","name":"primary","err":""}
{"ts":"2026-12-08T13:15:00.000Z","op":"delete","name":"primary","err":""}
```

- The file is `0600` inside the keyring's `0700` directory,
  append-only (`O_APPEND|O_CREATE|O_WRONLY`), and fsynced after each
  line.
- Concurrent audits from this process or another chainpq process on
  the same directory serialize through an exclusive `flock` on the
  audit file, so lines never interleave.
- The `err` field is the sentinel error **class** — one of
  `bad_passphrase`, `not_found`, `exists`, `corrupt`, `name_invalid`,
  `published_not_durable`, `other` — never the decoded message. No
  KEK, mnemonic, passphrase, salt, nonce, ciphertext, or derived key
  appears anywhere in the log.
- An audit write failure never fails the main operation. If the disk
  is full or the file is unexpectedly gone, the next Store/Load
  proceeds and the audit entry is silently dropped. External rotation
  of `audit.log` (`logrotate`, manual `mv`) is tolerated: the next
  write reopens or recreates the file as needed.
- Disable per-invocation with the CLI's `--no-audit` flag, or at
  library construction time with `keyring.OpenWithOptions(dir,
  keyring.Options{NoAudit: true})`.

## Upgrading from v1

`chainpq keyring upgrade NAME` re-seals an existing entry under the
current (v2) recipe. The entry file is replaced atomically:

```bash
# Rotate the entry's recipe without changing the KEK.
printf '%s\n%s\n' "$KEK" "$KEK" | chainpq keyring upgrade primary

# Rotate the recipe and the KEK in the same step.
printf '%s\n%s\n' "$OLD_KEK" "$NEW_KEK" | chainpq keyring upgrade primary

# Env-supplied KEKs, no stdin.
CUR=pw-old NEW=pw-new chainpq keyring upgrade primary \
    --kek-env CUR --new-kek-env NEW
```

The entry's visible metadata (name, derivation parameters,
fingerprint, created_at) is preserved so links that key off the
fingerprint continue to resolve. Only the `version` field flips from
1 to 2 and the `sealed` blob is rewritten under the new recipe.

`upgrade` refuses to apply when:

- The current KEK is wrong (`ErrBadPassphrase`, with a hint pointing
  at the **current** KEK on the CLI).
- The entry does not exist (`ErrNotFound`).
- The entry file is corrupt (`ErrCorrupt`).
- The new KEK is empty when read from stdin (the stdin selector
  rejects an empty line so an operator cannot silently rekey to an
  empty password).

## CLI reference

All subcommands live under `chainpq keyring`. Two argument orders are
supported, pick one per invocation:

- flags first, name last: `chainpq keyring add --keyring-dir DIR primary`
- name first, flags last:  `chainpq keyring add primary --keyring-dir DIR`

Interleaving flags around the name (`sign --format hex primary --kek-env KEY`)
is not supported and fails with an unexpected-arguments error. Secrets
are never accepted as flags.

Every subcommand accepts `--no-audit` to suppress the audit record
for that one invocation.

### `chainpq keyring add NAME`

Seal an existing mnemonic into a new entry.

```bash
printf '%s\n%s\n' "$KEK" "$MNEMONIC" | chainpq keyring add primary
```

- `--mnemonic-file FILE` — read the mnemonic from `FILE` instead of
  stdin. Default or `-` means stdin.
- `--kek-env VAR` — read the keyring passphrase from the named
  environment variable instead of stdin. The variable must be set
  and non-empty.
- `--passphrase-env VAR` — BIP-39 passphrase source (optional). Its
  value is stored inside the AEAD alongside the mnemonic, so later
  `sign` calls do not need it again.
- Common derivation flags: `--scheme`, `--coin-type`, `--account`,
  `--index`.
- `--keyring-dir DIR`, `--json`, `--no-audit`.

### `chainpq keyring list`

```bash
chainpq keyring list
```

Prints one row per entry (name, scheme, fingerprint, created_at). Use
`--json` for a machine-readable array. Non-entry files in the
directory (dotfiles, temp files, `audit.log`) are ignored.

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
- `--format hex|base64`, `--kek-env VAR`, `--keyring-dir DIR`,
  `--json`, `--no-audit`.

### `chainpq keyring upgrade NAME`

Re-seals the entry under the current (v2) recipe, optionally rotating
the KEK in the same step. See [Upgrading from v1](#upgrading-from-v1).

- `--kek-env VAR` — environment variable with the current KEK;
  empty = read from stdin first.
- `--new-kek-env VAR` — environment variable with the new KEK;
  empty = read from stdin after the current KEK.
- `--keyring-dir DIR`, `--json`, `--no-audit`.

### `chainpq keyring delete NAME`

Removes the entry file. Requires `--yes` so a hurried shell completion
cannot wipe an entry by accident.

## Programmatic use

```go
import "github.com/Pantani/chainpq/keyring"

dir, err := keyring.DefaultDir()
if err != nil { ... }
k, err := keyring.Open(dir)                            // audit on
if err != nil { ... }

md, err := k.Store("primary", params, mnemonic, "" /* bip39 passphrase */, []byte(kek))
if err != nil { ... }
// md.Fingerprint is public; the mnemonic is now sealed on disk under v2.

wallet, _, err := k.Load("primary", []byte(kek))
if err != nil { ... }
defer wallet.Destroy()

// Rotate the KEK without changing the mnemonic.
if _, err := k.Rekey("primary", []byte(oldKEK), []byte(newKEK)); err != nil { ... }

// Opt out of the audit log at construction time.
k2, err := keyring.OpenWithOptions(dir, keyring.Options{NoAudit: true})
if err != nil { ... }
```

`Store`, `Load`, `Get`, `List`, `Delete`, and `Rekey` are the whole
public API. Errors are wrapped sentinels — compare with `errors.Is`
against `ErrNotFound`, `ErrExists`, `ErrBadPassphrase`, `ErrCorrupt`,
and `ErrNameInvalid`. No error carries secret material.

## Limits and what the keyring is **not**

- **Not FIPS-validated.** The `signature` package runs ML-DSA inside
  the CMVP-validated Go Cryptographic Module when built with
  `GOFIPS140=v1.26.0`, but the keyring's Argon2id + XChaCha20-Poly1305
  recipe is not covered by that certification.
- **Not a hardware wallet.** Keys never leave the host; a compromised
  host trivially recovers them on the next unlock.
- **Not BIP-39 passphrase separation.** By design, the BIP-39
  passphrase is stored inside the AEAD alongside the mnemonic so
  `sign` does not re-prompt. If plausible deniability matters,
  continue using the stateless `keys` flow and hold the passphrase in
  your head.
- **Not an OS-keychain integration.** The keyring protects secrets
  with a user-chosen passphrase, not the OS's own secret store
  (macOS Keychain, Linux Secret Service, Windows DPAPI). A future
  phase may surface that as an opt-in backend.
- **Not export/import.** The entry file is the serialized format; a
  move is `cp` + `rm`. A future phase may add a signed archive form.
