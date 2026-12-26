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

The keyring is supported on **Linux, macOS, and the BSDs only**. Its
guarantees rest on Unix permission bits and `flock(2)`; on any other
operating system (Windows included) the package compiles but every
`keyring` command fails with `keyring: unsupported operating system`
rather than run with weaker protection than this page describes. The
directory must be on a filesystem that supports hard links, which is
how an entry gets its final name without ever replacing another.

Each entry is a standalone `<name>.json` file at mode `0600` inside a
`0700` directory. Override the location with `--keyring-dir DIR` on
any subcommand; the directory is created on demand at mode `0700`. A
directory that **already exists** must not grant any group or other
access: the keyring refuses it with an error naming its mode and
leaves it untouched, because a command (even a read) must not change
permissions on a path it did not create. Fix it with `chmod 700 DIR`
and retry. The directory must also be **owned by the user running the
command** (the effective uid), because its owner could widen the mode or
replace entries at any time. This applies to root too: `sudo chainpq
keyring ...` on another user's keyring is refused, as is a container
running as root on a volume owned by someone else. The keyring directory
itself must be a real directory, **not a symbolic link**: `Open` refuses a
symlinked directory with `ErrInsecureDir` rather than following it.
(Symlinks in the *parent* path are still resolved normally, so the usual
`/var` → `/private/var` on macOS is fine.) An `audit.log` sits alongside
the entry files; see [Audit log](#audit-log) below.

After the directory is validated, the keyring opens it once as an
`os.Root` directory handle and performs **every** later read, write,
link, and remove through that handle with `O_NOFOLLOW`. A symlink
planted under an entry name (or at `audit.log`) is therefore refused, not
followed outside the directory: it cannot redirect a read to another
file, block a load on a FIFO, or steer an audit append into a file of the
owner's elsewhere. The protection stops at the keyring directory itself —
its **parent directories must be owner-controlled**, since the keyring
cannot defend a directory someone else can rename or replace. A `File`
holds that handle open; close it with `Close()` when done (the CLI does so
with `defer`). `Close` is idempotent, and an operation on an unopened or
closed `File` fails with `ErrNotOpen` rather than falling back to a
path-based syscall.

## Threat model

- The KEK is the whole story. Anyone who knows it and can read the
  keyring directory recovers every wallet inside. Filesystem ACLs are
  the only barrier between other local users and the ciphertext.
- Every file operation runs through an `os.Root` handle on the keyring
  directory with `O_NOFOLLOW`, so a symlink planted inside the directory
  cannot redirect a read, write, link, or remove outside it. This guards
  the directory's own contents; it does **not** protect against someone
  who can rename or replace a **parent** directory, which must therefore
  be owner-controlled.
- The KEK **never reaches disk** via the keyring. The CLI reads it
  from stdin or from a named environment variable and wipes its own
  working buffer after use. Full wiping is best-effort: a
  `--kek-env` value stays live in the process environment until the
  process exits, and a stdin read goes through intermediate buffers
  the CLI cannot reach back into. The library (`keyring.Store`,
  `keyring.Load`) wipes the derived key and the sealed plaintext but
  leaves the caller-supplied `kek` slice untouched — callers own that
  buffer and must wipe it themselves (`internal/wipe.Bytes` is one
  option).
- The KEK is **never** accepted as a command-line argument: the CLI
  rejects a missing or empty `--kek-env` variable so a shell with the
  variable unset cannot silently fall back to an empty-password KEK.
  The library enforces the same rule: `Store` returns `ErrEmptyKEK` for
  a nil or zero-length KEK. `Load` does not, so an entry that an earlier
  build sealed under an empty KEK can still be opened through the
  library and stored again under a real one.
- The two KEK sources are **not byte-equivalent**. A KEK read from
  stdin is trimmed of surrounding whitespace (so a trailing newline
  from `echo` does not become part of it); a KEK read from
  `--kek-env` is used verbatim. A passphrase with a leading or
  trailing space therefore unlocks an entry through the source that
  sealed it and not through the other. Avoid surrounding whitespace in
  a KEK, or always use the same source.
- The stored plaintext (mnemonic + BIP-39 passphrase) never touches
  disk in the clear. It lives transiently in memory during Store/Load
  and is wiped best-effort when done.
- The visible metadata (name, scheme, coin type, account, index,
  fingerprint, created_at) is bound as AEAD additional data at seal
  time, so tampering with any of those fields on disk fails the tag
  check at Load rather than decrypting the sealed mnemonic under a
  swapped derivation path.
- An entry answers only to the name it was stored under. `Load`, `Get`,
  and `List` compare the name in the file with the file name and return
  `ErrNameMismatch` when they differ, so copying `a.json` over `b.json`
  cannot make a request for `b` return wallet `a`. This does not stop
  someone who can write to the directory from deleting an entry or
  restoring an older file of the same name.
- `Load` returns a wallet only if its fingerprint equals the stored one.
  If a later build derives a different key from the same inputs (a new
  PQHD draft, for example), it destroys the wallet and returns
  `ErrFingerprintMismatch`. Open the entry with the build that wrote it.
- `Get` and `List` take no KEK, so the metadata they return is **not
  authenticated**. Only a successful `Load` proves it.
- Entry files are capped at 1 MiB. A larger file is refused as
  `ErrCorrupt` without being read in full, and `Store` refuses to write
  one (only a huge BIP-39 passphrase could reach the cap).
- `chainpq` is **not** a hardware wallet: a keylogger, a swap file, or
  a core dump on a host compromised at this very moment can read the
  secrets the keyring touches. Treat the keyring as "a convenience
  over `keys`", not as an air-gapped vault.

## Cryptographic recipe

Each entry carries its own random salt and XChaCha20-Poly1305 nonce
drawn from `crypto/rand`:

```
aad   := json.Marshal(entry.metadata)       // canonical, deterministic
dek   := Argon2id(password = KEK, salt = 16B, time = 3, memory = 64 MiB, threads = 4, dkLen = 32)
ct    := XChaCha20-Poly1305(key = dek, nonce = 24B).Seal({"mnemonic": ..., "passphrase": ...}, aad)
entry := {metadata: {...}, sealed: {kdf: {algorithm, salt, time, memory_kib, threads},
                                    aead: {algorithm, nonce, ciphertext}}}
```

Each entry records its on-disk **format version** and the
**derivation** revision that produced it, both inside `metadata` and so
inside the AAD. A build opens an entry only when its format version is no
newer than the build's (currently `1`) and its derivation is one the
build implements (`pqhd-v0.1.0`); an unknown derivation is refused with
`ErrDerivationMismatch` **before** Argon2id runs, since a draft-revision
change would otherwise derive the wrong key under a valid passphrase.
Entries written before versioning existed carry neither field: they are
treated as legacy format `0` and still open, because both fields are
`omitempty`, so a zero-valued metadata marshals to the exact bytes earlier
builds produced and the AAD is unchanged. The loader also rejects an
unknown JSON field or any trailing value, so a planted file cannot smuggle
a key this build would silently ignore.

- **Argon2id** is memory-hard: increasing its memory parameter forces
  an attacker's GPU or ASIC to allocate RAM per guess, which is the
  one knob PBKDF2 lacks. The shipped defaults — `time = 3`,
  `memory = 64 MiB`, `threads = 4` — follow the OWASP 2023 guidance
  and land per-unlock cost near one second on current laptop
  hardware. All three parameters are stored per-entry so a future
  Store can raise them without breaking existing files; the loader
  rejects values outside `time ∈ [1, 10]`, `memory ∈ [8 MiB, 256 MiB]`,
  `threads ∈ [1, 32]` so a tampered file cannot force a minutes-long
  derivation before the AEAD can reject the wrong KEK. The memory
  ceiling bounds **each derivation**; it does not guarantee safety
  against RAM exhaustion on a host whose free memory is smaller than
  the ceiling, or across multiple concurrent Loads against tampered
  files. Operators running chainpq on constrained hosts (containers
  under 512 MiB without swap, embedded targets) should tighten the
  per-Load budget — see [Caller-configurable memory budget](#caller-configurable-memory-budget)
  — so Load refuses an entry it would otherwise allocate for before
  authenticating.

### Caller-configurable memory budget

`keyring.Options.MaxArgon2MemKiB` is the per-Load Argon2id memory
budget, in KiB. When an entry on disk declares a `memory_kib` larger
than this value, `Load` returns `ErrMemoryBudgetExceeded` **before**
invoking `argon2.IDKey` — the host is spared an allocation the caller
did not plan for, and the AEAD never runs.

- The default (zero-value `Options`, i.e. `keyring.Open(dir)`) is
  `64 MiB` — the shipped `Store` memory setting. So today's entries
  load without extra config; a future `Store` that raises its memory
  setting past 64 MiB requires the caller to explicitly raise the
  budget.
- A non-zero budget must sit inside the format bounds
  `[8 MiB, 256 MiB]`; `OpenWithOptions` returns an error otherwise.
- The format ceiling (256 MiB) still applies independently: no
  caller budget can let a tampered file push `argon2.IDKey` past it.
- On a 512-MiB container without swap, set
  `MaxArgon2MemKiB = 64 * 1024` (the shipped default) to keep the
  worst-case per-call allocation at 64 MiB. Concurrent Loads still
  stack; cap concurrency separately.

```go
k, err := keyring.OpenWithOptions(dir, keyring.Options{
    MaxArgon2MemKiB: 64 * 1024, // reject anything above 64 MiB per Load
})
```
- **XChaCha20-Poly1305**'s 24-byte nonce has enough random bits that
  every seal draws a fresh one from `crypto/rand` without a counter
  and the (key, nonce) collision probability stays negligible over
  any realistic number of unlocks. The AEAD is tag-authenticating,
  with the canonical JSON of the entry's metadata bound as additional
  data.
- The visible metadata is bound into the AEAD tag as additional data.
  Any change to the stored metadata (name, scheme, coin type,
  account, index, fingerprint, created_at) makes `Load` fail rather
  than decrypt under swapped derivation parameters: with
  `ErrNameMismatch` when the name no longer matches the file name, and
  with `ErrBadPassphrase` otherwise.
- Writes are atomic and fsynced: the tempfile is written, synced,
  hard-linked to its final name, and the containing directory is
  synced before the call returns. A power loss after `Store` returns
  leaves the entry intact, and a crash during the write never leaves a
  partial entry.
- A process killed during `keyring add` can leave its temporary file,
  `.NAME.<16 hex digits>`, behind. It may be partial, or a complete copy
  of the sealed wallet (still encrypted under the KEK). It is not an
  entry: `list` does not show it. The next `keyring add` or
  `keyring delete` **of the same name** removes it; until then it stays.
  For `add` this cleanup is best-effort and a failure is not reported;
  `delete` fails if it cannot remove the file.
- An entry is **never replaced**. The final name is created with a
  hard link, which the filesystem refuses when the name is taken, so
  two `keyring add` commands racing for one name yield exactly one
  success and one "already exists" error. (A rename would silently
  replace the first entry.)
- No primitive is hand-rolled. Every byte comes from `crypto/rand`,
  `golang.org/x/crypto/argon2`, `golang.org/x/crypto/chacha20poly1305`,
  and `encoding/json`.
- A wrong KEK, a tampered ciphertext, and tampered metadata are
  indistinguishable at the API boundary (all return
  `ErrBadPassphrase`): the AEAD's tag check cannot tell them apart,
  and surfacing any of them would leak a signal to an attacker. The
  name check runs before decryption and compares public values only, so
  it says nothing about the KEK.

## Entry name rules

Names are `[A-Za-z0-9_-]{1,64}`. The restriction is the only guard
against path traversal and strange filenames; it is deliberately
narrow.

## Audit log

Every operation (Store, Load, Delete) appends one JSON line to
`<keyring-dir>/audit.log`:

```json
{"ts":"2026-12-08T13:04:05.123456789Z","op":"store","name":"primary","err":""}
{"ts":"2026-12-08T13:04:17.001Z","op":"load","name":"primary","err":"bad_passphrase"}
{"ts":"2026-12-08T13:15:00.000Z","op":"delete","name":"primary","err":""}
```

- The file is `0600` inside the keyring's `0700` directory,
  append-only (`O_APPEND|O_CREATE|O_WRONLY|O_NOFOLLOW`), opened through
  the keyring's directory handle, and fsynced after each line. A symlink
  planted at `audit.log` is refused, not followed.
- Concurrent audits from this process or another chainpq process on
  the same directory serialize through an exclusive `flock` on the
  audit file, so lines never interleave. The lock is taken
  non-blocking with a bounded retry (about one second total); a write
  that still cannot take it is dropped rather than blocking a store or
  load that has already succeeded.
- The `err` field is the sentinel error **class** — one of
  `bad_passphrase`, `not_found`, `exists`, `corrupt`, `name_invalid`,
  `name_mismatch`, `fingerprint_mismatch`, `empty_kek`,
  `derivation_mismatch`, `memory_budget_exceeded`,
  `published_not_durable`, `other` — never the
  decoded message. No KEK, mnemonic, passphrase, salt, nonce,
  ciphertext, or derived key appears anywhere in the log.
- A name that fails validation is never logged. The `name` field then
  reads `<redacted:invalid>`, because a caller may have passed a
  mnemonic or another secret in place of the name.
- An audit write failure never fails the main operation. If the disk
  is full or the file is unexpectedly gone, the next Store/Load
  proceeds and the audit entry is silently dropped. External rotation
  of `audit.log` (`logrotate`, manual `mv`) is tolerated: the next
  write reopens or recreates the file as needed.
- Disable per-invocation with the CLI's `--no-audit` flag, or at
  library construction time with `keyring.OpenWithOptions(dir,
  keyring.Options{NoAudit: true})`.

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
directory (dotfiles, temp files, `audit.log`) are ignored. One unreadable
entry fails the whole listing (exit `1`) with an error that names it; the
other entries can still be used by name.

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

### `chainpq keyring delete NAME`

Removes the entry file, and any temporary file that a killed
`keyring add` of the same name left behind, so no sealed copy of the
entry stays in the directory. If a temporary file cannot be removed, the
command fails and keeps the entry. When only a temporary file existed, it
is removed and the command still reports that there is no such entry.
`NAME` must match the entry's capitalization: on a case-insensitive
filesystem (the macOS default), another spelling is refused and the entry
is kept.
Backups and copies made elsewhere are not touched. Requires `--yes` so a
hurried shell completion cannot wipe an entry by accident.

## Programmatic use

```go
import "github.com/Pantani/chainpq/keyring"

dir, err := keyring.DefaultDir()
if err != nil { ... }
k, err := keyring.Open(dir)                            // audit on
if err != nil { ... }

md, err := k.Store("primary", params, mnemonic, "" /* bip39 passphrase */, []byte(kek))
if err != nil { ... }
// md.Fingerprint is public; the mnemonic is now sealed on disk.

wallet, _, err := k.Load("primary", []byte(kek))
if err != nil { ... }
defer wallet.Destroy()

// Opt out of the audit log at construction time.
k2, err := keyring.OpenWithOptions(dir, keyring.Options{NoAudit: true})
if err != nil { ... }
```

`Store`, `Load`, `Get`, `List`, and `Delete` are the whole public
API. Errors are wrapped sentinels — compare with `errors.Is` against
`ErrNotFound`, `ErrExists`, `ErrBadPassphrase`, `ErrCorrupt`,
`ErrNameInvalid`, `ErrNameMismatch`, `ErrFingerprintMismatch`,
`ErrEmptyKEK`, `ErrMemoryBudgetExceeded`, `ErrInsecureDir`,
`ErrUnsupportedPlatform`, and `ErrPublishedNotDurable`. No error carries
secret material.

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
  move to another directory is `cp` + `rm`, keeping the file name. To
  rename an entry, store it again under the new name. A future phase may
  add a signed archive form.
