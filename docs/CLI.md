# chainpq CLI (`cmd/chainpq`)

A reference command-line tool for PQHD v0.1.0 + ML-DSA wallets. The CLI
has two groups:

- **`chainpq keys`** — the stateless flow. Derives on demand from a
  BIP-39 mnemonic the caller supplies. The commands themselves keep
  no keyring on disk; the one exception is `keys new --mnemonic-out
  PATH`, which writes the fresh 24-word mnemonic to the file the
  operator names (mode `0600`, no overwrite) as an explicit plain-text
  backup rather than a keyring entry. If you want encrypted on-disk
  storage, use the `chainpq keyring` group below.
- **`chainpq keyring`** — a password-encrypted store that seals the
  mnemonic + optional BIP-39 passphrase to a file on disk. One per-OS
  default directory, one file per entry. See
  [`KEYRING.md`](KEYRING.md) for the full write-up.

If you are used to Cosmos SDK's `simd keys` or Ignite's `ignite
account`, the verbs below will look familiar.

> **Status: EXPERIMENTAL.** PQHD v0.1.0 is a draft, the implementation is
> unaudited, and keys produced here must not protect real funds. See
> [`SECURITY.md`](SECURITY.md) and [`COMPATIBILITY.md`](COMPATIBILITY.md).

## Install

```bash
go install github.com/Pantani/chainpq/cmd/chainpq@latest
```

Or from a checkout:

```bash
go build ./cmd/chainpq
```

## Secret-handling model

- **Mnemonics** come from **stdin** or `--mnemonic-file PATH`. They are
  **never** accepted on the command line (process arguments are visible to
  other local users via `/proc` or `ps`).
- **Passphrases** come from an environment variable named by
  `--passphrase-env VAR`. The named variable **must be set**: an empty value is
  honored as an explicit empty BIP-39 passphrase, but an **unset** (or
  misspelled) variable is a usage error, not a silent fall-back to the empty
  passphrase. The value never appears in any error message.
- `keys new` writes the mnemonic to **stdout** (surrounded by a warning
  banner) by default. For a safer backup flow, pass `--mnemonic-out PATH` —
  the file is created with mode `0600`, and the command refuses to overwrite
  an existing file.
- The CLI never embeds mnemonics, passphrases, seeds, or private keys in any
  error message or log.

## Exit codes

| Code | Meaning                                                         |
| ---: | --------------------------------------------------------------- |
|  `0` | Success, including help requested with `-h`.                    |
|  `1` | Runtime error (I/O, derivation failure, invalid mnemonic, etc). |
|  `2` | Usage error (unknown flag, bad scheme name, index out of range).|
|  `3` | **`keys verify` only:** the signature does not verify.          |

The `keys` commands take flags only. A stray word anywhere on the command line
is a usage error (exit `2`), reported without repeating the word, because flag
parsing would otherwise stop there and ignore every flag after it.

A key, signature, listing, verdict, or version that cannot be written to stdout
is not reported as success: the command exits `1` with a message on stderr. A
signature that does not verify keeps exit `3`. `keyring delete` reports the
deletion itself, so it exits `0` even if its confirmation could not be written.

An unknown `--format` or `--signature-format` is a usage error (exit `2`).

## Derivation flags (shared by `new`, `show`, `sign`)

| Flag | Default | Notes |
| --- | --- | --- |
| `--scheme`         | `mldsa65` | One of `mldsa44`, `mldsa65`, `mldsa87`. Case-insensitive; dashed form (`ml-dsa-65`) also works. |
| `--coin-type`      | `1`       | SLIP-44 coin type. Default `1` = all testnets. Must be in `[0, 2^31)`. |
| `--account`        | `0`       | BIP-44 account index. Must be in `[0, 2^31)`. |
| `--index`          | `0`       | BIP-44 key index. Must be in `[0, 2^31)`. |
| `--passphrase-env` | *(unset)* | Name of an environment variable whose value becomes the BIP-39 passphrase. The variable must be set; an empty value means an empty passphrase; an unset variable is a usage error. |

## `keys new`

Generate a fresh 24-word BIP-39 mnemonic and derive the wallet it implies.

```bash
# Default: prints mnemonic on stdout, with a warning banner.
chainpq keys new

# Safer: write mnemonic to a 0600 file, print only public info on stdout.
chainpq keys new --mnemonic-out ~/.chainpq-backup.txt --scheme mldsa87

# JSON output for scripts.
chainpq keys new --json
```

Extra flags:

| Flag | Default | Notes |
| --- | --- | --- |
| `--mnemonic-out PATH` | *(empty)* | Write the generated mnemonic to `PATH` (mode `0600`). Refuses to overwrite. When set, stdout contains only the public view. |
| `--json`              | `false`   | Emit the output as a single JSON object. In stdout mode the object includes `"mnemonic"`; in `--mnemonic-out` mode it includes `"mnemonic_file"` and no phrase. |

## `keys show`

Restore a wallet from an existing mnemonic and print its public view
(scheme, PQHD path, fingerprint, hex public key). Never echoes the mnemonic.

```bash
# Mnemonic from stdin.
echo "abandon abandon ... art" | chainpq keys show

# Mnemonic from a file, with a passphrase.
CHAINPQ_PASS=my-passphrase \
  chainpq keys show \
    --mnemonic-file ~/.chainpq-backup.txt \
    --passphrase-env CHAINPQ_PASS

# Machine-readable output.
chainpq keys show --json < mnemonic.txt
```

Extra flags:

| Flag | Default | Notes |
| --- | --- | --- |
| `--mnemonic-file PATH` | *(empty)* | Read the mnemonic from `PATH` (first line). An empty value or `-` means stdin. |
| `--json`               | `false`   | Emit the output as a single JSON object. |

## `keys sign`

Sign a message with a wallet derived from an existing mnemonic.

```bash
# Simplest: mnemonic and message both on stdin. First line is the mnemonic,
# the rest is the message.
printf "abandon abandon ... art\nhello pq world" | chainpq keys sign

# Separate inputs.
chainpq keys sign \
  --mnemonic-file  ~/.chainpq-backup.txt \
  --message-file   tx.bin \
  --format         base64 \
  --context        "my-protocol"

# JSON for piping into verify.
chainpq keys sign --json --message-file tx.bin < mnemonic.txt
```

Extra flags:

| Flag | Default | Notes |
| --- | --- | --- |
| `--mnemonic-file PATH` | *(empty)* | Mnemonic source. `-` or empty = stdin. |
| `--message-file PATH`  | *(empty)* | Message source. `-` or empty = stdin (after the mnemonic, when the mnemonic also came from stdin). |
| `--context STRING`     | `""`      | FIPS 204 signing context. ≤ 255 bytes. Must match on verify. |
| `--format`             | `hex`     | `hex` or `base64` (standard encoding, padded). |
| `--json`               | `false`   | Emit the output as a single JSON object. |

## `keys verify`

Verify a signature against a public key.

```bash
chainpq keys verify \
  --pubkey-file     pub.hex \
  --signature-file  sig.hex \
  --message-file    tx.bin \
  --scheme          mldsa65
# → prints "OK"       and exits 0  on a valid signature
# → prints "INVALID"  and exits 3  on a cryptographic mismatch
```

Required flags: `--pubkey-file`, `--signature-file`.

Extra flags:

| Flag | Default | Notes |
| --- | --- | --- |
| `--scheme`              | `mldsa65` | Must match the signer's scheme. |
| `--pubkey-file PATH`    | *required* | Hex-encoded public key; whitespace is ignored. |
| `--signature-file PATH` | *required* | Signature in the format named by `--signature-format`; whitespace is ignored. |
| `--signature-format`    | `hex`     | `hex` or `base64`. |
| `--message-file PATH`   | *(empty)* | Message source. `-` or empty = stdin. |
| `--context STRING`      | `""`      | FIPS 204 signing context. ≤ 255 bytes. Must match the signer. No valid signature can exist for a longer context, so one is reported as `INVALID` (exit `3`), not as a usage error. |

## End-to-end round-trip

```bash
# One-time setup: generate a wallet and remember its mnemonic.
chainpq keys new --mnemonic-out mnemonic.txt --json > wallet.json

# Pull its public key out.
jq -r .public_key_hex wallet.json > pub.hex

# Sign a message.
jq -r '.signature' \
  <(chainpq keys sign --json --message-file tx.bin < mnemonic.txt) \
  > sig.hex

# Verify it.
chainpq keys verify \
  --pubkey-file pub.hex \
  --signature-file sig.hex \
  --message-file tx.bin
# → OK
```

## What the CLI deliberately does **not** do

- No key export / import formats (PEM, JSON, Cosmos keyring exports). The
  mnemonic + the four `--scheme/--coin-type/--account/--index` flags **are**
  the export format. Anything derived from them is reproducible by anyone
  with the same inputs.
- No transaction-signing helpers for specific chains. `keys sign` returns
  raw ML-DSA signatures; chain-specific framing lives in `adapters/*`.
- No prompt for passwords or passphrases on a TTY. Secrets stay out of the
  terminal history and out of command-line arguments; a password manager or
  an environment variable is the caller's job.

## Encrypted keyring

`chainpq keyring` seals the 24-word mnemonic and the optional BIP-39
passphrase under a user-chosen key-encryption key (KEK), using
Argon2id (memory = 64 MiB, time = 3, threads = 4) +
XChaCha20-Poly1305. One file per entry at mode `0600`. Every
operation appends one line to `<keyring-dir>/audit.log`; pass
`--no-audit` to suppress it for a single invocation. See
[`KEYRING.md`](KEYRING.md) for the threat model, the on-disk format,
and the full subcommand reference:

```
chainpq keyring add NAME        # seal an existing mnemonic
chainpq keyring list            # metadata-only
chainpq keyring show NAME       # metadata-only; no decryption
                                #   (adds derivation + format_version;
                                #    a pre-versioning entry shows
                                #    "(legacy v0)" and format_version 0)
chainpq keyring sign NAME       # unlock + sign
chainpq keyring delete NAME     # requires --yes
```

### `--no-audit`

Every keyring subcommand accepts `--no-audit` to suppress the audit
record for that one invocation. The audit log is on by default; the
flag is scoped to the single invocation, never persistent. See the
[audit log section](KEYRING.md#audit-log) in `KEYRING.md` for the
on-disk format.
