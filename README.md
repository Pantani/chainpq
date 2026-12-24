# chainpq

[![CI](https://github.com/Pantani/chainpq/actions/workflows/ci.yml/badge.svg)](https://github.com/Pantani/chainpq/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/Pantani/chainpq/branch/main/graph/badge.svg)](https://codecov.io/gh/Pantani/chainpq)
[![Go Reference](https://pkg.go.dev/badge/github.com/Pantani/chainpq.svg)](https://pkg.go.dev/github.com/Pantani/chainpq)
[![Go 1.27+](https://img.shields.io/badge/Go-1.27%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/dl/)
[![Release](https://img.shields.io/github/v/release/Pantani/chainpq?include_prereleases&sort=semver)](https://github.com/Pantani/chainpq/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Status: experimental](https://img.shields.io/badge/status-experimental-orange.svg)](#experimental--do-not-use-for-real-funds)

Post-quantum hierarchical-deterministic wallet primitives for Go: a BIP-39
mnemonic layer, PQHD v0.1.0 key derivation, and ML-DSA-65 (FIPS 204) signatures,
tied together by a small high-level `wallet` API, a password-encrypted on-disk
`keyring`, a stateless reference CLI, and ten chain-isolated adapter
submodules.

> ## EXPERIMENTAL — DO NOT USE FOR REAL FUNDS
>
> chainpq wraps a **draft** derivation scheme (PQHD **v0.1.0**, pinned to a
> single upstream commit) and its own derivation and wallet code is
> **unaudited** and **not FIPS-validated**. Keys produced here must not protect
> real assets. See [Limits](#limits).

## Features at a glance

- **BIP-39 mnemonics.** 24-word generation and validation (`mnemonic.NewMnemonic24`,
  `Validate`, `ToSeed`).
- **PQHD v0.1.0 derivation.** Draft post-quantum HD path, pinned byte-for-byte
  against upstream test vectors (`experimental/pqhdv010`).
- **ML-DSA signatures.** All three FIPS 204 parameter sets — `MLDSA44`,
  `MLDSA65`, `MLDSA87` — via the Go 1.27 standard library `crypto/mldsa`.
- **High-level wallet.** `Create` / `Restore` / `Sign` / `Verify` /
  `Fingerprint` / `Destroy`, with best-effort secret wiping.
- **Encrypted on-disk keyring.** Argon2id (OWASP 2023 defaults: `time=3`,
  `memory=64 MiB`, `threads=4`) + XChaCha20-Poly1305, with AEAD-bound
  metadata, atomic+fsynced writes, per-operation audit log, and per-OS
  default paths.
- **Reference CLI (`chainpq`).** Two groups: `keys` (stateless) and `keyring`
  (encrypted store). Mnemonics, BIP-39 passphrases, and KEKs never come from
  command-line arguments.
- **Ten chain-isolated adapter submodules.** Two Cosmos ML-DSA-65 signature +
  key-format + address bridges (`cosmos` and its version-pinned sibling
  `cosmos-next`) plus eight verify-in-Go prototypes (NEAR, Sui, Stellar, Aptos,
  Solana, Ethereum, Substrate, Bitcoin).
- **No hand-rolled crypto.** Every primitive comes from `crypto/*`,
  `golang.org/x/crypto` under its reviewed interface, or the reviewed
  `decred/dcrd/dcrec/secp256k1/v4` (used only for scalar arithmetic, no point
  math).
- **Hard quality gates.** ≥90% per-package coverage, cyclomatic ≤6, cognitive
  ≤8, race-clean tests, persistent fuzz corpus, `govulncheck` across every
  module.

## Installation

Library:

```bash
go get github.com/Pantani/chainpq
```

CLI:

```bash
go install github.com/Pantani/chainpq/cmd/chainpq@latest
# or from a checkout:
go build ./cmd/chainpq
```

## Requirements

| Requirement | Detail |
|-------------|--------|
| Go | **1.27+** — ML-DSA lives in the standard library `crypto/mldsa`, **new in Go 1.27** (listed as a new package in the Go 1.27 release notes). Go 1.26 and earlier cannot build chainpq |
| Backend | `crypto/mldsa` must ship with the toolchain; if it is absent at compile time the build fails. Where the package is present but unavailable at runtime (for example a build against FIPS 140-3 Go Cryptographic Module `v1.0.0`, which predates ML-DSA), chainpq returns `chainpq.ErrMLDSAUnavailable` rather than falling back to another implementation. Callers can branch on that only with `errors.Is` at runtime |
| Platforms | The library packages (`mnemonic`, `derivation`, `signature`, `wallet`, `multisig`, `experimental/*`) are pure Go and build on every `GOOS`. The `keyring` package and the `chainpq keyring` commands are supported on **Linux, macOS, and the BSDs only**: on any other OS (Windows included) the module still compiles, and the keyring refuses to open with `keyring.ErrUnsupportedPlatform`. CI tests Linux and macOS and cross-compiles for Windows |
| FIPS modes | Supported: the default build, `GODEBUG=fips140=on`, and `GOFIPS140=v1.26.0`. **Not supported:** `GODEBUG=fips140=only` — see [`docs/SECURITY.md`](docs/SECURITY.md#fips-140-modes) |
| Tested on | Go 1.27.5, darwin/arm64 — see [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md) |

chainpq does not roll its own cryptography: ML-DSA-65 is `crypto/mldsa`, and
BIP-39 seed derivation and PQHD expansion use the standard library
`crypto/pbkdf2`, `crypto/hmac`, and `crypto/sha3`. The hardened BIP-32 leaf
derivation is done in-tree over `crypto/hmac`/`crypto/sha512`, delegating only
the secp256k1 scalar arithmetic to the reviewed
`github.com/decred/dcrd/dcrec/secp256k1/v4` — no curve point math is performed
and none is hand-rolled.

## Quick start (library)

```go
package main

import (
	"fmt"
	"log"

	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/wallet"
)

func main() {
	params := derivation.Params{
		CoinType: 1, // SLIP-44 testnet — experimentation only
		Scheme:   derivation.MLDSA65,
		Account:  0,
		Index:    0,
	}

	// Create generates a 24-word mnemonic internally and does NOT return it.
	// To back a wallet up, generate the mnemonic yourself with
	// mnemonic.NewMnemonic24, store it securely, and use wallet.Restore.
	w, err := wallet.Create("", params)
	if err != nil {
		log.Fatal(err)
	}
	defer w.Destroy() // best-effort wipe of retained secret material

	msg := []byte("hello post-quantum")
	sig, err := w.Sign(msg, nil)
	if err != nil {
		log.Fatal(err)
	}

	if err := w.Verify(msg, sig, nil); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("fingerprint %s, pubkey %d bytes, sig %d bytes\n",
		w.Fingerprint(), len(w.PublicKey()), len(sig))
}
```

Runnable versions live in [`examples/create-wallet`](examples/create-wallet) and
[`examples/sign-message`](examples/sign-message). Neither prints a mnemonic,
seed, or private key; `sign-message` restores from a clearly labeled **public**
BIP-39 test vector.

## CLI (`chainpq`)

The reference CLI has two groups. Full flag reference in
[`docs/CLI.md`](docs/CLI.md); encrypted-store details in
[`docs/KEYRING.md`](docs/KEYRING.md).

### Secret-handling model (both groups)

- **Mnemonics** come from **stdin** or `--mnemonic-file PATH`. They are
  **never** accepted on the command line (process arguments are visible to
  other local users via `/proc` or `ps`).
- **BIP-39 passphrases** come from the environment variable named by
  `--passphrase-env VAR`. Empty or unset = no passphrase.
- **Keyring KEKs** come from stdin or `--kek-env VAR`. Unset / empty is
  rejected (no silent fall-back to an empty-password KEK). KEKs read from
  stdin are trimmed of surrounding whitespace; a KEK read from `--kek-env`
  keeps every byte in the variable's value, so a KEK stored via env with
  leading or trailing whitespace cannot be re-entered from stdin.
- No command embeds a mnemonic, BIP-39 passphrase, seed, KEK, or private key
  read from stdin, `--mnemonic-file`, `--kek-env`, or `--passphrase-env` in an
  error message or log. Operator-supplied **command-line arguments** are a
  separate matter: they are already visible in `/proc` / `ps`, and a
  usage-error diagnostic can echo extra positionals back to stderr — keep
  secrets off the command line.

### `chainpq keys` — stateless

Derives on demand from a BIP-39 mnemonic. Nothing is persisted (except the one
explicit backup path `keys new --mnemonic-out`).

| Command | What it does |
|---------|--------------|
| `keys new`    | Generate a fresh 24-word mnemonic and derive its wallet. Default prints the mnemonic on stdout with a warning banner; `--mnemonic-out PATH` writes it to a `0600` file (refuses overwrite) and stdout then only carries the public view. |
| `keys show`   | Restore from an existing mnemonic and print the public view (scheme, PQHD path, fingerprint, hex public key). Never echoes the mnemonic. |
| `keys sign`   | Sign a message with a wallet derived from an existing mnemonic. `--format hex` or `base64`, `--context` for the FIPS 204 signing context. |
| `keys verify` | Verify a signature against a public key. Exits `0` on OK, `3` on cryptographic mismatch. |

Shared derivation flags across `new`, `show`, and `sign`:
`--scheme {mldsa44|mldsa65|mldsa87}`, `--coin-type`, `--account`, `--index`,
`--passphrase-env VAR`. Those three commands also take `--json` for
scripting. `keys verify` is independent — it reads only `--scheme`,
`--pubkey-file` (required), `--signature-file` (required),
`--signature-format {hex|base64}`, `--message-file`, and `--context`.

See [`docs/CLI.md`](docs/CLI.md) for the full flag reference and an end-to-end
`new → sign → verify` round-trip.

### `chainpq keyring` — password-encrypted store

Seals the 24-word mnemonic plus the optional BIP-39 passphrase into a file on
disk under a user-chosen KEK. One file per entry at mode `0600`, inside a
`0700` directory. Default path is `$XDG_DATA_HOME/chainpq/keyring/` on Linux/BSD
and `~/Library/Application Support/chainpq/keyring/` on macOS; override with
`--keyring-dir DIR`. Linux, macOS, and BSD only. A directory that already
exists must be owner-only (`chmod 700`); the keyring refuses a more permissive
one instead of changing its mode.

| Command | What it does |
|---------|--------------|
| `keyring add NAME`    | Seal an existing mnemonic (from stdin or `--mnemonic-file`) into a new entry. KEK from stdin or `--kek-env`. |
| `keyring list`        | Metadata-only listing (name, scheme, fingerprint, created_at). No decryption. |
| `keyring show NAME`   | Metadata for one entry. No decryption, no KEK required. |
| `keyring sign NAME`   | Unlock + sign a message with the entry's ML-DSA key. |
| `keyring delete NAME` | Remove an entry file. Requires `--yes`. |

Each entry seals `{mnemonic, bip39_passphrase}` with `Argon2id(KEK)` +
XChaCha20-Poly1305, binds the visible metadata as AEAD additional data (so
tampering fails the tag check at `Load`), writes atomically and fsynced, and
appends one audit line. The full crypto recipe, on-disk format, and threat model
are in [`docs/KEYRING.md`](docs/KEYRING.md).

```bash
# Seal an existing mnemonic.
printf '%s\n%s\n' "$KEK" "$MNEMONIC" | chainpq keyring add primary

# Sign a message with it.
printf '%s\n%s' "$KEK" "$MESSAGE" | chainpq keyring sign primary
```

Exit codes: `0` success, `1` runtime error, `2` usage error, `3` only
`keys verify` for a signature mismatch.

### What the CLI deliberately does **not** do

- No key export / import formats (PEM, JSON, Cosmos keyring exports). The
  mnemonic, the optional BIP-39 passphrase, and the four
  `--scheme/--coin-type/--account/--index` flags **are** the export format:
  all five inputs are required to reproduce the same wallet, and a
  non-empty passphrase that is lost cannot be recovered from the mnemonic
  alone.
- No transaction-signing helpers for specific chains. `keys sign` returns raw
  ML-DSA signatures; chain-specific framing lives in `adapters/*`.
- No TTY prompts for passwords or passphrases. Secrets stay out of the
  terminal history and out of command-line arguments; a password manager or
  an environment variable is the caller's job.

## API overview

| Package | Purpose |
|---------|---------|
| `github.com/Pantani/chainpq` | Root package: stable sentinel errors (`ErrInvalidMnemonic`, `ErrUnsupportedScheme`, `ErrInvalidIndex`, `ErrInvalidSeedLength`, `ErrMLDSAUnavailable`, `ErrVerification`, `ErrWalletDestroyed`) for `errors.Is`. |
| `.../mnemonic` | BIP-39: `NewMnemonic24`, `Validate`, `ToSeed`. |
| `.../derivation` | Non-secret derivation scope: `Params{CoinType, Scheme, Account, Index}`, the `Scheme` registry, and the active ML-DSA schemes `MLDSA44` (200), `MLDSA65` (201), `MLDSA87` (202). Contains no cryptography. |
| `.../experimental/pqhdv010` | The **draft** PQHD v0.1.0 derivation (`DeriveSeed`; `DeriveMLDSA65Seed` is a retained wrapper). All derivation math lives here, behind the `experimental/` path, to signal its draft status. |
| `.../experimental/nearnep649` | A **second, separate** ML-DSA-65 derivation: NEAR's NEP-649 path (SLIP-0010 HMAC-SHA512, master key `"ML-DSA-65 seed"`, `m/44'/397'/<account>'`) via `DeriveMLDSA65Seed`, `DeriveKey`, `DeriveSeed`, plus NEAR's `ml-dsa-65:` string forms. Checked against the pinned upstream raw-seed vectors, not cross-checked against a NEAR wallet; the same mnemonic yields different keys here and on the PQHD path. Not reachable through `wallet` or the CLI. See [`docs/SLIP10-DERIVATIONS.md`](docs/SLIP10-DERIVATIONS.md#near-nep-649). |
| `.../experimental/suiv1853` | A **separate** ML-DSA-65 derivation: **Sui's** native path (SLIP-0010 HMAC-SHA512, master key `"ML-DSA-65 seed"`, `m/94'/784'/<account>'/<change>'/<index>'`) via `DeriveMLDSA65Seed`, `DeriveKey`, `DeriveSeed`, plus the Sui `Address`/`AddressHex` (`Blake2b-256(0x07 ‖ pubkey)`). Pinned to Sui release `mainnet-v1.85.3` and checked against Sui's own CLI keystore vectors, not cross-checked against a live Sui wallet; the same mnemonic yields different keys here and on the PQHD path. No `suiprivkey` encoder (no secret serialization). Not reachable through `wallet` or the CLI. See [`docs/SLIP10-DERIVATIONS.md`](docs/SLIP10-DERIVATIONS.md#sui-mainnet-v1853). |
| `.../internal/slip10mldsa` | Internal shared SLIP-0010 HMAC-SHA512 ML-DSA-65 walk used by the NEAR and Sui derivation packages (not a public API). |
| `.../signature` | ML-DSA wrapper for all three schemes: `NewFromSeed(scheme, xi)`, `(*Key).Sign`, `(*Key).Scheme`, `Verify(scheme, …)`, `Options` (the ML-DSA-65 `NewMLDSA65FromSeed`/`VerifyMLDSA65`/`MLDSA65Key` helpers are deprecated but still work). The only place the `crypto/mldsa` backend is used. |
| `.../wallet` | High-level handle: `Create`, `Restore`, `PublicKey`, `Sign`, `Verify`, `Scheme`, `Fingerprint`, `Destroy`, `String`. |
| `.../keyring` | Password-encrypted on-disk store: `Open`, `OpenWithOptions`, `Store`, `Load`, `Get`, `List`, `Delete`. Seals the mnemonic + optional BIP-39 passphrase under a user-chosen KEK with Argon2id (`golang.org/x/crypto/argon2`) + XChaCha20-Poly1305 (`golang.org/x/crypto/chacha20poly1305`); every operation appends one audit line. See [`docs/KEYRING.md`](docs/KEYRING.md). |
| `.../multisig` | Chain-agnostic k-of-n ML-DSA multisig primitive. ML-DSA has no native aggregation, so a multisig is a *collection* of independent signatures; each adapter's multisig helper documents the byte budget relative to the chain's native signature. |
| `.../cmd/chainpq` | Reference CLI. Two groups: `chainpq keys {new,show,sign,verify}` (stateless) and `chainpq keyring {add,list,show,sign,delete}` (on-disk, encrypted). See [`docs/CLI.md`](docs/CLI.md) and [`docs/KEYRING.md`](docs/KEYRING.md). |
| `.../adapters/<chain>` | Ten chain-isolated submodules (each its own `go.mod`): two Cosmos bridges (`cosmos`, `cosmos-next`) plus eight verify-in-Go prototypes. Pick one, read its README for status + PQ convergence. See [`adapters/README.md`](adapters/README.md). |

## Adapters at a glance

Each adapter is a **separate Go module** so a chain's heavy SDK never leaks
into callers of the library. A root `go build ./...` does not walk into them;
`make gates-all` sweeps the root plus every adapter in one command.

| Adapter | Kind | Chain's PQ direction | On-chain today |
|---------|------|----------------------|----------------|
| [`cosmos/`](adapters/cosmos/README.md)           | **Real signature + key-format + address bridge** (uses the SDK's own `crypto/keys/mldsa65`) | **ML-DSA-65** (convergent) | **No** — bridge, not activation |
| [`cosmos-next/`](adapters/cosmos-next/README.md) | Version-pinned sibling of `cosmos/` for CI matrix across SDK releases | ML-DSA-65 | — |
| [`near/`](adapters/near/README.md)               | Verifier-contract **prototype** + `ml_dsa_verify` host-function model (verify-in-Go) | **ML-DSA-65** mainnet (NEP-645 Final, nearcore v2.13) | Native on mainnet, but **not via this adapter** |
| [`sui/`](adapters/sui/README.md)                 | Verifier-module **prototype** (verify-in-Go)   | **ML-DSA-65** mainnet since 2026-12-09 (flag `0x07`, protocol version 145) | Native on mainnet; this adapter emits Sui's native envelope, address, and multisig formats but verifies only in Go |
| [`stellar/`](adapters/stellar/README.md)         | Contract-verifier **model** (verify-in-Go) | **ML-DSA-44/65/87** host functions on mainnet (CAP-0087, protocol 30) | Verifiable by a Soroban contract, but **not via this adapter**; accounts stay ed25519 |
| [`aptos/`](adapters/aptos/README.md)             | Verifier-module **prototype** (verify-in-Go)   | AIP-137 → **SLH-DSA** (hash-based, not ML-DSA) | No |
| [`solana/`](adapters/solana/README.md)           | Verifier-program **prototype** (verify-in-Go)  | Solana recovery keys → **ML-DSA-44** (different param set) | No |
| [`ethereum/`](adapters/ethereum/README.md)       | Smart-account **prototype** (verify-in-Go)     | EIP-8051 Draft → **ML-DSA-65/87** (chainpq's ML-DSA-65 matches the param set + encoding; not deployed) | No |
| [`substrate/`](adapters/substrate/README.md)     | Signed-extrinsic **prototype** (verify-in-Go)  | Falcon / FN-DSA track (not ML-DSA) | No |
| [`bitcoin/`](adapters/bitcoin/README.md)         | **Purely illustrative** — Bitcoin Script has no ML-DSA path | BIP-360 / BIP-361 are Draft; no PQ scheme chosen | No |

For the fully-sourced parity details per adapter (byte sizes, digest encoding,
limits, vulnerability status) see
[`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md).

## Experimental status

chainpq implements **PQHD v0.1.0**, which has no release tags; it is pinned to a
specific upstream commit recorded in [`docs/DERIVATION.md`](docs/DERIVATION.md)
and `testdata/pqhd-v0.1.0/PROVENANCE.json`. The derivation path, BIP-85 step,
SHAKE256 expansion, and 32-byte `xi` are matched byte-for-byte against the pinned
vectors. If the upstream spec changes, the pin and vectors move together with the
code — never the code alone.

## Limits

- **Not for real funds.** The derivation is a draft and chainpq's own code is
  unaudited. The ML-DSA primitive it calls runs inside the CMVP-validated Go
  Cryptographic Module (FIPS 140-3 certificate #5581) when built with
  `GOFIPS140=v1.26.0` on a toolchain that carries the validated module, but
  chainpq's own derivation, wallet, keyring, and secret handling are themselves
  neither FIPS-validated nor independently audited.
- **No native blockchain interop.** chainpq does **not** make Bitcoin, Ethereum,
  Solana, Cosmos, CometBFT, Substrate/Polkadot, NEAR, Aptos, Sui, or Stellar natively
  accept the ML-DSA-65 keys it generates. A standard Ethereum EOA (secp256k1/ECDSA)
  cannot verify these signatures. The Cosmos adapter is tested for ML-DSA-65
  signature/key-format interoperability **and** account-address derivation
  (`SHA256(pubkey)[:20]` via the SDK's own `mldsa65.PubKey.Address()`) across
  two independent Go modules both pinning cosmos-sdk v0.55.2 (`adapters/cosmos`
  and `adapters/cosmos-next`) —
  byte-level parity for a shared seed, **not** mnemonic-level derivation parity
  and **not** on-chain account activation. The Ethereum, Solana,
  Substrate/Polkadot, NEAR, Aptos, Sui, and Stellar adapters are Go-only
  prototypes: nothing is verified on-chain. Except for Sui's native-format mode
  and Stellar (which signs the message whole), each digest is a prototype
  encoding, not the chain's real signing payload. **NEAR** has shipped native ML-DSA-65
  access keys on mainnet (NEP-645 Final, nearcore v2.13), and **Sui** has accepted
  native ML-DSA-65 accounts on mainnet since 2026-12-09 (signature flag
  `0x07`, protocol version 145) — but these adapters still verify entirely
  in Go, not on-chain. **Stellar** contracts can verify ML-DSA on mainnet
  (CAP-0087, protocol 30), while its accounts still sign with ed25519. Mnemonic-level derivation differs as well:
  on the PQHD path the same BIP-39 mnemonic yields different keys in chainpq
  than in a NEAR or Sui wallet. NEAR's NEP-649 path exists separately in
  `experimental/nearnep649` and Sui's in `experimental/suiv1853` (both
  vector-checked, not wallet-cross-checked). Ethereum, Solana, Substrate/Polkadot, and Aptos do not yet accept
  ML-DSA as a native key type. The Bitcoin adapter is **purely illustrative**: Bitcoin Script has no
  ML-DSA opcode and no way to verify ML-DSA on any network (it would need a new
  soft-fork opcode or a nonexistent covenant), so nothing it produces is
  spendable. See [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md).
- **PQHD is not ERC-8499.** They are separate specifications with different
  derivations and are not interoperable. See
  [`docs/DERIVATION.md`](docs/DERIVATION.md).
- **ML-DSA, not ML-KEM.** chainpq provides signatures (ML-DSA-65), not key
  encapsulation (ML-KEM); ML-KEM is not part of the MVP.
- **Best-effort secret wiping.** `Destroy` zeroes retained buffers, but Go's
  garbage collector may have already copied them, so wiping is best-effort, not
  guaranteed.
- **Keyring is not a hardware wallet.** A keylogger, swap file, or core dump on
  a host compromised right now can read the secrets the keyring touches on the
  next unlock. Argon2id raises the per-guess cost for an offline attacker, but
  a long, high-entropy KEK is still essential.

## Further reading

Start at the documentation map, [`docs/README.md`](docs/README.md), which indexes
everything below.

- [`docs/ROADMAP.md`](docs/ROADMAP.md) — **what is done, what is next
  (prioritized), the per-chain convergence picture, and the hard gate.**
- [`docs/CLI.md`](docs/CLI.md) — the stateless `chainpq keys` CLI reference.
- [`docs/KEYRING.md`](docs/KEYRING.md) — the encrypted on-disk keyring: threat
  model, on-disk format, and `chainpq keyring` subcommand reference.
- [`docs/DERIVATION.md`](docs/DERIVATION.md) — pinned specs, the PQHD derivation
  procedure, and the ML-DSA / ML-KEM / SLH-DSA distinction.
- [`docs/SLIP10-DERIVATIONS.md`](docs/SLIP10-DERIVATIONS.md) — the alternate
  NEAR and Sui SLIP-0010 derivations.
- [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md) — what has actually been
  tested, per adapter.
- [`docs/SECURITY.md`](docs/SECURITY.md) — secret handling, FIPS modes, and
  threat notes.
- [`docs/DEPENDENCIES.md`](docs/DEPENDENCIES.md) — per-module dependencies,
  licenses, and `govulncheck` status.
- [`docs/ASSURANCE.md`](docs/ASSURANCE.md) — the pre-audit internal reviews
  (clean-code audit + focused BIP-32 review).
- [`docs/LIBOQS-INTEROP.md`](docs/LIBOQS-INTEROP.md) — the test-only liboqs
  differential-interop record.
- [`adapters/README.md`](adapters/README.md) — the ten chain-isolated
  adapter submodules, at-a-glance.

## Contributing

Bug reports, feature/adapter proposals, and pull requests are welcome — see
[`.github/CONTRIBUTING.md`](.github/CONTRIBUTING.md) for the development setup,
the quality gates, and the Conventional-Commit / changelog conventions CI
enforces. Please read [`docs/SECURITY.md`](docs/SECURITY.md) first and never use
chainpq keys for real funds. All participation is covered by the
[Code of Conduct](.github/CODE_OF_CONDUCT.md).

## License

Released under the [MIT License](LICENSE).
