# chainpq Dependencies

chainpq keeps its dependency surface deliberately small and never hand-rolls a
cryptographic primitive (see [SECURITY.md](SECURITY.md)). This document lists
every **direct** dependency per module, its license, and why it is used.
Licenses were read from the Go module cache (`go env GOMODCACHE`), not assumed.

This inventory covers the **eleven** shipped Go modules:

- the **root** library module `github.com/Pantani/chainpq`, and
- ten isolated blockchain-adapter submodules under `adapters/`: `cosmos`,
  `cosmos-next`, `ethereum`, `bitcoin`, `near`, `aptos`, `sui`, `substrate`,
  `solana`, and `stellar`.

A twelfth module, the test-only `interop/liboqs`, is committed but out of
scope here (see the note below).

The adapters are separate modules on purpose: their dependency graphs (heavy for
the Cosmos pair, tiny or empty for the rest) stay out of the core library, so a
plain `go get github.com/Pantani/chainpq` pulls only the small core set below.
Each adapter wires the core library in with a local `replace
github.com/Pantani/chainpq => ../..`. The core module is published, but the
adapters are not, so consumers outside this repository add their own `replace`.

A committed **test-only** module, `interop/liboqs`, exists for the liboqs
differential-oracle harness (see [LIBOQS-INTEROP.md](LIBOQS-INTEROP.md)). It is
never imported by the shipped library, its only direct requirement is the core
via a local `replace`, and it is **excluded** from the per-module inventory
below.

`interop/soroban` and `interop/nearvm` are also test-only and excluded. They are
Rust crates, not Go modules, and their dependencies (`soroban-sdk`,
`near-vm-runner`, and what those need, pinned in each `Cargo.lock`) are fetched
only when those checks run, by hand or in the weekly `Contract checks` workflow.
`govulncheck` does not cover them.

## Core library (root module)

| Dependency | Version | License | Why it is used |
|------------|---------|---------|----------------|
| `golang.org/x/text` | v0.45.0 | BSD-3-Clause | NFKD normalization of the BIP-39 mnemonic and passphrase (`unicode/norm`), required for spec-correct seed derivation. |
| `github.com/decred/dcrd/dcrec/secp256k1/v4` | v4.4.1 | ISC | Constant-time secp256k1 scalar arithmetic (`ModNScalar`) for the hardened BIP-32 leaf derivation. The PQHD path is hardened at every level, so chainpq derives it in-tree over the standard-library `crypto/hmac` + `crypto/sha512` (`experimental/pqhdv010/bip32.go`) and delegates only the scalar addition modulo the group order to this reviewed, dependency-light library; **no curve/field point math is performed and none is hand-rolled**. This replaced `btcsuite/btcd` + `btcutil/hdkeychain` (see the govulncheck note below). |
| `golang.org/x/crypto` | v0.62.0 | BSD-3-Clause | Two subpackages used by the keyring: `golang.org/x/crypto/argon2` supplies the memory-hard Argon2id KDF that stretches the keyring KEK into a 32-byte DEK, and `golang.org/x/crypto/chacha20poly1305` supplies the XChaCha20-Poly1305 AEAD that seals the stored mnemonic + BIP-39 passphrase. Both are reviewed by the Go team and widely deployed; neither introduces a transitive module requirement in root `go.sum` beyond `x/sys` (indirect, for syscall glue the argon2 backend uses via `x/crypto`). |

The root module adds **one** indirect requirement of its own beyond the three
direct modules above: `golang.org/x/sys` (BSD-3-Clause, transitive of
`x/crypto`). `go.mod` lists the three direct modules and that single
`// indirect` entry; root `go.sum` records hashes only for those four —
chainpq compiles no package outside them. `decred secp256k1/v4` does declare
one requirement of its own, `github.com/decred/dcrd/crypto/blake256` v1.1.0
(ISC), so that module stays in the build list (`go list -m all`); but it
backs Schnorr/ECDSA signing, which chainpq never imports, so no package from
it is built and it carries no entry in root `go.sum`.

**Standard library (no dependency added):** ML-DSA-44/65/87 come from
`crypto/mldsa` (Go 1.27+); PBKDF2/SHA/SHAKE/HMAC/entropy come from
`crypto/pbkdf2`, `crypto/sha256`, `crypto/sha512`, `crypto/sha3`,
`crypto/hmac`, and `crypto/rand`. chainpq deliberately does **not** add
CIRCL: the standard library backend is sufficient for ML-DSA and the
plan forbids carrying both without a concrete need for an alternative
backend.

## Cosmos adapters (`adapters/cosmos` and `adapters/cosmos-next`, submodules)

Two submodules exercise the same adapter surface across **two independent Go
module graphs**, so CI verifies API / release stability on every build. Both
currently pin `cosmos-sdk v0.55.2` — the latest release that exposes
`crypto/keys/mldsa65`; when a newer release adds the package, `adapters/cosmos`
tracks it first while `adapters/cosmos-next` holds the previous release,
re-establishing the cross-SDK-version matrix. The two modules are otherwise
identical in dependency shape.

| Module | Dependency | Version | License | Why it is used |
|--------|------------|---------|---------|----------------|
| `adapters/cosmos` | `github.com/cosmos/cosmos-sdk` | v0.55.2 | Apache-2.0 | Supplies the ML-DSA-65 key types (`crypto/keys/mldsa65`), ADR-28-style account-address derivation (`mldsa65.PubKey.Address()`), native threshold multisig (`crypto/keys/multisig`, `LegacyAminoPubKey`) for the k-of-n wiring, and cross-verifies signatures in both directions. It does not produce canonical sign-bytes: callers supply the protocol sign-bytes. |
| `adapters/cosmos` | `github.com/Pantani/chainpq` | (local `replace`) | — | The core library. |
| `adapters/cosmos-next` | `github.com/cosmos/cosmos-sdk` | v0.55.2 | Apache-2.0 | Same adapter surface pinned through a **second, independent Go module graph**, so API / release stability is exercised in CI. Will hold the previous release when `adapters/cosmos` moves to a newer `mldsa65`-exposing SDK. |
| `adapters/cosmos-next` | `github.com/Pantani/chainpq` | (local `replace`) | — | The core library. |

The Cosmos SDK drags in a large transitive graph (cometbft, cosmos-db, pebble,
gogoproto, circl, blst, and more). These are the SDK's own dependencies and
carry their own licenses; they are confined to these two submodules and never
reach the core library or any other adapter.

## Hashing adapters (`adapters/ethereum`, `adapters/sui`, `adapters/substrate`)

Each of these adds exactly one third-party dependency —
`golang.org/x/crypto` — for a single hash function, plus its transitive
`golang.org/x/sys`.

| Module | Dependency | Version | License | Why it is used |
|--------|------------|---------|---------|----------------|
| `adapters/ethereum` | `golang.org/x/crypto` | v0.62.0 | BSD-3-Clause | Keccak-256 (`crypto/sha3`) for the Ethereum smart-account prototype's sign-bytes. |
| `adapters/sui` | `golang.org/x/crypto` | v0.62.0 | BSD-3-Clause | BLAKE2b-256 (`crypto/blake2b`) for the Sui Move-verifier prototype's intent-prefixed digest. |
| `adapters/substrate` | `golang.org/x/crypto` | v0.62.0 | BSD-3-Clause | BLAKE2b (`crypto/blake2b`) for the Substrate signed-extrinsic prototype's payload hash. |
| (all three) | `golang.org/x/sys` | v0.51.0 (indirect) | BSD-3-Clause | Transitive dependency of `x/crypto`. |
| (all three) | `github.com/Pantani/chainpq` | (local `replace`) | — | The core library. |

## Core-only adapters (`adapters/bitcoin`, `adapters/near`, `adapters/aptos`, `adapters/solana`, `adapters/stellar`)

These five prototypes add **no third-party dependency at all**. Each `go.mod`
requires only the core module `github.com/Pantani/chainpq` (via the local
`replace`); every hash they need comes from the Go standard library
(`crypto/sha256`, `crypto/sha3`). They are the cheapest adapters in the
repository to audit.

| Module | Direct third-party deps | Core library |
|--------|-------------------------|--------------|
| `adapters/bitcoin` | none | `github.com/Pantani/chainpq` (local `replace`) |
| `adapters/near` | none | `github.com/Pantani/chainpq` (local `replace`) |
| `adapters/aptos` | none | `github.com/Pantani/chainpq` (local `replace`) |
| `adapters/solana` | none | `github.com/Pantani/chainpq` (local `replace`) |
| `adapters/stellar` | none | `github.com/Pantani/chainpq` (local `replace`) |

## `govulncheck` status

Measured with `govulncheck ./...` per module (Go 1.27.4, re-run 2026-12-07;
`adapters/stellar` with Go 1.27.5 on 2026-12-15). The
key metric is **reachable** (called) vulnerabilities: all eleven modules have
**0**.

| Module | Reachable (called) | In imported packages | In required modules (not called) |
|--------|--------------------|----------------------|----------------------------------|
| root `chainpq` | **0** | 0 | **0** |
| `adapters/cosmos` | **0** | 0 | 3 |
| `adapters/cosmos-next` | **0** | 0 | 3 |
| `adapters/ethereum` | **0** | 0 | 0 |
| `adapters/bitcoin` | **0** | 0 | 0 |
| `adapters/near` | **0** | 0 | 0 |
| `adapters/aptos` | **0** | 0 | 0 |
| `adapters/sui` | **0** | 0 | 0 |
| `adapters/substrate` | **0** | 0 | 0 |
| `adapters/solana` | **0** | 0 | 0 |
| `adapters/stellar` | **0** | 0 | 0 |

**Root — now clean (was 26).** Before this cleanup, the root module reported 26
advisories "in modules you require, but your code doesn't appear to call." All
26 were in a single stale module — `golang.org/x/crypto@v0.0.0-20200622213623`
(June 2020) — that `btcsuite/btcd/btcutil` pulled transitively into the graph.
None was reachable from chainpq, so this was a supply-chain surface, not an
active risk. Removing btcd/btcutil in favor of the hardened-only BIP-32
derivation described above drops that stale `x/crypto` (and the rest of the btcd
graph) entirely, taking the root module's count from 26 to **0**. That in-tree
BIP-32 is the only hand-rolled key-combination code in chainpq; it has a focused
correctness/secret-handling review and dedicated scalar-path fuzzers — see
[ASSURANCE.md](ASSURANCE.md#2-bip-32-focused-review-2026-12-06). The `adapters/cosmos` entries are a pruned
transitive `go.sum` hash of `cosmos-sdk`'s module graph (`go mod why` confirms
no btcd package is imported), confined to that submodule.

**Cosmos and Cosmos-next — the 3 entries each.** Isolated transitive advisories
in the Cosmos SDK's dependency graph, none reachable from either adapter's
called code; they are confined to the `adapters/cosmos*` submodules. The three
entries are:

| ID | Module | Note |
|----|--------|------|
| GO-2025-3442 | cometbft v0.40.0 | blocksync DoS; fixed in v1.0.1. Not called |
| GO-2023-1881 | cosmos-sdk v0.55.2 | x/crisis ConstantFee; no fix published. Not called |
| GO-2023-1821 | cosmos-sdk v0.55.2 | x/crisis chain-halt; no fix published. Not called |

(These are the same three entries re-tabulated from `docs/COMPATIBILITY.md`, so
this dependency doc is self-contained for a supply-chain review.)

**Ethereum, Sui, Substrate, Bitcoin, NEAR, Aptos, Solana, Stellar — all clean.** No
vulnerabilities found at any level: 0 called, 0 in imported packages, 0 in
required modules. The three `x/crypto` adapters pull only the hashing package;
the five core-only adapters pull nothing beyond the core
module, which has had internal reviews only, not an independent audit (see
[ASSURANCE.md](ASSURANCE.md)).

A clean reachable count is not a safety guarantee. chainpq is pre-audit and
experimental; see [SECURITY.md](SECURITY.md).
