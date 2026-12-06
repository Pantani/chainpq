# chainpq Dependencies

chainpq keeps its dependency surface deliberately small and never hand-rolls a
cryptographic primitive (see [SECURITY.md](SECURITY.md)). This document lists
every **direct** dependency per module, its license, and why it is used.
Licenses were read from the Go module cache (`go env GOMODCACHE`), not assumed.

The repository is three Go modules:

- the **root** library module `github.com/Pantani/chainpq`,
- the **Cosmos** adapter `adapters/cosmos` (isolated submodule), and
- the **Ethereum** adapter `adapters/ethereum` (isolated submodule).

The adapters are separate modules on purpose: their heavy dependency graphs stay
out of the core library, so a plain `go get github.com/Pantani/chainpq` pulls
only the small core set below.

## Core library (root module)

| Dependency | Version | License | Why it is used |
|------------|---------|---------|----------------|
| `golang.org/x/text` | v0.44.0 | BSD-3-Clause | NFKD normalization of the BIP-39 mnemonic and passphrase (`unicode/norm`), required for spec-correct seed derivation. |
| `github.com/decred/dcrd/dcrec/secp256k1/v4` | v4.4.1 | ISC | Constant-time secp256k1 scalar arithmetic (`ModNScalar`) for the hardened BIP-32 leaf derivation. The PQHD path is hardened at every level, so chainpq derives it in-tree over the standard-library `crypto/hmac` + `crypto/sha512` (`experimental/pqhdv010/bip32.go`) and delegates only the scalar addition modulo the group order to this reviewed, dependency-light library; **no curve/field point math is performed and none is hand-rolled**. This replaced `btcsuite/btcd` + `btcutil/hdkeychain` (see the govulncheck note below). |

The root module adds **no indirect requirements of its own**: `go.mod` lists
only the two direct modules above with no `// indirect` entries, and root
`go.sum` records hashes only for those two — chainpq compiles no package outside
them. `decred secp256k1/v4` does declare one requirement of its own,
`github.com/decred/dcrd/crypto/blake256` v1.1.0 (ISC), so that module stays in
the build list (`go list -m all`); but it backs Schnorr/ECDSA signing, which
chainpq never imports, so no package from it is built and it carries no entry in
root `go.sum`.

**Standard library (no dependency added):** ML-DSA-65 comes from `crypto/mldsa`
(Go 1.27+); PBKDF2/SHA/SHAKE/HMAC/entropy come from `crypto/pbkdf2`,
`crypto/sha256`, `crypto/sha512`, `crypto/sha3`, `crypto/hmac`, and
`crypto/rand`. chainpq deliberately does **not** add CIRCL: the standard library
backend is sufficient and the plan forbids carrying both without a concrete need
for an alternative backend.

## Cosmos adapter (`adapters/cosmos`, submodule)

| Dependency | Version | License | Why it is used |
|------------|---------|---------|----------------|
| `github.com/cosmos/cosmos-sdk` | v0.55.2 | Apache-2.0 | Supplies the ML-DSA-65 key types (`crypto/keys/mldsa65`) and cross-verifies signatures in both directions. It does not produce canonical sign-bytes: callers supply the protocol sign-bytes. |
| `github.com/Pantani/chainpq` | (local `replace`) | — | The core library, wired in via a local `replace` directive. The module is not published, so consumers outside this repository add their own `replace`. |

The Cosmos SDK drags in a large transitive graph (cometbft, cosmos-db, pebble,
gogoproto, circl, and more). These are the SDK's own dependencies and carry
their own licenses; they are confined to this submodule and never reach the core
library.

## Ethereum adapter (`adapters/ethereum`, submodule)

| Dependency | Version | License | Why it is used |
|------------|---------|---------|----------------|
| `golang.org/x/crypto` | v0.59.0 | BSD-3-Clause | Keccak-256 hashing for the Ethereum smart-account prototype's sign-bytes. |
| `golang.org/x/sys` | v0.50.0 (indirect) | BSD-3-Clause | Transitive dependency of `x/crypto`. |
| `github.com/Pantani/chainpq` | (local `replace`) | — | The core library, wired in via a local `replace` directive. |

## `govulncheck` status

Measured with `govulncheck ./...` per module (Go 1.27.4). The key metric is
**reachable** (called) vulnerabilities: all three modules have **0**.

| Module | Reachable (called) | In imported packages | In required modules (not called) |
|--------|--------------------|----------------------|----------------------------------|
| root `chainpq` | **0** | 0 | **0** |
| `adapters/cosmos` | **0** | 0 | 3 |
| `adapters/ethereum` | **0** | 0 | 0 |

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
[BIP32-REVIEW.md](BIP32-REVIEW.md). The
`adapters/cosmos` entries are unchanged: btcd remains only as a pruned
transitive `go.sum` hash of `cosmos-sdk`'s module graph (`go mod why` confirms
no btcd package is imported), confined to that submodule.

**Cosmos — the 3 entries.** Isolated transitive advisories in the Cosmos SDK's
dependency graph, none reachable from the adapter's called code. They are
confined to the `adapters/cosmos` submodule.

**Ethereum.** Clean: no vulnerabilities found.

A clean reachable count is not a safety guarantee. chainpq is pre-audit and
experimental; see [SECURITY.md](SECURITY.md).
