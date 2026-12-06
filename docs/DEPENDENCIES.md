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
| `github.com/btcsuite/btcd` | v0.24.2 | ISC | Reviewed BIP-32 HD derivation (`btcutil/hdkeychain`, `chaincfg`) for the hardened PQHD path; no curve math is hand-rolled. |
| `github.com/btcsuite/btcd/btcutil` | v1.1.6 | ISC | `hdkeychain` extended-key type used for the BIP-32 leaf derivation. |

Transitive (indirect) modules pulled in by the above, all **ISC** or
**BSD-3-Clause**:

| Indirect module | Version | License |
|-----------------|---------|---------|
| `github.com/btcsuite/btcd/btcec/v2` | v2.1.3 | ISC |
| `github.com/btcsuite/btcd/chaincfg/chainhash` | v1.1.0 | ISC |
| `github.com/decred/dcrd/dcrec/secp256k1/v4` | v4.0.1 | ISC |
| `golang.org/x/crypto` | (indirect, via btcd) | BSD-3-Clause |
| `golang.org/x/sys` | (indirect) | BSD-3-Clause |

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
| root `chainpq` | **0** | 0 | 26 |
| `adapters/cosmos` | **0** | 0 | 3 |
| `adapters/ethereum` | **0** | 0 | 0 |

**Root — the 26 entries.** These are advisories in modules the btcd BIP-32
dependency pulls into the graph but whose vulnerable symbols chainpq never
calls; `govulncheck` reports them under "modules you require, but your code
doesn't appear to call." They are **not reachable** from chainpq and do not
affect the derivation. They are a supply-chain surface to shrink, not an active
risk: trimming or replacing the btcd BIP-32 dependency with a lighter, reviewed
alternative is tracked in [ROADMAP.md](ROADMAP.md).

**Cosmos — the 3 entries.** Isolated transitive advisories in the Cosmos SDK's
dependency graph, none reachable from the adapter's called code. They are
confined to the `adapters/cosmos` submodule.

**Ethereum.** Clean: no vulnerabilities found.

A clean reachable count is not a safety guarantee. chainpq is pre-audit and
experimental; see [SECURITY.md](SECURITY.md).
