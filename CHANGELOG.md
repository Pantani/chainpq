# Changelog

All notable changes to chainpq are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); chainpq aims to follow
[Semantic Versioning](https://semver.org/) once it leaves the experimental
`v0.x` line.

## [Unreleased]

### Changed

- **Supply-chain cleanup: removed the `btcd` BIP-32 dependency.** The PQHD path
  is hardened at every level, so the leaf secp256k1 key is derived in-tree
  (`experimental/pqhdv010/bip32.go`) over the standard-library `crypto/hmac` +
  `crypto/sha512`, delegating only the scalar addition modulo the group order to
  the reviewed `decred/dcrd/dcrec/secp256k1/v4` (`ModNScalar`). No curve point
  math is performed and none is hand-rolled. `btcsuite/btcd` and
  `btcsuite/btcd/btcutil` (`hdkeychain`, `chaincfg`) are gone. Derivation output
  is byte-for-byte identical to the previous implementation — verified against
  the pinned PQHD v0.1.0 vectors and every per-layer intermediate.

### Security

- **`govulncheck` root module: 26 → 0.** All 26 non-reachable advisories lived
  in a single stale transitive module, `golang.org/x/crypto@v0.0.0-20200622213623`
  (June 2020), that `btcd/btcutil` dragged into the graph. Removing btcd drops it
  entirely; the root module's `go.mod` now has **no indirect requirements** and
  root `go.sum` records only the two direct modules. The Cosmos
  adapter's 3 non-reachable advisories are unchanged (confined to the
  `cosmos-sdk` graph). See [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md).

## [v0.1.0-alpha] — 2026-12-06

> **EXPERIMENTAL — DO NOT USE FOR REAL FUNDS.**
>
> - The derivation targets the **PQHD v0.1.0 draft**, pinned at
>   `github.com/pqdh/pqhd` commit
>   `c98c9389875e280a6726edb57a62b8b58859bd18` (no release tags exist upstream;
>   the commit hash is the only pin). The draft is **non-final** and keys are
>   **not stable** across draft revisions until PQHD v1.0.
> - chainpq has had **no independent security audit**.
> - chainpq is **not FIPS-certified**. Using the standard-library `crypto/mldsa`
>   backend does not make the surrounding system validated or audited.
> - **Not for real funds, production keys, or anything of value.** See
>   [docs/SECURITY.md](docs/SECURITY.md) and [docs/ROADMAP.md](docs/ROADMAP.md).

### Added

- **BIP-39 mnemonic** (`mnemonic`): 24-word generation from `crypto/rand`,
  NFKD validation (wordlist + checksum), and PBKDF2-HMAC-SHA512 seed derivation;
  parity with the pinned Trezor BIP-39 English vectors.
- **PQHD v0.1.0 derivation** (`experimental/pqhdv010`): the draft hardened path
  `m/83696968'/505153'/<coin_type>'/201'/<account>'/<index>'`, BIP-85 entropy,
  and `SHAKE256(entropy)[0:32]` to a 32-byte `xi`; byte-for-byte parity with the
  pinned PQHD v0.1.0 vectors (scheme 201, ML-DSA-65).
- **ML-DSA-65 signatures** (`signature`): FIPS 204 sign/verify over
  `crypto/mldsa` (Go 1.27+) behind a small, stable API; no primitive is
  hand-rolled.
- **High-level wallet** (`wallet`): `Create` / `Restore` / `Sign` /
  `Fingerprint` / `Destroy`, deterministic restoration, public-key-only
  fingerprint, and best-effort secret wiping.
- **Blockchain adapters** (prototype, isolated submodules): Cosmos SDK v0.55
  ML-DSA-65 compatibility adapter and an Ethereum smart-account prototype
  adapter.
- **Hardening (this release):** per-package benchmarks (generation, derivation,
  signing, verification, wallet lifecycle); extended fuzzing with persisted
  corpus; `govulncheck` across all three modules; verified dependency/license
  inventory ([docs/DEPENDENCIES.md](docs/DEPENDENCIES.md)); a responsible-
  disclosure process ([docs/SECURITY.md](docs/SECURITY.md)); a roadmap
  ([docs/ROADMAP.md](docs/ROADMAP.md)); and a Linux + macOS CI workflow.
- Coverage enforcement now **fails** the build for any library package below
  90%, while excluding the `examples/*` main packages (0% by design, exercised
  through the e2e layer).

### Security / known limitations

- Deterministic derivation: anyone with the mnemonic, passphrase, and params
  reproduces the keys. No secret (mnemonic, passphrase, seed, `xi`, private key)
  appears in any log, error, `String()`, or serialization.
- Memory wiping is best-effort only; Go's GC may copy backing arrays, and Go
  strings cannot be wiped.
- ML-DSA-65 uses a 1952-byte public key and 3309-byte signature, affecting
  transaction size, gas, blocks, and networking in any integration.
- `govulncheck`: 0 reachable vulnerabilities in all three modules; 26 advisories
  sit in unused transitive btcd modules (root) and 3 in the Cosmos adapter's
  graph, none called. See [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md).

[v0.1.0-alpha]: https://github.com/Pantani/chainpq/releases/tag/v0.1.0-alpha
