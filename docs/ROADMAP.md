# chainpq Roadmap

**Status: v0.1.0-alpha (not yet tagged) — EXPERIMENTAL.** chainpq is a
post-quantum wallet interoperability laboratory built on the **PQHD v0.1.0
draft** derivation. It has **not** been independently audited and must **not**
protect real funds. Its ML-DSA primitive runs inside the CMVP-validated Go
Cryptographic Module (FIPS 140-3 certificate #5581) when built with
`GOFIPS140=v1.26.0` on a certified toolchain (Go 1.27.5 / 1.28+), but chainpq's
own derivation, wallet, and secret handling are neither FIPS-validated nor
audited. See [SECURITY.md](SECURITY.md).

This roadmap is the single source of truth for **what is done, what is next (and
in what order), and the hard gate** that stands before any production use. The
derivation ground truth is [DERIVATION.md](DERIVATION.md); what has actually
been tested is [COMPATIBILITY.md](COMPATIBILITY.md).

---

## 1. What is next, prioritized

Nothing below is scheduled, and all of it sits under the [hard gate](#4-hard-gate-before-any-real-use).
Priority is about sequencing, not commitment: **P0** gates everything else;
**P1** is actionable now and highest-value; **P2** is actionable but deferred by
an external blocker; **P3** is a known gap with a concrete obstacle.

| ID | Next step | Prio | Type | Status / blocker |
|----|-----------|:----:|------|------------------|
| **N1** | **Track PQHD toward v1.0** and re-pin vectors+code as a unit | P0 | Spec / maintenance | Ongoing. No drift as of 2026-12-09 (pinned `c98c938`, 0 tags). One open upstream issue could change derivation if accepted. |
| **N2** | **Cosmos SDK BIP-85 convergence** (cosmos-sdk PR #26872) | P1 | Integration / track | PR open, now derives on chainpq's **exact** PQHD path. When it merges + ships: add `adapters/cosmos` parity cross-check and flip the "mnemonic-level diverges" caveat. |
| **N3** | **Sui native-format mode** for `adapters/sui` | P1 | Feature (adapter) | Actionable — Sui ML-DSA-65 is live on mainnet (2026-12-09, protocol 145). Add Sui's own digest, signature envelope, address, and upgraded multisig encoding, each pinned from a tagged release first. |
| **N4** | **Pre-audit hardening** (statistical timing tests for the derivation path, etc.) | P1 | Assurance | Toward the hard gate; see [SECURITY.md](SECURITY.md) side-channel posture. |
| **N5** | **Stellar verify-in-Go prototype** (CAP-0087, Soroban) | P2 | Feature (new adapter) | Actionable — protocol 30 live since 2026-11-23; interface pinnable. Contract-verifier-shaped (no native account signer). Pin host-function signatures/digest from `stellar/stellar-protocol` first. |
| **N6** | **Ethereum EIP-8355 adapter re-point** (ML-DSA-65 at `0x13`) | P2 | Track → feature | Deferred: EIP-8355 is Draft. Key format already matches (compressed FIPS 204). Re-point only when an EIP reaches Review/Last Call with a stable encoding. |
| **N7** | **Signing sigGen known-answer coverage** | P3 | Test hardening | Blocked: NIST ACVP sigGen cases carry only the expanded private key; `crypto/mldsa` imports the 32-byte seed only. sigVer is already pinned. |

**Explicitly out of scope** (not near-term, each for a structural reason):

- **ML-KEM (FIPS 203) key establishment** — chainpq is a *signature* library.
  The backend is no longer a blocker (`crypto/mlkem` is in the stdlib, Go 1.26+,
  and the PQHD registry already defines ML-KEM indices); only a product decision
  gates it, and that decision is "no."
- **SLH-DSA (FIPS 205)** and the hash-based chains that need it — blocked on a
  `crypto/slhdsa` stdlib backend that does not exist in Go 1.27. chainpq
  hand-rolls no cryptography.
- **Signature aggregation** — ML-DSA has no native aggregation, so every chainpq
  multisig is a k-of-n *collection* of independent signatures that grows
  linearly with the signer count. True aggregation needs a different primitive.

---

## 2. What is done (alpha scope)

Everything below ships with ≥90% per-package coverage, strict complexity budgets
(cyclomatic ≤6, cognitive ≤8), race-clean tests, fuzzing with a persisted
corpus, and parity against the pinned official vectors. The one exception to the
coverage threshold is the reference CLI (`cmd/chainpq`), a thin shim the
coverage gate excludes by design (0%); its logic lives in the library packages
below, which meet the threshold.

**Core library**

- **BIP-39 mnemonic** (`mnemonic`): 24-word generation from `crypto/rand`,
  NFKD-normalized validation (wordlist + checksum), PBKDF2-HMAC-SHA512 seed.
  Validated against the Trezor BIP-39 vectors.
- **PQHD v0.1.0 derivation** (`experimental/pqhdv010`): the draft path
  `m/83696968'/505153'/<coin>'/<scheme>'/<account>'/<index>'`, BIP-85 entropy
  (`HMAC-SHA512(key="bip-entropy-from-k", k)`), `SHAKE256(entropy)[0:32]` → a
  32-byte `xi`. Byte-for-byte parity with the pinned PQHD v0.1.0 vectors.
  Derivation lives only here, behind the version-named `experimental/` path.
- **ML-DSA signatures** (`signature`): FIPS 204 sign/verify for ML-DSA-44/65/87
  over the stdlib `crypto/mldsa` backend (Go 1.27+), behind a small stable API.
  No primitive is hand-rolled.
- **High-level wallet** (`wallet`): `Create` / `Restore` / `Sign` / `Verify` /
  `Scheme` / `Fingerprint` / `Destroy`; deterministic restoration; public
  fingerprint from the public key only; best-effort secret wiping.
- **Encrypted keyring** (`keyring`): Argon2id + XChaCha20-Poly1305, AEAD-bound
  metadata, atomic+fsynced writes, per-operation audit log, per-OS paths
  (Linux/macOS/BSD). See [KEYRING.md](KEYRING.md).
- **Reference CLI** (`cmd/chainpq`): `keys` (stateless) + `keyring` (encrypted).
  Secrets never come from command-line arguments. See [CLI.md](CLI.md).
- **Threshold multisig (k-of-n, ML-DSA-65)**: a chain-agnostic primitive
  (`multisig/`) plus five adapter bridges — Cosmos natively over the SDK's
  `LegacyAminoPubKey`, and verify-in-Go prototypes on Sui/Aptos/NEAR/Solana.
  Each is a linear collection of independent signatures (no aggregation).

**Alternate derivations** (separate capabilities, never altering PQHD; the same
mnemonic yields *different* keys on each path; derivation-only, under the hard
gate). See [SLIP10-DERIVATIONS.md](SLIP10-DERIVATIONS.md).

- **NEAR NEP-649** (`experimental/nearnep649`): SLIP-0010 HMAC-SHA512 at
  `m/44'/397'/<account>'`, checked against pinned upstream raw-seed vectors.
- **Sui** (`experimental/suiv1853`): SLIP-0010 at
  `m/94'/784'/<account>'/<change>'/<index>'` + Sui address, pinned to Sui release
  `mainnet-v1.85.3`, checked against Sui's own CLI keystore vectors. Shares one
  SLIP-0010 core with NEAR in `internal/slip10mldsa`.

**Adapters** (nine chain-isolated submodules, each its own `go.mod`): two Cosmos
ML-DSA-65 bridges (`cosmos`, `cosmos-next`, both @ `cosmos-sdk v0.55.2`) that do
real signature/key-format + ADR-28 address derivation across two module graphs,
plus seven verify-in-Go prototypes (Ethereum, Solana, Substrate, NEAR, Aptos,
Sui, Bitcoin). Cosmos is derivation/format parity; the rest are integration
experiments, **not** protocol activation. See [adapters/README.md](../adapters/README.md)
and the per-adapter detail in [COMPATIBILITY.md](COMPATIBILITY.md).

**Hardening & supply chain**: benchmarks, extended fuzzing, `govulncheck` across
all ten modules (root now **0**; the 26 prior advisories were all
non-reachable — flagged in required-but-uncalled modules, not an active risk —
and were cleared by dropping `btcd`/`btcutil` for an in-tree hardened BIP-32,
reviewed in [ASSURANCE.md](ASSURANCE.md)), dependency/license review
([DEPENDENCIES.md](DEPENDENCIES.md)), CI matrix (Linux + macOS), and a
test-only liboqs differential oracle ([LIBOQS-INTEROP.md](LIBOQS-INTEROP.md)).

---

## 3. Per-chain PQ scheme alignment (read the prototypes honestly)

This section is the single source for chainpq's convergence picture; the README
and COMPATIBILITY tables point here. Every adapter emits **ML-DSA-65** (scheme
201) because that is what chainpq derives — but the chains diverge by *which*
post-quantum scheme they adopt, and only a few converge. **A prototype adapter
existing for a chain does not mean that chain will natively verify a chainpq
key.** _(Native-PQ status re-verified 2026-12-09 against each project's own
releases and live network state.)_

| Upstream scheme | Chains moving toward it | Relationship to chainpq |
|-----------------|-------------------------|-------------------------|
| **ML-DSA-65** (chainpq's) | Cosmos SDK (`mldsa65` key types) · NEAR (native access keys, **live on mainnet**, NEP-645) · Sui (native, **live on mainnet** since 2026-12-09, protocol 145, standalone + in the upgraded multisig format) | **convergent** — where a chainpq ML-DSA-65 key is or will be natively verifiable |
| **ML-DSA-44 / 65 / 87** (Ethereum precompiles) | Ethereum (EIP-8051 / EIP-8164 target ML-DSA-44; **EIP-8355** Draft 2026-07-30 proposes all three at `0x12`/`0x13`/`0x14`) | all Draft; EIP-8355's `0x13` uses the **compressed FIPS 204 encoding chainpq already emits** (1952-byte ML-DSA-65), so the remaining blocker is Draft status, **not** key format |
| **Hash-based / SLH-DSA / FN-DSA** | Aptos (AIP-137 = SLH-DSA), Polkadot, Sui vault track (SLH-DSA), Bitcoin PQ candidates | chainpq does not implement these (blocked on a Go stdlib backend) |

**The genuine convergence bets are Cosmos, NEAR, and Sui.** NEAR and Sui verify
native ML-DSA-65 on mainnet today; the Sui adapter is still a verify-in-Go
prototype and does not emit Sui's native envelope or address (that is **N3**).
The Bitcoin/Solana/Substrate/Aptos adapters stay **illustrative** — their chains
target a different parameter set, or no PQ signature path at all.

### Derivation families

There is no single cross-chain mnemonic standard for ML-DSA. Two families exist:

- **SLIP-0010-style** (HMAC-SHA512, master key `"ML-DSA-65 seed"`): NEAR
  (NEP-649) and Sui. Its generic SLIP text is still an open upstream proposal.
- **PQHD / BIP-85**: chainpq's default, and the unmerged Cosmos SDK PR #26872.

chainpq keeps PQHD as default behind `experimental/pqhdv010` and implements a
chain's native derivation only as a separate version-named package
(`experimental/nearnep649`, `experimental/suiv1853`).

### Integration scales by adapter family, not by chain

The ML-DSA-convergent targets cluster into a few families, and chainpq's
adapters already model each family's shape — so a newly-convergent chain is
usually an incremental extension, not a greenfield build. (Landscape
cross-checked 2026-12-08; each chain still needs its own primary-source
confirmation and sits under the hard gate.)

| Family (adapter shape) | Further convergent chains | Reuse |
|------------------------|---------------------------|-------|
| **Cosmos SDK** (`adapters/cosmos`) | Injective, Celestia (ADR-035), Sei (SIP-5, ML-DSA-44); Cosmos Hub Gaia v29.2.0 verifies ML-DSA-65 *counterparty* IBC headers (not Hub tx signing) | High — format/address bridge transfers; HRP + maturity differ per chain |
| **EVM precompile** (`adapters/ethereum`, EIP-8355) | Polygon (ML-DSA-65 devnet), BNB (ML-DSA-44 PoC), Monad, Ethereum Classic (ECIP-1122) | High — same digest/encoding; all gated on EIP-8355 leaving Draft (**N6**) |
| **Move native** (`adapters/sui`) | Sui is the ML-DSA-65 member; Aptos (AIP-137) is SLH-DSA, non-convergent | Sui mnemonic parity **delivered**; native-format mode is the lead candidate (**N3**) |
| **Standalone native** | NEAR (live); **Stellar** (Soroban, CAP-0087) | Stellar is a new-adapter candidate (**N5**) — contract-verifier-shaped, no chain-defined tx digest |

**Watch-only** (a proposal is moving but not stable enough to act): XRPL
(ML-DSA-44 "Quantum" amendment, ~2028), Tezos (ML-DSA-44 Quantumnet testnet),
Cardano (CIP-0206 draft), BNB (PoC).

**Non-convergent by scheme** (need a Go stdlib backend chainpq will not
hand-roll): Algorand (Falcon-1024), QRL (XMSS → SLH-DSA), Nervos CKB / Arc /
Quranium (SLH-DSA), Aptos (SLH-DSA, AIP-137), Bitcoin (BIP-360 Draft, no verify
opcode), Solana (no native path), Polkadot/Substrate (no ML-DSA `MultiSignature`
variant), Hedera / TRON / XDC (FN-DSA/Falcon).

---

## 4. Hard gate before any real use

**Independent security audit required.** chainpq must not protect real funds,
production keys, or anything of value until **all three** hold:

1. the PQHD derivation it targets reaches a **stable (v1.0, non-draft) release**,
2. the implementation passes an **independent, third-party security audit**, and
3. the release notes **drop the EXPERIMENTAL marker**.

Using a standard-library primitive (`crypto/mldsa`) does **not** make the
surrounding system validated or audited: the Go Cryptographic Module's CMVP
validation (FIPS 140-3 certificate #5581) covers the ML-DSA primitive, not
chainpq's derivation, wallet, keyring, or secret handling. Until all three hold,
treat every chainpq release as experimental. Keys are **not stable across draft
revisions** — any PQHD re-pin (N1) is a coordinated unit (code + spec text +
vectors + `PROVENANCE.json` + CHANGELOG) landed in one PR, never a bare commit
bump.
