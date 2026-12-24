# chainpq Roadmap

**Status: alpha (`v0.x`) — EXPERIMENTAL.** The latest release is `v0.2.0`
(2026-12-16); see [CHANGELOG.md](../CHANGELOG.md) for what has shipped. chainpq is a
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

An internal, AI-assisted pre-audit review ran on 2026-12-16
([AUDIT-REVIEW-2026-12-16.md](AUDIT-REVIEW-2026-12-16.md)); its findings were
remediated on the same branch (see the CHANGELOG and
[AUDIT.md](AUDIT.md#internal-review-findings-2026-12-16-addressed)). It is **not**
the independent audit the hard gate requires, which is unchanged.

---

## 1. What is next, prioritized

Nothing below is scheduled, and all of it sits under the [hard gate](#4-hard-gate-before-any-real-use).
Priority is about sequencing, not commitment: **P0** gates everything else;
**P1** is actionable now and highest-value; **P2** is actionable but deferred by
an external blocker; **P3** is a known gap with a concrete obstacle.

| ID | Next step | Prio | Type | Status / blocker |
|----|-----------|:----:|------|------------------|
| **N1** | **Track PQHD toward v1.0** and re-pin vectors+code as a unit | P0 | Spec / maintenance | Ongoing. No drift as of 2026-12-24 (pin, live registry, both Ethereum EIPs, Sui mainnet state, and the Go stdlib PQ backends re-verified 2026-12-24; still pinned `c98c938`, 0 tags). One open upstream issue (**issue #7**, Backlog, no maintainer response) raises — as its *question 2* — whether to derive directly from the BIP-39 seed, skipping BIP-32; this is a backlog question, **not** an accepted direction, and no action follows until a maintainer signals intent. If accepted it would force a coordinated re-pin (spec text + vectors + code + PROVENANCE + CHANGELOG, one PR, never a bare bump) and invalidate current keys. (The same issue also floats a lower-category 12-word / 128-bit mnemonic mode — chainpq requires exactly 24 words today — and a single-static-key clarification.) **Supply-chain hygiene (2026-12-23 fold; D4):** `go mod tidy -diff` is now a gate step in `scripts/gates.sh` across every module, catching stale `go.sum` lines that dependabot's direct-requirement scope misses (introduced in PR #87, which also cleared a residual `x/text v0.44.0 → v0.45.0` line in three adapter `go.sum` files). Folded into N1's maintenance clause rather than spun out as its own N-row (D4 decision: one `go mod tidy` fix is lighter than a visible row deserves; call it out here so a maintainer can overrule). |
| **N2** | **Cosmos SDK BIP-85 convergence** (cosmos-sdk PR #26872) | P1 | Integration / track | PR open, derives on chainpq's **exact** PQHD path, but as of 2026-12-15 it is **open, unreleased, and blocked on two unresolved review change-requests**. The author reports a clean merge, but GitHub currently reports the PR as not mergeable (`mergeable_state` `dirty`) against `main`. No SDK release past v0.55.2 carries it — merge is **not imminent**, so the parity cross-check stays `t.Skip`-gated (`adapters/cosmos/pqhd_parity_test.go`). Enable the `adapters/cosmos` parity cross-check (and flip the "mnemonic-level diverges" caveat) once a tagged SDK release carries #26872, by dispatching `sdkAccountPubKey` to the opt-in `hd.MlDsa65BIP85` path — the SDK's **default** `hd.MlDsa65.Derive()` stays BIP44, so the test must exercise the opt-in PQHD constant rather than the default (see **D1** below for the predicate). **Update 2026-12-23:** between 2026-12-14 and 2026-12-22 Celestia merged the v13 ML-DSA-65 consensus-key stack into `celestia-app/main` (PRs #8918, #8978, #9016, #8966–8968), so the Q1 dependency behind #26872 is shipping code rather than a request. Validator-signing path only — chainpq wallet-path parity is unchanged — but it increases the probability maintainers land #26872 **opt-in** rather than as the default for `--key-type ml_dsa_65`, which would break the "SDK default derives the same key as chainpq" premise the parity flip assumes. **D1 — RESOLVED 2026-12-24 toward option (b).** #26872's visible Go API keeps `hd.MlDsa65` = **BIP44** and **adds a separate `hd.MlDsa65BIP85`** = PQHD (the SDK's CLI defaults to PQHD, with `--legacy-bip44` to opt out). So the premise the current guard asserts — that the SDK's **default** `hd.MlDsa65.Derive()` follows PQHD — will **not** hold even after #26872 ships: `sdkAccountPubKey` (`adapters/cosmos/pqhd_parity_test.go`) calls `MlDsa65.Derive()`, which stays BIP44. A default-only predicate (the earlier option (a)) would therefore never flip on merge. The chosen path is **option (b)**: when a tagged SDK release > v0.55.2 carries #26872, add a second predicate (`pqhdOptInParityReady`) and have `sdkAccountPubKey` dispatch to the SDK's new `hd.MlDsa65BIP85` constant, so an opt-in SDK release flips parity under that predicate. No code change today — the guard stays `pqhdMnemonicParityReady = false` (`adapters/cosmos/pqhd_parity_test.go:57`), `t.Skip`-gated until that release lands; recording the decision now keeps the flip mechanical rather than a redesign. **Framework-pin note (2026-12-24):** #26872's `crypto/hd/mldsa65.go` pins the PQHD framework at `befdce14`, not chainpq's `c98c938`; the `befdce14…c98c938` compare is ahead-by-2 / behind-by-0 with the **only** differing file the root `README.md` (`registry/`, `test-vectors/`, and `spec/` are byte-identical), so the two independently-built wallets derive the same key despite the different commit string — the parity flip therefore gates on **derivation-byte equality, not commit-string equality**. That SDK bump also clears the sole *fixable* cosmos advisory (GO-2025-3442, cometbft, fixed in v1.0.1) only once the resolved `cometbft` in each Cosmos graph reaches ≥ v1.0.1 and `govulncheck` confirms it; both graphs still pin `cometbft v0.40.0` today. |
| **N3** | **Sui native-format mode** for `adapters/sui` | ✓ | Feature (adapter) | **Delivered 2026-12-09.** Native single-key envelope (flag `0x07`, 5262 B), intent-prefixed digest over the caller's BCS `TransactionData`, native address `Blake2b-256(0x07 ‖ pk)`, and upgraded weighted multisig (flag `0x03`, `u8` weights, `u16` threshold, ≤10 members), pinned to `mainnet-v1.85.3`. Verify-in-Go; no BCS `TransactionData` encoder (caller supplies those bytes). **Real vectors pinned 2026-12-15:** the digest, `0x07` envelope, multisig address and `0x03` blob match bytes emitted by the official Sui CLI 1.85.3. **Accepted by Sui's verifier 2026-12-16:** the official CLI 1.86.0 verified chainpq's single-key and multisig signatures offline and rejected the invalid ones (`adapters/sui/cli_acceptance_test.go`, opt-in). No transaction was submitted to a network. As of 2026-12-22 Sui mainnet is on **protocol 145** (native ML-DSA-65 live); `v1.86.0` is **testnet-only** (protocol 146), so mainnet is still `mainnet-v1.85.3` and no pin bump is due. **Re-verified 2026-12-23 against `mainnet-v1.86.1`** (published 2026-12-16; `MAX_PROTOCOL_VERSION` moved 145 → 147 but mainnet is not reported past 145): every byte-level constant chainpq depends on is unchanged — `SignatureScheme::MLDSA65.flag() = 0x07` and `SignatureScheme::MultiSig.flag() = 0x03`; `PublicKey` / `CompressedSignature` enum variant order (ML-DSA-65 at BCS index `0x05` in both); `crates/shared-crypto/src/intent.rs` byte-identical; the `crates/sui-types/src/crypto.rs` diff is a docstring-only addition on `MLDSA65SuiSignature` that restates `flag \|\| signature \|\| public key` and the 5,262-byte envelope; the `crates/sui-types/src/multisig.rs` diff is a Secp256r1 verify-path refactor (`parse_secp256r1_public_key`) that does not touch the ML-DSA-65 branch. Pin stays at `mainnet-v1.85.3`; the re-check is recorded in `adapters/sui/testdata/sui-mainnet-v1.85.3/PROVENANCE.json` (`re_verifications`). **Confirmed 2026-12-24:** `mainnet-v1.86.1` is now the **"Latest"** Sui release and declares protocol 147 in-release, but the ML-DSA-65 byte constants chainpq depends on are unchanged through protocol 147, and the live mainnet active protocol (145 vs 146/147) is a separate validator-quorum step the releases page cannot confirm — so the pin stays `mainnet-v1.85.3` and no bump is due. (chainpq's `0x03` upgraded multisig is on the correct side of protocol 145's rejection of legacy multisigs containing an ML-DSA-65 member.) |
| **N4** | **Pre-audit hardening** (statistical timing tests for the derivation path, etc.) | ✓ | Assurance | **Timing measurement delivered 2026-12-09; rotation extension delivered 2026-12-23** — dudect-style Welch t-test over `DeriveMLDSA65Seed` (`make test-timing`), now with K=8 independent rotations each over a fresh `secretB` from `mnemonic.NewMnemonic24()`, reporting max `\|t\|` across the rotation. Observed `max \|t\| = 3.03` over 320 000 measurements, well below the dudect leak threshold of 10; no secret-content-dependent timing detectable. See [ASSURANCE.md §3](ASSURANCE.md#3-derivation-timing-measurement-2026-12-09). Other hardening toward the hard gate (independent audit, drop EXPERIMENTAL) continues. |
| **N5** | **Stellar verify-in-Go prototype** (CAP-0087, Soroban) | ✓ | Feature (new adapter) | **Delivered 2026-12-15** as `adapters/stellar`. The old blocker is gone: Stellar **mainnet reports protocol version 30** (checked 2026-12-15 on two public endpoints), the version that exports `verify_sig_ml_dsa_{44,65,87}(public_key, msg, signature, context)`. `stellar.VerifySig` models all three over the **full message** with a 0–255-byte context, via `signature.Verify(scheme, …)`. Pinned to CAP-0087 and to the `rs-soroban-env` revision shipped in `stellar-core v30.0.0`; it agrees with the host on the 45 NIST ACVP cases the host itself runs. Contract-verifier-shaped: no native account signer. **Verified by a contract 2026-12-16:** a minimal contract in the local Soroban VM accepted chainpq signatures for all three sets and rejected the invalid ones (`interop/soroban`, opt-in). Not run on a network. |
| **N6** | **Ethereum ML-DSA precompile adapter re-point** (EIP-8051 `0x25` / EIP-8355 `0x13`) | P2 | Track → feature | Deferred (checked 2026-12-15; Hegotá status re-checked against EIP-8081 on 2026-12-23): both EIPs are **Draft**; the Hegotá meta EIP (**EIP-8081**) lists **EIP-8355** under **"Declined for Inclusion,"** while **EIP-8051** does not appear in it at all. (EIP-8081 carries no decision date; a 2026-10-08 date seen in secondary ACDE-#247 summaries is not primary.) **Key format is not a blocker:** both use the standard FIPS 204 encodings chainpq already emits (1952-byte ML-DSA-65 key). **EIP-8051** covers **ML-DSA-65 + ML-DSA-87** at provisional `0x25`/`0x26`, **explicitly excludes ML-DSA-44**, and takes `msg ‖ sig ‖ pk` with a message of exactly 32 bytes and an **empty context**, i.e. `signature.Verify(derivation.MLDSA65, pub, msg32, sig, nil)`. Hashing a longer message with keccak256 belongs to the **EIP-7932** path it requires, not to the precompile. **EIP-8355** covers all three sets, with vectors for each, and takes `pk ‖ sig ‖ msg` with a variable-length message, so the two input layouts are **not interchangeable**. EIP-8052 is a *different* scheme (Falcon-512). Re-point only when an EIP reaches Review/Last Call; do not re-point `adapters/ethereum` now. **Re-verified 2026-12-23, re-confirmed 2026-12-24** against four primary-source EIP pages: EIP-8051 / EIP-8355 / EIP-8081 / EIP-7932 all Draft (no status change on any of the four); EIP-8355 still listed under "Declined for Inclusion" in EIP-8081; EIP-8051 does not appear in EIP-8081; EIP-8051 still `Requires: EIP-7932` — so EIP-7932 is the gating dependency and is now explicitly on the watch list. Separately, the Hegotá meta EIP (EIP-8081) schedules **EIP-8483** ("Post-Quantum Material Registration"), but that is a **hash-based leanXMSS consensus/validator-key registration, not an ML-DSA account path** — non-convergent and out of scope for this adapter (no Go stdlib backend); it does not change N6's deferred posture. |
| **N7** | **NIST sigGen known-answer coverage** | ✓ | Test hardening | **Delivered 2026-12-15.** The 90 deterministic, seed-format cases of NIST's `ML-DSA-sigGen-FIPS204-tr1` set (45 pure, 45 external-mu, ML-DSA-44/65/87) are pinned in `signature/testdata/acvp/ml-dsa-siggen-tr1.json`; `signature.TestACVPSigGen` reproduces every public key and signature byte-for-byte. Hedged groups stay out of reach (`rnd` cannot be injected into `crypto/mldsa`); see [COMPATIBILITY.md](COMPATIBILITY.md). |
| **N8** | **NEAR `ml_dsa_verify` host-function model** | ✓ | Feature (adapter) | **Delivered 2026-12-15** in `adapters/near` (`SignMessage`, `MLDSAVerify`), verify-in-Go. NEAR contracts can verify ML-DSA-65 through this host function since protocol 87 (nearcore 2.14.0); mainnet reports it enabled (protocol 89, checked 2026-12-15). The model gives the same outcome as nearcore 2.15.1's own host tests on their test vector. **Verified by a contract 2026-12-16:** a minimal contract in nearcore 2.15.1's VM, run locally, accepted chainpq signatures and refused the invalid ones (`interop/nearvm`, opt-in). Not run on a network; the Go model does not cover gas. See [COMPATIBILITY.md](COMPATIBILITY.md). **Re-verified against nearcore 2.15.3 on 2026-12-23** (released 2026-12-20; mainnet live on 2.15.2, protocol 89 unchanged): every PROVENANCE-pinned source file is byte-identical SHA-256 between tag `2.15.1` (the pin) and `2.15.3` — `runtime/near-vm-runner/src/logic/host.rs` (`419b1973…`), `runtime/near-vm-runner/src/logic/tests/ml_dsa_verify.rs` (`7e4cf170…`), `core/parameters/res/runtime_configs/87.yaml` (`0a77429e…`); `core/parameters/src/cost.rs` and `runtime/near-vm-runner/src/logic/{errors,logic}.rs` are byte-identical across 2.15.x; only the workspace Cargo.toml bumps (crate `0.39.1 → 0.39.2 → 0.39.3`) and no `adapters/near` or `interop/nearvm` code is affected. Pin stays at `nearcore-2.15.1`; recheck recorded in `adapters/near/testdata/nearcore-2.15.1/PROVENANCE.json` (`re_verifications`). |
| **N9** | **`keyring migrate` command** | P3 | Feature (CLI) | Candidate, not scheduled. Entries now record `format_version` and `derivation` (PR-3, 2026-12-16), and `Load` refuses a newer format or an unknown derivation, but there is still no re-seal path when a value changes. A `keyring migrate` subcommand (open under the old params, re-`Store` under the new) would close that loop. Low priority — no migration is needed today (format 1, one derivation) — and under the hard gate like everything here. |
| **N10** | **Thicken `adapters/stellar` fuzz corpus** | ✓ | Test hardening | **Delivered 2026-12-24** (the 2026-12-23 synthesis's **P3-e**). `adapters/stellar` previously shipped 2 fuzz corpus files (one seed per target) vs 22–50 in every other adapter; the fuzz-corpus gate enforces only ≥1 seed file, so Stellar passed on the minimum, leaving its verify/sign surface the repo's thinnest regression floor. Each target now carries **11 committed seed files** (10 new + the original) under `adapters/stellar/testdata/fuzz/`: `FuzzVerifySigRejectsGarbage` covers all three parameter sets with correct-length-but-garbage keys and signatures, off-by-one key and signature lengths, the 255-byte context boundary, an over-long (256-byte) context, a `sel` wrap-around, and all-empty inputs; `FuzzSignVerify` covers the empty / 255-byte (max) / 256-byte (over-long) / 1024-byte context boundaries, 255-byte and 1000-byte messages, embedded-NUL and binary messages, and a single-byte message. Every seed replays green under `go test`, and a 6 s `-fuzz` run per target surfaced no crash. |

**Explicitly out of scope** (not near-term, each for a structural reason):

- **ML-KEM (FIPS 203) key establishment** — chainpq is a *signature* library.
  The backend is no longer a blocker (`crypto/mlkem` is in the stdlib, Go 1.26+,
  and the PQHD registry already defines ML-KEM indices); only a product decision
  gates it, and that decision is "no."
- **SLH-DSA (FIPS 205)** and the hash-based chains that need it — blocked on a
  `crypto/slhdsa` stdlib backend that does not exist in Go 1.27. chainpq
  hand-rolls no cryptography.
- **SHRINCS** (a separate upstream proposal) — an upstream **proposal** (PQHD
  issue #7), **not yet** a reserved registry family, that would add a block-5
  PQHD family for a stateful/hash-based scheme. SHRINCS is its **own** hash-based
  scheme (its author argues it is neither SP 800-208 nor SLH-DSA), with a 48-byte
  seed and a three-input (`sk_seed` / `sk_prf` / `pk_seed`) layout. It is
  **additive** — a prospective new block-5 family that would **not** touch the
  existing derivation path, so it is **not** a re-pin trigger — and it hits the
  same wall as SLH-DSA: no final spec with vectors and no Go stdlib backend. It
  stays out of scope until both exist. (For registry context: the live PQHD
  registry today lists ML-KEM at indices 100–102 and twelve SLH-DSA variants at
  300–311 as **active**, while FN-DSA at 400/401 is **reserved pending a final
  FIPS 206** — all corroborating the "no Go stdlib backend" out-of-scope
  rationale for the hash-based and FN-DSA schemes.)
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

**Adapters** (ten chain-isolated submodules, each its own `go.mod`): two Cosmos
ML-DSA-65 bridges (`cosmos`, `cosmos-next`, both @ `cosmos-sdk v0.55.2`) that do
real signature/key-format + ADR-28 address derivation across two module graphs,
plus eight verify-in-Go prototypes (Ethereum, Solana, Substrate, NEAR, Aptos,
Sui, Bitcoin, Stellar). Cosmos is derivation/format parity; the rest are integration
experiments, **not** protocol activation. `adapters/sui` additionally emits
Sui's **native** byte formats (N3): the single-key signature envelope (flag
`0x07`), the intent-prefixed digest, the native address, and the upgraded
weighted multisig (flag `0x03`), pinned to `mainnet-v1.85.3` and still checked
verify-in-Go. `adapters/stellar` models the CAP-0087 host functions (N5) for all
three parameter sets and matches the Soroban host's own verdicts on its 45 ACVP
cases. `adapters/near` models NEAR's `ml_dsa_verify` host function (N8) beside its
digest prototype. See [adapters/README.md](../adapters/README.md)
and the per-adapter detail in [COMPATIBILITY.md](COMPATIBILITY.md).

**Hardening & supply chain**: benchmarks, extended fuzzing, `govulncheck` across
all eleven gate-harness modules — root plus the ten adapters; a twelfth module,
the test-only `interop/liboqs` cgo oracle, sits outside `make gates-all` and is
gated by its own cgo-tagged CI job — (root now **0**; the 26 prior advisories were all
non-reachable — flagged in required-but-uncalled modules, not an active risk —
and were cleared by dropping `btcd`/`btcutil` for an in-tree hardened BIP-32,
reviewed in [ASSURANCE.md](ASSURANCE.md); the two `adapters/cosmos*` submodules
still carry **3 non-reachable** advisories each in the Cosmos SDK graph, tracked
in [DEPENDENCIES.md](DEPENDENCIES.md) — so the count is not zero across every
module), dependency/license review
([DEPENDENCIES.md](DEPENDENCIES.md)), CI matrix (Linux + macOS), and a
test-only liboqs differential oracle ([LIBOQS-INTEROP.md](LIBOQS-INTEROP.md)).

---

## 3. Per-chain PQ scheme alignment (read the prototypes honestly)

This section is the single source for chainpq's convergence picture; the README
and COMPATIBILITY tables point here. Every adapter supports **ML-DSA-65**
(scheme 201), chainpq's main parameter set, and only the Stellar adapter also
signs and verifies ML-DSA-44 and ML-DSA-87. The chains themselves diverge by
*which* post-quantum scheme they adopt, and only a few converge. **A prototype adapter
existing for a chain does not mean that chain will natively verify a chainpq
key.** _(Native-PQ status re-verified 2026-12-09 against each project's own
releases and live network state; Stellar added 2026-12-15.)_

| Upstream scheme | Chains moving toward it | Relationship to chainpq |
|-----------------|-------------------------|-------------------------|
| **ML-DSA-65** (chainpq's) | Cosmos SDK (`mldsa65` key types) · NEAR (native access keys, **live on mainnet**, NEP-645; also inside contracts through the `ml_dsa_verify` host function, **N8**) · Sui (native, **live on mainnet** since 2026-12-09, protocol 145, standalone + in the upgraded multisig format) | **convergent** — where a chainpq ML-DSA-65 key is or will be natively verifiable |
| **ML-DSA-44 / 65 / 87** (Stellar host functions) | Stellar (CAP-0087, **live on mainnet** with protocol 30) | **convergent inside contracts** — a Soroban contract can verify a chainpq signature as-is; native Stellar accounts still sign with ed25519 |
| **ML-DSA-44 / 65 / 87** (Ethereum precompiles) | Ethereum (**EIP-8051** targets ML-DSA-65/87 at `0x25`/`0x26`, **excludes ML-DSA-44**, and now `Requires: EIP-7932` for message framing; **EIP-8355** Draft proposes all three at `0x12`/`0x13`/`0x14` and is listed under "Declined for Inclusion" in the Hegotá meta EIP (EIP-8081); EIP-8052 is Falcon-512, not ML-DSA) | all Draft; both EIP-8051 (`0x25`) and EIP-8355 (`0x13`) use the **compressed FIPS 204 encoding chainpq already emits** (1952-byte ML-DSA-65). EIP-8051's framing maps to `signature.Verify` (ML-DSA-65, empty context) over a message of exactly 32 bytes (see N6); the open blocker is Draft status, **not** key format |
| **Hash-based / SLH-DSA / FN-DSA** | Aptos (AIP-137 = SLH-DSA), Polkadot, Sui vault track (SLH-DSA), Bitcoin PQ candidates | chainpq does not implement these (blocked on a Go stdlib backend) |

**The genuine convergence bets are Cosmos, NEAR, Sui, and (inside contracts)
Stellar.** NEAR and Sui verify
native ML-DSA-65 on mainnet today; the Sui adapter now emits Sui's **native**
single-key envelope, digest, address, and upgraded weighted multisig (**N3**,
delivered — verify-in-Go, pinned to `mainnet-v1.85.3`; the caller still supplies
the BCS `TransactionData` bytes). The Bitcoin/Solana/Substrate/Aptos adapters
stay **illustrative** — their chains target a different parameter set, or no PQ
signature path at all.

### Derivation families

There is no single cross-chain mnemonic standard for ML-DSA. Two families exist:

- **SLIP-0010-style** (HMAC-SHA512, master key `"ML-DSA-65 seed"`): NEAR
  (NEP-649) and Sui. Its generic SLIP text is **contested upstream** — two
  competing open proposals (PR #1968 and PR #2117 / SLIP-0374). One maintainer
  says the team deliberately chose not to extend SLIP-0010; another opposes
  standardizing two competing specs and invites objections to SLIP-0027, which
  is not yet in production. chainpq's NEAR keys are
  anchored to NEP-649 (Final) and its Sui keys to fastcrypto @ `mainnet-v1.85.3`,
  **not** to the SLIP PR, so they do not change today; see
  [SLIP10-DERIVATIONS.md](SLIP10-DERIVATIONS.md). Both SLIP PRs re-checked
  2026-12-24, still open, last updates 2026-12-09 / 2026-12-11.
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
| **Move native** (`adapters/sui`) | Sui is the ML-DSA-65 member; Aptos (AIP-137) is SLH-DSA, non-convergent | Sui mnemonic parity **delivered**; native-format mode (envelope, digest, address, weighted multisig) **delivered** (**N3**) |
| **Standalone native** | NEAR (live); **Stellar** (Soroban, CAP-0087, live) | Stellar **delivered** (**N5**) — contract-verifier-shaped, pure FIPS 204 verify over the full message (no chain-defined tx digest), mapping exactly to `signature.Verify` |

**Watch-only** (a proposal is moving but not stable enough to act): XRPL
(ML-DSA-44 "Quantum" amendment, ~2028), Tezos (ML-DSA-44 Quantumnet testnet),
Cardano (CIP-0206 "ML-DSA + SLH-DSA Plutus verification builtins" **merged as
PR #1300 on 2026-12-08** — a contract-level ML-DSA convergence signal of the
same shape as Stellar CAP-0087 (N5) and NEAR `ml_dsa_verify` (N8); companion
PR #1341 ML-DSA-44 KES Leaf now **Confirmed**, #1371 PQ Migration Roadmap and
#1346 PQ Credential Migration still **Triage**; stays Watch-only — a merged CIP
is not live, it needs a future Cardano hard fork, the CIP number is still
tentative, and the ML-DSA-65 parameter set and message framing are unconfirmed,
so no chainpq code until the builtins ship on a network), BNB (PoC), Sei (SIP-5
consensus series, PRs #5189–#5194, ML-DSA-44, open and updated 2026-12-23),
Ethereum ML-DSA precompile (**EIP-8051** at `0x25`/`0x26`, ML-DSA-65/87, now
`Requires: EIP-7932` for message framing; **EIP-7932** itself Draft and the
gating dependency; **EIP-8355** Draft at `0x12`/`0x13`/`0x14`, listed under
"Declined for Inclusion" in the Hegotá meta EIP **EIP-8081** — all Draft
re-verified 2026-12-23, re-confirmed 2026-12-24 (see N6); the same EIP-8081
schedules **EIP-8483** "Post-Quantum Material Registration," a hash-based
leanXMSS consensus-key registration that is **not** an ML-DSA account path and
so non-convergent).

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
2. the implementation passes an **independent, third-party security audit**
   (brief for the auditor: [AUDIT.md](AUDIT.md); no audit has taken place), and
3. the release notes **drop the EXPERIMENTAL marker**.

Using a standard-library primitive (`crypto/mldsa`) does **not** make the
surrounding system validated or audited: the Go Cryptographic Module's CMVP
validation (FIPS 140-3 certificate #5581) covers the ML-DSA primitive, not
chainpq's derivation, wallet, keyring, or secret handling. Until all three hold,
treat every chainpq release as experimental. Keys are **not stable across draft
revisions** — any PQHD re-pin (N1) is a coordinated unit (code + spec text +
vectors + `PROVENANCE.json` + CHANGELOG) landed in one PR, never a bare commit
bump.

**At the 1.0 API freeze** (a milestone on the trajectory toward dropping
EXPERIMENTAL), remove the four backward-compatibility aliases carried with a
`// Deprecated:` note — `MLDSA65Key`, `NewMLDSA65FromSeed` and `VerifyMLDSA65`
(`signature/signer.go`) and `DeriveMLDSA65Seed` (`experimental/pqhdv010/derive.go`)
— together with their tests, in one commit. They are correct, tested, and
honestly documented today; the `…65`-suffixed names are mildly misleading (the
underlying paths serve any ML-DSA parameter set), so they are 1.0-freeze debt,
not a current defect. Tracked here so the freeze does not forget them.
