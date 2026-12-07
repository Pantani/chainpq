# chainpq — Next-Steps Plan: *the Sui/NEAR native-ML-DSA reversal*

_Synthesized 2026-12-07 by the chainpq next-steps harness (spec-tracker +
code-auditor → roadmap-synthesizer). Worktree HEAD `be3deb7`, branch
`Pantani/compat-native-pq-drift` (after PRs #18–#25 + the branch's COMPATIBILITY
native-PQ corrections)._

Sources merged: `_workspace/01_code-auditor_findings.md` (internal — all 10
modules green, every command executed and quoted at HEAD `be3deb7`, `go1.27.4`)
and `_workspace/02_spec-tracker_candidates.md` (external — a real upstream/web +
primary-source re-scan today). Diffed against the prior cycle's plan in
`_workspace_prev/03_roadmap-synthesizer_plan.md`.

---

## 1. Executive summary

**The headline is a corrected external fact, not a code change.** Last cycle's
synthesis concluded "no native ML-DSA path for Sui/NEAR — keep caveats." That was
a repo-docs-only read and it was **wrong**. A fresh primary-source scan reverses
it: **Sui and NEAR have both shipped native ML-DSA-65 using the exact FIPS 204
parameter set chainpq emits.** chainpq now has **three** genuine convergence
points (Cosmos, Sui, NEAR), not one — and two of its "illustrative" prototypes
(`adapters/near`, `adapters/sui`) are now candidates to become **real** adapters.

- **Single most important next move:** decide whether to promote `adapters/near`
  from Go-only prototype to a **real** adapter. NEAR is the **least-blocked**
  real-interop opportunity chainpq has ever had — the native ML-DSA-65 full-access
  key type is **already live on mainnet** (NEP-645, nearcore v2.13), so there is
  **no upstream milestone to wait on**, only in-repo format/derivation parity work
  (real Borsh `Transaction` + SHA3-256 access-key derivation) and the hard audit
  gate. Sui is a close second but its mainnet activation is targeted Q1 2027 (not
  live), so a "spendable on mainnet" claim must wait even though testnet
  format-parity work can begin now.
- **Code side is quiet and healthy.** All 10 modules are green
  (build/vet/lint/gocyclo/gocognit/race/coverage/govulncheck); **no secret-leak or
  correctness bug was found**, including in the freshly-merged
  `adapters/cosmos/multisig.go` and the hardened `internal/wipe`. The open code
  items are one **S doc-drift fix** (COMPATIBILITY.md is silent on the merged
  Cosmos multisig surface — the code-auditor's headline), one **M** audit-readiness
  gap (no adapter fuzzing, now including the multisig byte surface), and three
  low/nit cleanups.
- **Cheap NOW cluster:** reconcile the ROADMAP convergence table to the NEAR/Sui
  reality (stale in three places), document the Cosmos multisig surface in
  COMPATIBILITY.md (CODE-2), and fix the one mislabelled multisig sentinel (CODE-5).

**Honesty line carried into every item:** the scheme/merge facts for Sui and NEAR
are **primary-verified**; the protocol-version numbers, rollout dates, and gas
figures are **secondary-sourced** and must be confirmed against each chain's
**primary release notes before any adapter build commits to them**. Nothing below
implies real-funds readiness.

**The hard gate sits immovably above everything and nothing below shrinks it.**

---

## 2. The hard gate (immovable — restated)

chainpq must **not** protect real funds, production keys, or anything of value
until **all three** hold (`docs/ROADMAP.md:127–140`):

1. the PQHD derivation it targets reaches a **stable (v1.0, non-draft)** release,
2. the implementation passes an **independent, third-party security audit**, and
3. the release notes **drop the EXPERIMENTAL marker**.

**What currently blocks it (re-verified 2026-12-07):**

- **(1) PQHD is still a draft with no release.** Upstream `pqdh/pqhd` HEAD is still
  the exact pinned commit `c98c9389…` (dated 2026-10-12), **no tags, no Releases**
  (SPEC-PQHD). Keys are not stable across draft revisions.
- **(2) No independent audit has happened.** CMVP cert #5581 validates the *Go
  module ML-DSA primitive only* — **not** chainpq's `experimental/pqhdv010` glue,
  wallet lifecycle, or secret handling (SPEC-FIPS). That glue is the audit surface.
- **(3) EXPERIMENTAL marker stays** until (1) and (2) hold.

**Crucially, the Sui/NEAR reversal does NOT touch this gate.** Native on-chain
convergence makes the *adapters* more real and more valuable, but a chain
natively verifying a chainpq key says nothing about whether chainpq's derivation
and secret handling have been audited. A "signs for NEAR mainnet accounts" format
claim is reachable; a "safe to protect real NEAR funds" claim is not, and stays
behind this gate.

---

## 3. NOW / NEXT / LATER

### NOW — cheap, in-repo, unblocked, high-value

| # | Item | Type | Impact | Effort | Depends-on | Confidence |
|---|------|------|--------|--------|------------|------------|
| **NOW-1** ⭐ | Reconcile the ROADMAP per-chain convergence table to the NEAR/Sui reality | fix (doc) | high (the core honesty artifact is now self-contradictory) | S | none | verified |
| **NOW-2** | Document the Cosmos threshold-multisig surface + its distinct address scheme in COMPATIBILITY.md (CODE-2) | fix (doc drift) | medium | S | none | verified |
| **NOW-3** | Fix the mislabelled `ErrUnknownMember` fallback in `multisig.go` (CODE-5) | fix (robustness nit) | low | S | none | verified |

**NOW-1 — Reconcile the ROADMAP convergence table.**
- *First step:* edit `docs/ROADMAP.md:68–77`. Move **NEAR** into the **ML-DSA-65
  "convergent"** row (native full-access keys live on **mainnet**), add the "Sui
  native in devnet/testnet, mainnet Q1 2027" nuance already in the prose, and
  remove/qualify "NEAR (Falcon under consideration)" in the hash-based row (NEAR's
  *consensus* stays ed25519; any Falcon work is separate and not what shipped).
  Update line 75–76 "Only the Cosmos and Sui tracks are genuine convergence bets"
  → Cosmos, Sui, **and NEAR**.
- *Done-when:* the table and prose name all three convergent chains consistently
  with COMPATIBILITY.md and CHANGELOG (which were already corrected on this
  branch), with the primary-vs-secondary caveat on versions/dates preserved.
- *Sources:* SPEC-NEAR, SPEC-SUI; `docs/ROADMAP.md:68–77`; `CHANGELOG.md`
  (Unreleased, Sui/NEAR correction already landed); `docs/COMPATIBILITY.md:521–641,
  762–859`.

**NOW-2 — Document the Cosmos multisig surface in COMPATIBILITY.md (CODE-2).**
- *First step:* add a "Threshold multisig (TESTED, derivation parity only)"
  subsection to the Cosmos section of `docs/COMPATIBILITY.md` (~`:93–198`). Name
  the six functions (`NewMultisigPubKey`, `MultisigAccountAddress`,
  `MultisigBech32Address`, `AssembleMultisig`, `VerifyMultisig`,
  `VerifyMultisigParts`); state that the multisig address uses a **different
  scheme** — `LegacyAminoPubKey.Address()` = `RIPEMD160(SHA256(...))`, order- and
  member-set-dependent — **not** the single-key `SHA256(pub)[:20]` the same doc
  documents; and note "ML-DSA (FIPS 204) has no signature aggregation → k-of-n is
  a linear collection of independent 3309-byte signatures." Extend
  `docs/DEPENDENCIES.md:52` Notes to list the new `crypto/keys/multisig`,
  `crypto/types/multisig`, `types/tx/signing` subpackages (same module, no new
  supply-chain surface — a description gap only).
- *Done-when:* a reader verifying cosmos caveats against COMPATIBILITY.md finds the
  multisig path and learns its address scheme differs; golden reused from
  `adapters/cosmos/multisig_test.go`.
- *Sources:* CODE-2; `adapters/cosmos/multisig.go:28–32,145–153,214–229`;
  `docs/COMPATIBILITY.md:93–198`; `docs/DEPENDENCIES.md:52`;
  `CHANGELOG.md:119–142`; `docs/ROADMAP.md:106–116` (ROADMAP already covers it —
  only COMPATIBILITY/DEPENDENCIES lag).

**NOW-3 — Fix the mislabelled multisig sentinel (CODE-5).**
- *First step:* in `adapters/cosmos/multisig.go:214–229` (`addMultisigPart`),
  introduce a distinct `ErrMultisigAssembly` sentinel for the
  already-proven-member SDK fallback instead of wrapping it as `ErrUnknownMember`.
- *Done-when:* `errors.Is(err, ErrUnknownMember)` no longer fires on a path that
  has proven membership; one-line change + sentinel declaration + a test.
- *Sources:* CODE-5; `adapters/cosmos/multisig.go:214–229`.

> **Optional NOW-tier cleanups (batch with the next adapter touch, not worth a
> standalone PR):** CODE-4 (normalize `substrate.EstimateExtrinsicBytes` from
> `uint64` → `int` to match the other five byte-estimators; keep
> `ethereum.EstimateCalldataGas uint64` — it returns gas) and CODE-3 (test-only
> seam over the embedded BIP-39 wordlist + a `crypto/rand` reader seam in
> `NewMnemonic24`, mirroring `wallet`'s existing pattern, to pin the
> tamper-detection guards to a test). Both are S, both are low/nit; `mnemonic`
> already passes the ≥90% gate at 92.9%.

### NEXT — bigger in-repo work, or a decision the maintainer owns

| # | Item | Type | Impact | Effort | Depends-on | Confidence |
|---|------|------|--------|--------|------------|------------|
| **NEXT-1** ⭐ | **DECISION + build:** promote `adapters/near` from prototype to a **real** adapter | feature (real adapter) | high (chainpq's least-blocked native-interop opportunity) | L | maintainer scope call; NEAR libs for parity testing | verified (scheme/merge) / likely (versions/dates) |
| **NEXT-2** | **DECISION + build:** Sui testnet format-parity (promote `adapters/sui` toward real) | feature (real adapter) | high | L | maintainer scope call; Sui `sui-types`/SDK for parity | verified (flag `0x07`/merge) / likely (testnet-now/protocol#) |
| **NEXT-3** | Per-adapter fuzz targets, incl. the new multisig surface (CODE-1) | coverage/test | medium (audit-readiness) | M | none | verified (gap confirmed) |

**NEXT-1 — Promote `adapters/near` to a real adapter.**
- *Why first among features:* NEAR's native ML-DSA-65 full-access key type is
  **already live on mainnet** (NEP-645 merged 2026-07-21; nearcore v2.13) — the
  same parameter set chainpq emits. **Not blocked on any upstream milestone**,
  unlike Sui (mainnet Q1 2027) or Cosmos (#26872 unmerged).
- *First step (decision):* confirm the maintainer wants a real adapter at all
  (scope expansion from "Go-only, no chain SDK dependency" — see Open Question 1).
  *First step (build, if yes):* replace the prototype digest — which the adapter
  itself flags is "NOT the SHA-256 of a real Borsh-serialized NEAR `Transaction`"
  and uses SHA-256 where NEAR uses SHA3-256 — with (a) a real Borsh-serialized
  NEAR `Transaction` (signer id, ML-DSA-65 public key, nonce, receiver id, block
  hash, actions in protocol order), and (b) the on-chain **SHA3-256 pubkey-hash /
  access-key** derivation.
- *Done-when:* key/address and transaction-digest parity is **tested against
  NEAR's own tooling/libraries** (not just internal goldens); COMPATIBILITY.md's
  NEAR caveats move from "prototype, no parity" to "native-format parity, tested,
  off-chain verification only." No "spendable"/real-funds claim (hard gate).
- *Caveat to carry:* v2.13 / SHA3-256 / ~100 Ggas / mainnet-date specifics are
  **secondary-sourced** — confirm against NEAR primary release notes before
  committing the adapter to them. One readiness index reports measured mainnet
  ML-DSA signing traffic is ≈ zero (key type live, adoption nascent) — relevant
  only if the adapter claims real-world interop.
- *Sources:* SPEC-NEAR; `near/neps#645` (MERGED 2026-07-21); `adapters/near`
  (prototype digest + SHA-256 note); `docs/COMPATIBILITY.md:762–859`.

**NEXT-2 — Sui testnet format-parity (promote `adapters/sui`).**
- *Why NEXT but gated:* Sui added native ML-DSA-65 as signature-scheme flag
  **`0x07`** (live `crates/sui-types/src/crypto.rs` on `main`; PR MystenLabs/sui
  #27810 merged 2026-10-07), live on **devnet + testnet now**, **mainnet targeted
  Q1 2027 (not live)**. Testnet format-parity work can begin now; a
  "spendable on mainnet" claim must wait for activation (→ LATER-6).
- *First step (build, if the maintainer greenlights):* assemble Sui's real BCS
  `TransactionData`, compute `blake2b_256(intent{0,0,0} || BCS(TransactionData))`,
  emit the `flag(0x07) || pubkey` / `flag || sig` wire encodings, and derive the
  real `SuiAddress` from the ML-DSA-65 public key. Sui uses its **own** derivation
  path (not PQHD/BIP-85), so **mnemonic-level derivation parity with chainpq will
  not hold** — scope the claim to signature/address *format* parity only.
- *Done-when:* format parity is tested against Sui's own libraries for testnet
  accounts; caveats updated; no mainnet/real-funds claim.
- *Caveat to carry:* re-check the `SignatureScheme` enum at the **exact Sui
  version** the adapter targets — live `main` shows `0x07` today, but some
  secondary/SDK sources described a move to `0x08` (zkLogin v2); `0x07` is
  authoritative on `main` now, value could differ across release branches.
- *Sources:* SPEC-SUI; `MystenLabs/sui` `crypto.rs` (`MLDSA65 => 0x07`, fetched
  2026-12-07); PR #27810 (merged 2026-10-07); `sui.io/blog` (2026-12-03);
  `adapters/sui`; `docs/COMPATIBILITY.md:521–641`.

**NEXT-3 — Per-adapter fuzz targets (CODE-1).**
- *First step:* add `FuzzVerifyOperation` (+ `FuzzDigest` where a decoder exists)
  per prototype adapter, seeded from existing goldens with a persisted
  `testdata/fuzz/` corpus; for cosmos add `FuzzAssembleMultisig` /
  `FuzzNewMultisigPubKey` over random member-set/threshold/part shapes (assert no
  panic, SDK constructor never reached with invalid args). Start with cosmos
  (multisig + `VerifyWithCosmos`/`AccountAddress` length paths).
- *Done-when:* every adapter has at least one fuzz target with a committed corpus,
  honoring the project's own "fuzzing with persisted corpus" quality bar that the
  core already meets and the adapters do not.
- *Why it matters now:* `multisig.go` added fresh attacker-shaped byte surface
  (`[][]byte` member pubkeys, per-part 1952-byte pubkey + 3309-byte signature,
  SDK `MultiSignatureData`) that is currently unfuzzed; and if NEXT-1/NEXT-2
  introduce real Borsh/BCS decoders, those are exactly the surface to fuzz.
- *Sources:* CODE-1; `adapters/*/`; `adapters/cosmos/multisig.go`; core fuzz
  precedent in `experimental/pqhdv010/`, `signature/`, `mnemonic/`.

### LATER — blocked upstream, tracking, or fundamentally permanent

| # | Item | From | Verdict / why later |
|---|------|------|---------------------|
| **LATER-1** | Cosmos mnemonic-level derivation parity (one shared 24-word mnemonic → identical `xi`/pubkey/address in chainpq and the SDK default) | SPEC-COSMOS | **Blocked** — cosmos-sdk #26872 ("derive ML-DSA-65 with PQHD/BIP85 by default", byte-identical path + scheme index 201) is **OPEN / BLOCKED / CHANGES_REQUESTED**, no milestone (re-verified 2026-12-07). Build only once it merges **and** ships in a tagged release; breaking (`!`), so names may change. |
| **LATER-2** | PQHD v1.0 coordinated re-pin (code + vectors + `PROVENANCE.json` + `DERIVATION.md` + CHANGELOG, together) | SPEC-PQHD | **Blocked upstream** — HEAD still `c98c938…`, no tags, ~8 weeks quiet. Gate (1). Never a bare commit bump. |
| **LATER-3** | Commission the independent third-party audit | SPEC-FIPS / ROADMAP | **Gated** behind PQHD v1.0; maintainer funding/scheduling. Gate (2). CMVP cert #5581 covers the primitive only, never the system. |
| **LATER-4** | Decide whether to add an ML-KEM `kem/` capability (feasibility unblocked: `crypto/mlkem` is stdlib + CMVP-validated) | code-auditor pointer (prior CODE-4) | **Scope decision, not a fix.** chainpq is signatures-only; keep the limit unless a concrete key-establishment need exists. If built: parallel `kem/` package, 64-byte seed branch, off the signing path, never in `derivation.Scheme`/`wallet`. |
| **LATER-5** | Ethereum adapter → ML-DSA-44 against EIP-8051/8164 | SPEC-ETH | **Tracking only** — both Draft, both ML-DSA-44 (chainpq emits 65), expanded/own key encodings. Hold per MEMORY "eth-adapter-tracking-only"; revisit at Review/Last Call. |
| **LATER-6** | Sui **mainnet** native-account activation | SPEC-SUI | **Tracking** — targeted Q1 2027, timelines open pending independent review. Unblocks a "signs for Sui mainnet accounts" claim (not real-funds — still behind the hard gate). |
| **LATER-7** | Aptos adapter stays illustrative | SPEC-APTOS | **Divergent + blocked** — AIP-137 is **SLH-DSA (FIPS 205)**, hash-based, not chainpq's ML-DSA-65; and blocked on a `crypto/slhdsa` stdlib backend regardless. Devnet-only. |
| **LATER-8** | Bitcoin adapter stays purely illustrative | SPEC-BTC | **No path** — BIP-360 ("QuBit") is Draft and commits to PQ keys but adds **no ML-DSA verification opcode**; a second BIP + multi-year (~7yr) soft-fork horizon. "Cannot be spent on any network" stands. |
| **LATER-9** | Solana / Substrate adapters stay prototype | SPEC-OTHER | **No native ML-DSA path** for either (Solana ed25519 + ~1232-byte tx cap the artifacts exceed; Substrate `MultiSignature` has no ML-DSA variant). No upstream effort to track. |
| **LATER-10** | ERC-8499 / ERC-8517 as a *separate* capability | SPEC-ERC | **Permanent distinction by design** — HKDF-SHA512 + SLH-DSA, no convergence with PQHD/ML-DSA. Not a gap; keep the PQHD≠ERC-8499 docs. Optional separate feature only. |
| **LATER-11** | Route secret wiping through Go `runtime/secret` | SPEC-SECRET | **Blocked** — experimental, `GOEXPERIMENT`-gated, outside the Go 1 compat promise; premature in a security lib. Future *softening* only; the GC-copy ceiling is inherent and stays a documented caveat. |

---

## 4. Reconciliation vs `docs/ROADMAP.md`

| ROADMAP item | Status | Plan item |
|--------------|--------|-----------|
| Alpha scope: ML-DSA-44/65/87 behind `signature`; Cosmos address derivation across 2 SDK versions; prototype adapters; dependency trim / `bip32.go` review+fuzzers | **done** (all 10 modules green per code-auditor) | — |
| Multisig / aggregation — Cosmos k-of-n wired in `multisig.go` (`:106–116`) | **done in code & ROADMAP; partial in docs** — COMPATIBILITY.md + DEPENDENCIES.md lag | **NOW-2** (CODE-2) |
| Per-chain convergence table (`:68–77`): NEAR under "Falcon", only Cosmos+Sui convergent | **superseded** — NEAR shipped native ML-DSA-65 on mainnet; table self-contradicts CHANGELOG/COMPATIBILITY on this branch | **NOW-1** |
| Sui listed "native in devnet/testnet" (`:70`) | **listed — accurate**, extend with mainnet-Q1-2027 nuance | NOW-1, NEXT-2, LATER-6 |
| FIPS framing corrected (CMVP cert #5581) across README/ROADMAP/SECURITY + COMPATIBILITY FIPS recipe | **done** (landed on this branch; was prior cycle's headline NOW-1) | — (no re-propose) |
| Clean-code audit fixes (F1/F3/F4), wipe DSE barrier, side-channel posture doc | **done** (#20/#24; SECURITY.md §side-channel + wipe barrier present) | — (no re-propose) |
| Hard gate: PQHD v1.0 + independent audit + drop EXPERIMENTAL (`:127–140`) | **listed — unchanged** | §2; LATER-2, LATER-3 |
| PQHD draft tracking (`:84–86`) | **listed** — still pinned commit, no tags | LATER-2 |
| BIP-85 alignment w/ Cosmos #26872 (`:87–95`) | **listed** — re-verified still open/blocked | LATER-1 |
| Additional schemes → SLH-DSA (`:96–102`) | **listed** — blocked on `crypto/slhdsa` stdlib (no change) | LATER-7 (Aptos is the concrete instance) |
| ML-KEM (`:103–105`) | **listed** — feasibility unblocked; scope decision | LATER-4 |
| Ethereum PQ tracking-only (`:117–125`) | **listed** — EIP-8051/8164 still Draft | LATER-5 |
| _(new)_ COMPATIBILITY.md silent on Cosmos multisig + its distinct address scheme | **new** | **NOW-2** |
| _(new)_ `multisig.go` mislabels an SDK error as `ErrUnknownMember` | **new** | **NOW-3** |
| _(new)_ NEAR real-adapter opportunity (native ML-DSA-65 on mainnet) | **new** | **NEXT-1** |
| _(new)_ Sui real-adapter opportunity (native flag `0x07`, testnet live) | **new** | **NEXT-2** |
| _(new)_ no adapter fuzz targets (incl. multisig surface) | **new** (prior CODE-1, still open; now wider) | **NEXT-3** |
| _(new)_ substrate estimator `uint64` drift; mnemonic integrity-guard seam | **new** (nit/low) | NOW optional cleanups (CODE-4, CODE-3) |

---

## 5. What changed vs the prior plan (diff)

The prior plan (`_workspace_prev/03`, same date, branch
`Pantani/chainpq-remove-limits-a228a4`) was framed around *"lift the five README
Limits."* This cycle is a standard Now/Next/Later plan driven by a fresh upstream
scan. The material changes:

- **HEADLINE REVERSAL — Sui & NEAR native ML-DSA-65.** The prior cycle's
  spec-tracker reached "no native ML-DSA path for Solana/Substrate/NEAR/Aptos/Sui —
  keep caveats" from a **repo-docs-only** read. This cycle **primary-verified the
  opposite for Sui and NEAR**: Sui native flag `0x07` (PR #27810 merged, live in
  `sui-types` source) and NEAR native ML-DSA-65 mainnet keys (NEP-645 merged). Two
  prototypes (`near`, `sui`) flip from "fundamentally not liftable in-repo" to
  **real-adapter candidates**. This is the single biggest change and the reason
  this is not a routine refresh.
- **New items this cycle:** NEXT-1 (NEAR real adapter — the new most-important
  move), NEXT-2 (Sui testnet format-parity), LATER-6 (Sui mainnet activation
  tracking), NOW-1 (ROADMAP convergence-table reconciliation — a *new doc
  self-contradiction created by* the correction that already landed in
  CHANGELOG/COMPATIBILITY but not ROADMAP).
- **Resolved / dropped since prior plan:** prior **NOW-1 FIPS doc precision** is
  **done** (landed on this branch — README/ROADMAP/SECURITY corrected, COMPATIBILITY
  gained the FIPS recipe). Prior **NOW-2 COMPATIBILITY repair** (scrambled union
  merge) is **done** (CODE-8 fixed; 11 clean headers). Prior **NOW-3 wipe barrier**
  and **NOW-4 side-channel doc** are **done** (#20/#24; CODE-2/CODE-3 of that cycle
  resolved). Prior **NOW-5 type-assertion guard** is **done** (CODE-9 fixed).
- **Re-scoped:** the prior code headline was doc/hardening; **this cycle's code
  headline is a single S doc-drift fix (CODE-2 / NOW-2)** because the multisig PR
  (#22) landed and its COMPATIBILITY coverage lagged. The prior adapter-fuzzing
  item (prior NEXT-1) **persists as NEXT-3**, now explicitly widened to cover
  `multisig.go`.
- **Carried forward unchanged (still blocked/tracking):** Cosmos #26872 mnemonic
  parity (LATER-1), PQHD v1.0 re-pin (LATER-2), the audit (LATER-3), ML-KEM scope
  decision (LATER-4), Ethereum EIP tracking (LATER-5), ERC-8499 distinction
  (LATER-10), `runtime/secret` (LATER-11). No upstream movement on these.

---

## 6. Signal-conflict callouts (nothing silently resolved)

- **Prior synthesis vs this one (Sui/NEAR).** Direct contradiction between
  `_workspace_prev/` ("no native ML-DSA path, keep caveats") and this cycle
  ("native ML-DSA-65 shipped on Sui + NEAR"). **Resolved in favour of this cycle**
  because it is primary-sourced (live `sui-types` source, merged PR #27810, merged
  NEP-645) where the prior was repo-docs-only; CHANGELOG + COMPATIBILITY on this
  branch already reflect the correction, and ROADMAP is the lone straggler (NOW-1).
- **Primary vs secondary within the Sui/NEAR facts.** Schemes + merge facts are
  **verified**; versions/dates/gas (Sui devnet≈139, testnet≈143, mainnet Q1 2027;
  NEAR v2.13, ~100 Ggas, SHA3-256 hash) are **secondary**. Not a conflict to
  resolve but a confidence split — any adapter build (NEXT-1/NEXT-2) must confirm
  against primary release notes first (Open Question 3).
- **Sui flag `0x07` vs `0x08`.** Live `main` shows `MLDSA65 => 0x07`; some
  secondary/SDK sources claim a move to `0x08` (zkLogin v2). Kept both; `0x07`
  treated as authoritative on `main` today, with a mandatory re-check at the
  targeted Sui version (folded into NEXT-2).
- **No code-vs-spec conflict.** The code-auditor and spec-tracker agree: the
  auditor's own pointer on `adapters/near`/`adapters/sui` ("promoting to real
  requires real Borsh/BCS + SHA3-256/SuiAddress derivation, not relabelling")
  matches the spec-tracker's NEXT-1/NEXT-2 scoping exactly. Merged, not
  double-counted.

---

## 7. Open questions / decisions needed from the maintainer

1. **Scope: do real adapters belong in chainpq at all?** NEXT-1/NEXT-2 break the
   current "every adapter is Go-only with no chain SDK dependency" invariant
   (ROADMAP `:48`) — a real NEAR adapter needs Borsh + (for parity testing) NEAR's
   libraries; a real Sui adapter needs BCS + Sui's. Is the maintainer willing to
   take on that dependency surface (likely in isolated submodules, as cosmos
   already is), or should the adapters stay illustrative and the convergence be
   documented only? This is the gating decision for the whole NEXT feature tier.
2. **If yes, NEAR first (recommended) or Sui first?** NEAR is least-blocked (key
   type live on mainnet, no upstream wait) and so the recommended lead; Sui's
   format work can begin in parallel but its payoff ("mainnet accounts") waits for
   Q1 2027. Confirm the ordering.
3. **Primary-source confirmation before any adapter commit.** Before NEXT-1/NEXT-2
   write code against a specific wire format, confirm the load-bearing specifics
   against **primary release notes**: NEAR's Borsh `Transaction` layout +
   SHA3-256 access-key derivation + v2.13 details; Sui's BCS `TransactionData`
   layout + `SignatureScheme` enum value at the targeted version. The synthesizer
   did not itself fetch these primary sources this cycle.
4. **ML-KEM (LATER-4): build or keep the limit?** Feasibility is unblocked
   (`crypto/mlkem` stdlib + CMVP). Default recommendation: **keep the
   signatures-only contract** plus a one-line doc note, unless a concrete
   key-establishment need exists.
5. **Cosmos #26872 (LATER-1): do not pre-build against captured API names.** Still
   OPEN/BLOCKED/CHANGES_REQUESTED, breaking (`!`); helper/flag names and the
   PQHD-by-default decision may change, and the first tagged SDK release carrying
   it is unknown.

---

## 8. Input-quality note

Both upstream artifacts are current (re-verified 2026-12-07 at HEAD `be3deb7`) and
mutually consistent. The code-auditor ran and quoted every verification command
(all 10 modules green; no leak/bug). The spec-tracker performed a genuine
upstream/web + primary-source scan and **self-corrected the prior cycle's Sui/NEAR
error**, which is the backbone of this plan. The one standing limitation, flagged
by the spec-tracker and carried into NEXT-1/NEXT-2 and Open Question 3: the
Sui/NEAR **version/date/gas** specifics are secondary-sourced and must be
primary-confirmed before an adapter build relies on them. No decision-critical gap
remains that requires re-tasking an agent.

**Confidence per tier:** NOW **verified** (doc self-contradiction + code locations
confirmed on disk by the auditor). NEXT-1/NEXT-2 **verified** on scheme/merge
(primary), **likely** on versions/dates (secondary) — a real strategic opening,
but the first build step is primary-source confirmation, not code. NEXT-3
**verified** (fuzz gap confirmed). LATER tier **upstream-blocked, tracking, or
permanent by design**.
