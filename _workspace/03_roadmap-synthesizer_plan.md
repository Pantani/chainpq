# chainpq — Next-Steps Plan (refresh after the adapter expansion)

_Synthesized on 2026-12-06 by the next-steps harness (spec-tracker + code-auditor
→ roadmap-synthesizer). Branch `Pantani/next-steps-63e41e`, HEAD `7cd448d`
(#18 "repair adapter lists mangled by union merges"). The previous plan
(`_workspace_prev/03_roadmap-synthesizer_plan.md`) was made at HEAD `4f7a4ba`, **before**
the adapter wave #13–#18 — so this is a refresh with heavy drift, not a cosmetic
diff._

Sources: `_workspace/01_code-auditor_findings.md` (internal — all 10 Go modules,
each check executed and cited), `_workspace/02_spec-tracker_candidates.md`
(external — each claim tied to a primary source), reconciled with
`docs/ROADMAP.md`.

---

## Executive summary

**The state is excellent and the cycle is light — honestly.** The code-auditor ran the
full gate across the **10 modules** (`.`, `adapters/{cosmos, cosmos-next, ethereum,
bitcoin, near, aptos, sui, substrate, solana}`): all compile, pass `vet`,
`golangci-lint` 0 issues, `gocyclo ≤6`/`gocognit ≤8`, race-clean tests, ≥90%
per-package coverage, and `govulncheck` with **0 called vulnerabilities** everywhere.
No secret-leak path in the seven new adapters. The previous cycle
(pins 200/202, `xiLen`, multi-scheme godoc sweep) is all
resolved.

**The most important move this cycle was NOW-1: the missing scheme guard
in the Substrate adapter (CODE-1), ✅ already fixed in this PR (#19).** It was the only
real correctness/consistency gap in the code — `substrate.SignOperation` was the only one of
the seven Go-only adapters that did not reject ML-DSA-44/87, leaving a late
fail-closed trap with no cross-scheme rejection test; it now rejects, with a
table-driven test. Everything else is documentation drift
(internal and `COMPATIBILITY.md` against upstream reality) and
copy-paste debt.

The two **new and material** external signals: **Sui** now has **native** ML-DSA-65
on devnet (SPEC-15) and **NEAR** reportedly shipped native in-protocol ML-DSA
signing (SPEC-16, level unconfirmed). Both make the `docs/COMPATIBILITY.md` caveats
("no native ML-DSA verification exists") **factually in drift** — it becomes a doc fix
now and opens real-adapter candidates in the future. None of this implies readiness
for real funds.

**The hard gate stays fixed and above everything else.**

---

## The hard gate (fixed — reaffirmed)

chainpq **cannot** protect real funds, production keys, or anything of
value until **all three** hold:

1. the PQHD derivation it targets reaches a **stable (v1.0, non-draft)** release,
2. the implementation passes an **independent third-party security audit**, and
3. the release notes **remove the EXPERIMENTAL marker**.

**What currently blocks the gate (re-verified 2026-12-06):**
- **(1) PQHD is still a draft, no release.** The HEAD of `github.com/pqdh/pqhd` is still
  exactly the pinned commit `c98c938…`, **with no tags/releases** (SPEC-1). The derivation
  will change before v1.0; the keys are not stable between draft revisions.
- **(2) No independent audit has happened.** The in-house CKD glue
  (`bip32.go`) has a review doc + dedicated fuzzers, but remains home-grown
  crypto glue and part of the eventual audit surface.
- **(3) The EXPERIMENTAL marker stays** until (1) and (2) hold.

Nothing in the tiers below implies readiness. Using a stdlib primitive
(`crypto/mldsa`) does **not** make the surrounding system validated or audited.

---

## Scheme convergence — the framing that cuts across everything (SPEC-17)

All adapters emit **ML-DSA-65**. But the chains split by *which* PQ scheme
they adopt, and only two converge with chainpq:

| Upstream scheme | Chains | Situation for chainpq |
|---|---|---|
| **ML-DSA-65** (chainpq's) | **Cosmos** (#26872, SPEC-2) · **Sui** (native on devnet, SPEC-15) | only convergent targets |
| **ML-DSA-44** | Ethereum (EIP-8051/8164, SPEC-7/8) · Solana recovery keys (SPEC-13) | adapter emits 65, not 44 |
| **Hash-based / SLH-DSA / Falcon (FN-DSA)** | Aptos (AIP-137) · Polkadot (SPEC-14) · Sui's vault track · Bitcoin candidates (SPEC-12) · Falcon "under consideration" on NEAR | chainpq does not implement (blocked on stdlib) |

Honest consequence: most adapters remain **illustrative** even with
real PQ work landing upstream, because upstream targets a different scheme. Only
Cosmos and Sui are convergence bets. This should go into `ROADMAP.md` (NEXT-3)
so the prototypes are not mistaken for convergence.

---

## NOW — small, verified, unblocked

### [NOW-1] Fix the missing scheme guard in the Substrate adapter + cross-scheme rejection test ⭐
- **Status:** ✅ RESOLVED in this PR (#19, `fb688ce`) — `derivation.MLDSA65` guard (with `chainpq.ErrUnsupportedScheme`) + `TestSignOperationWrongScheme` added; 7/7 Go adapters now reject the wrong scheme. The description below reflects the `7cd448d` baseline.
- **Type:** fix (correctness/consistency + test gap) · **Impact:** high (only
  real correctness gap in the code; contract inconsistent with the 6 siblings) ·
  **Effort:** S · **Depends-on:** nothing · **Confidence:** verified (location
  checked on disk by the auditor)
- **From:** CODE-1. `adapters/substrate/substrate.go:183-193` — `SignOperation` only does the
  `key == nil` check; the package imports only `.../signature`, not `chainpq`/`derivation`.
  Because `signature.MLDSA65Key` is a type alias for `signature.Key` (with a scheme
  tag), a key made with `signature.NewFromSeed(derivation.MLDSA44/87, xi)` is
  assignable to `substrate.SignOperation`. The other six adapters reject it with
  `chainpq.ErrUnsupportedScheme`; Substrate does not — it would sign with ML-DSA-44/87,
  return a 2420/4627-byte signature advertising `SignatureSize = 3309`, and its
  own `VerifyOperation` would reject it by size (`substrate.go:204`). A late
  fail-closed trap, not a security hole. Substrate (#11) predates the guard
  (#12) and was not swept; it is also the only adapter **without** a cross-scheme
  rejection test (6/7 have one).
- **First step:** after the nil-check, add
  `if key.Scheme() != derivation.MLDSA65 { return nil, nil, fmt.Errorf("%w: adapter requires ML-DSA-65, got %s", chainpq.ErrUnsupportedScheme, key.Scheme()) }`;
  add the `chainpq` + `derivation` imports; add a table-driven ML-DSA-44/87
  rejection test mirroring the siblings; update the `SignOperation` doc-comment
  and the "Fixed" block in `CHANGELOG.md`.
- **Done-when:** the guard exists, the cross-scheme rejection test passes, and `grep` over
  `adapters/*/*_test.go` shows 7/7 adapters with a rejection test. All gates
  green.
- **Sources:** `adapters/substrate/substrate.go:183-193`, siblings in
  `adapters/{ethereum:150,solana:169,near:204,aptos:179,sui:186,bitcoin:214}.go`,
  `CHANGELOG.md:11-19`.

### [NOW-2] Rewrite `docs/DEPENDENCIES.md` for the 10 modules (folds in CODE-3)
- **Type:** fix (drift / supply-chain) · **Impact:** medium (the dependency/
  license surface is a headline claim of chainpq; the doc gives an incomplete and
  misleading picture) · **Effort:** M · **Depends-on:** nothing · **Confidence:** verified
- **From:** CODE-2 + CODE-3. `docs/DEPENDENCIES.md:8-16` still describes a
  "three-module" repo (root, Cosmos, Ethereum); the per-module tables (`:41-59`) and the
  `govulncheck` table (`:66-70`, 3 rows) omit `cosmos-next`, `bitcoin`, `near`, `aptos`,
  `sui`, `substrate`, `solana`. Not documented concretely: `golang.org/x/crypto`
  (BLAKE2b) is a new direct dep of **sui** and **substrate** (+ `golang.org/x/sys`
  indirect); `cosmos-sdk v0.55.1` is a new surface in **cosmos-next**;
  bitcoin/near/aptos/solana add no third-party dependency — they require only the
  core module `github.com/Pantani/chainpq` (via `replace => ../..`), which the doc does not state.
  CODE-3 is the parallel stale claim in `docs/ROADMAP.md:46` ("govulncheck across all
  three modules") and `docs/DEPENDENCIES.md:64` ("all three modules have 0").
- **First step:** rewrite the enumeration for the 10 modules; add
  dependency/license rows (x/crypto BSD-3-Clause for sui+substrate; cosmos-sdk
  Apache-2.0 for cosmos-next; "only the core module `github.com/Pantani/chainpq`, no
  third-party dependency" for bitcoin/near/aptos/solana); extend the
  `govulncheck` table to 10 rows (all
  **0 called**; cosmos and cosmos-next with **3 not-called** each); swap "three
  modules" for "all 10 modules" in `ROADMAP.md:46`. _Note: `CHANGELOG.md:303,320` uses
  the same phrase inside dated release blocks — Keep-a-Changelog is append-only;
  do **not** touch._
- **Done-when:** DEPENDENCIES.md enumerates 10 modules with dep/license rows and 10
  govulncheck rows; no current-state "three modules" claim survives outside
  the historical CHANGELOG blocks.

### [NOW-3] Consolidated drift sweep in `COMPATIBILITY.md`/`ROADMAP.md` (SPEC-12/15/16/17) + typo CODE-5
- **Type:** fix (doc-drift) · **Impact:** medium (the chain caveats are becoming
  factually false as real PQ lands upstream) · **Effort:** S–M ·
  **Depends-on:** nothing for the doc fix · **Confidence:** see per-item below
- **From:** SPEC-12 + SPEC-15 + SPEC-16 + SPEC-17 + CODE-5 — same root: the adapter
  wave ran faster than the compatibility docs. Items, **each with its own
  confidence**:
  - **Sui (SPEC-15) — _verified_ (native on devnet) / _likely_ (dates).** The
    Sui section of `docs/COMPATIBILITY.md` states "ML-DSA is **not** a native key type … no
    native on-chain ML-DSA verification exists". False since devnet protocol 139
    (devnet-v1.82.0, 12-Oct-2026): Sui adopted **native ML-DSA-65** — exactly the
    scheme chainpq emits — with testnet **already available** (Sui blog update of
    3-Dec-2026; the FAQ still says "progressing toward Testnet") and mainnet targeted
    Q1-2027. → soften to "no native ML-DSA-65 on **mainnet** yet (devnet protocol
    139 / testnet already have it; mainnet targeted Q1-2027)", keeping that the adapter payload is still a prototype,
    not the real BCS `TransactionData`.
  - **NEAR (SPEC-16) — _verified_ (native ML-DSA signing exists) / _level not
    confirmed_.** The NEAR blog says native ML-DSA signing landed in protocol
    in Q2-2026; the NEAR caveat in `COMPATIBILITY.md` still says "ML-DSA is not a native
    key type … possible only inside a WASM contract". → soften to acknowledge
    native ML-DSA access-keys, **but** without claiming parity: the blog **does not state the level**
    (44/65/87) — see Open Question #2. Keep the honest scope (the adapter digest
    is not the real Borsh hash).
  - **Bitcoin (SPEC-12) — _verified_.** Cite **BIP-360** (P2MR) by name in the
    Bitcoin section as the real soft-fork vehicle the adapter alludes to, replacing the
    hypothetical `OP_CHECKMLDSA` framing with "a future BIP scheme layered
    on top of BIP-360's P2MR", keeping "cannot be spent on any network today". BIP-360
    **explicitly does not** add PQ signature verification.
  - **Scheme-split framing (SPEC-17) — _verified_.** Add to
    `docs/ROADMAP.md` the short "per-chain PQ scheme alignment" note (the table
    above), so the prototypes are not read as convergence bets.
  - **Typo (CODE-5) — _nit_.** `adapters/aptos/aptos.go:254`: "Keccac-256" → "Keccak-256"
    (exported godoc, reaches `go doc`/pkg.go.dev).
- **First step:** edit the Sui, NEAR, and Bitcoin sections of `docs/COMPATIBILITY.md`,
  the scheme-split note in `ROADMAP.md`, and the typo in `aptos.go`, in a single docs
  commit (the typo can ride along since it is one line).
- **Done-when:** the Sui/NEAR/Bitcoin sections reflect the re-verified upstream reality
  without claiming unproven parity; `ROADMAP.md` has the scheme-split note; `grep`
  for "Keccac" returns nothing.

---

## NEXT — one decision each (sequenced after NOW)

### [NEXT-1] Eliminate the copy-paste debt across the seven Go-only adapters — shared helper _or_ consistency gate (CODE-4)
- **Type:** tech-debt (prevention) · **Impact:** high over time (it is the **root cause** of
  CODE-1; with no gate, the next adapter repeats the drift) · **Effort:** M (consistency
  test) / L (shared package + re-point adapters) · **Depends-on:**
  architectural decision (below) · **Confidence:** verified
- **From:** CODE-4. Each adapter re-declares, byte-for-byte or nearly: `PubKeySize = 1952` /
  `SignatureSize = 3309`; the `ErrNilKey`/`ErrInvalidPubKey`/`ErrInvalidSignature` trio;
  `clampNonNegative`; a `sha256sum`/`sha3sum`/`blake2256` helper;
  `leUint64`/`appendLEUint64`/`appendLEUint32`; the nil+scheme guard; and the
  length-check preamble of `VerifyOperation`. The duplication has already produced real
  divergence: (a) CODE-1 (Substrate lost the guard); (b) API-signature drift —
  `substrate.EstimateExtrinsicBytes` and its `clampNonNegative` return `uint64`
  while the structurally identical estimators of aptos/bitcoin/near/solana/sui
  return `int` (ethereum's `uint64` is defensible — it is gas, not bytes). There is no test
  nor lint that pins cross-adapter consistency. Structural obstacle: each adapter is its
  own module with `replace … => ../..`, so a shared helper must live
  in the importable core module, not in a sibling adapter.
- **Decision (see Open Question #1):** (i) extract constants/errors/encoders/guards into
  a core-module package that the adapters import — collapses the ~7× duplication and makes
  the guard impossible to forget (durable, L); or (ii) keep the adapters isolated and
  add a cross-adapter consistency test (equal sizes, guard present,
  and each estimator's signature as expected **per adapter** — not uniform:
  `substrate.EstimateExtrinsicBytes` and `ethereum`'s gas-estimator return `uint64`,
  the other five return `int`) — a cheap guardrail (M).
- **First step:** the maintainer chooses (i) or (ii); if (ii), write the test
  first (it would close CODE-1 as a regression-blocking side effect).
- **Done-when:** either a shared core package exists and all adapters import it,
  or a cross-adapter consistency test fails when an adapter diverges in
  size/guard/estimator-signature.

### [NEXT-2] Decide whether the Ethereum adapter moves to ML-DSA-44 (scheme 200) against EIP-8051 — _DECISION (carried over), blocked on draft_
- **Type:** feature (or tracking) · **Impact:** medium (only adapter whose target spec is
  ML-DSA-44) · **Effort:** M · **Depends-on:** EIP-8051 reaching Review/Last Call with
  stable key encoding · **Confidence:** likely (gated on draft)
- **From:** SPEC-7 + SPEC-8. The Ethereum adapter stays hardwired to ML-DSA-65
  (`adapters/ethereum/ethereum.go`). The two live PQ proposals in Ethereum target
  **ML-DSA-44**: EIP-8051 (verification precompile, **Draft**, ML-DSA-44-only, accepts an
  **expanded** 20,512-byte key — not chainpq's 1312 B FIPS 204 key — and
  verifies a fixed 32 B message with no FIPS 204 framing) and EIP-8164 (native
  ML-DSA-44 key delegation via EIP-7702, `0xef0101`, **Draft**). The maintainer's
  NEXT-1 memory already records: do not re-point the adapter until an EIP reaches Review/Last Call.
- **First step (before any build):** confirm whether EIP-8051's expanded-key
  encoding is stable enough to target, and scope the
  FIPS-204-encoded → expanded-key conversion.
- **Done-when:** either (a) a recorded decision to defer to track-only until EIP-8051
  Review/Last Call, or (b) an adapter spike with the conversion, round-trip-tested
  against EIP-8051 vectors, under the EXPERIMENTAL marker. **A maintainer judgment
  call, not a free win.**

### [NEXT-3] (already absorbed into NOW-3) scheme-split note in ROADMAP
_The SPEC-17 framing note is in NOW-3 because it is pure doc editing; listed here
only for SPEC-17 traceability._

---

## LATER — blocked upstream or out of scope (track, don't build)

| Item | From | Why later / confidence |
|------|----|---------------------------|
| **[L-1] Mnemonic-level derivation parity test against cosmos-sdk (default PQHD)** | SPEC-2 | The only real feature candidate, and **blocked**. cosmos-sdk **PR #26872** ("derive ML-DSA-65 account keys with PQHD (BIP85) by default") **still open and blocked** (re-verified 2026-12-06): change-requests from dianab-cl (13-Nov) and aljo242 (17-Nov) still block, despite the re-review request on 3-Dec at head `7ba669f103`; no milestone/target release. It adopts the **byte-identical** path + scheme index 201 as the SDK **default**. **When it merges + ships in a tagged release**, add a "same mnemonic → same `xi`/pubkey" test against the SDK default-PQHD and promote the claim "derivation parity = NO". Until then, keep the v0.55.x caveat unchanged. _Verified: path/default/blocked-state; likely: final API shape and target release._ |
| **[L-2] Real Sui adapter (over native ML-DSA-65)** | SPEC-15 | Genuine convergence (2nd chain, with Cosmos, where chainpq's ML-DSA-65 keys can be natively verifiable). Blocked until the BCS `TransactionData` signature format + ML-DSA-65 flag-byte stabilize on mainnet (ideally a published SIP). _Verified (native devnet + testnet, blog of 3-Dec-2026); likely (mainnet Q1-2027 is a project target)._ |
| **[L-3] Real NEAR adapter** | SPEC-16 | Blocked on confirming NEAR's ML-DSA **level** and the signature payload format (Borsh `Transaction` hash). The doc-fix goes now (NOW-3); the real adapter waits. _Verified (native signing exists); open question (level)._ |
| **[L-4] Re-pin PQHD to v1.0** | SPEC-1 | Upstream HEAD is still the pinned commit `c98c938…`, no tags. Pure monitoring; a re-pin is a coordinated move (code + vectors + `PROVENANCE.json` + CHANGELOG), never an isolated bump. Optional: a dated "pin re-verified 2026-12-06" note. _Verified._ |
| **[L-5] SLH-DSA (FIPS 205, schemes 300–311)** | SPEC-5 | The registry marks 300–311 active, but the Go stdlib still has **no `crypto/slhdsa`** nor an accepted proposal. It violates the stdlib-only / no-hand-rolled-crypto rule. Track the stdlib proposal. **It would unblock Aptos (AIP-137) and Sui's vault track.** _Verified._ |
| **[L-6] ML-KEM (FIPS 203)** | SPEC-6 | Out of scope by design — chainpq is a *signature* library. The viability blocker is gone (`crypto/mlkem` is stdlib), but if needed it would be a *separate* capability, never on the signing path. _Verified._ |
| **[L-7] FN-DSA / Falcon (FIPS 206, 400/401)** | SPEC-10 | Genuinely *reserved* (params undefined) pending FIPS 206, still draft (no IPD date confirmed from a primary NIST page). It is the scheme Polkadot (SPEC-14) and NEAR (Falcon "under consideration") name. Revisit after finalization + params in the registry + a Go primitive. _Verified (reserved); publication date not confirmed._ |
| **[L-8] Multisig / aggregation** | ROADMAP | No new signal; a candidate once single-key derivation + the scheme set stabilize. |
| **[L-9] EIP-8164 / account abstraction (ML-DSA-44)** | SPEC-8 | Draft; reinforces the NEXT-2 direction. Keep the "prototype, not a ratified ERC" framing. _Likely (Draft status carried from the previous pass, not re-fetched)._ |
| **[L-10] ERC-8499 / ERC-8517 tracking** | SPEC-9 | PQHD ≠ ERC-8499 (SLH-DSA / HKDF-SHA512, no BIP-32) is correct; the ERC-8517 pointer is already in the docs. Pure tracking. _Likely (lifecycle not exposed on the page)._ |
| **[L-11] Aptos / non-illustrative adapter** | SPEC-17 | AIP-137 = **SLH-DSA**, not ML-DSA; a real Aptos path needs SLH-DSA (blocked on L-5). The current ML-DSA-65 adapter does not align with Aptos's PQ direction. _Verified (AIP-137=SLH-DSA); likely (Accepted vs proposed status disputed)._ |

---

## Reconciliation vs `docs/ROADMAP.md`

| ROADMAP item | Status | Plan item |
|-----------------|--------|---------------|
| Alpha scope: isolated adapters — real Cosmos + ETH/Solana/Substrate/NEAR/Aptos/Sui/Bitcoin prototypes (L32-44) | **done / listed** — the 10 modules exist and are gated in CI | cycle context |
| Alpha: "govulncheck across all three modules" (L46) | **superseded / drift** — CI runs on the 10, all 0-called | NOW-2 (CODE-3) |
| Additional schemes ML-DSA-44/65/87 behind `signature` (L73-79) | **done** — three schemes live, table-driven pins | shipped (previous cycle) |
| PQHD draft tracking (L61-63) | **listed** — pinned commit, no tags | L-4 |
| BIP-85 alignment w/ Cosmos, PR #26872 (L64-72) | **listed** — sharpened: PQHD is the *default* in #26872, still open/blocked | L-1 |
| Additional schemes → SLH-DSA (L76-79) | **listed** — blocked on Go stdlib | L-5 |
| ML-KEM (L80-82) | **listed** — parked, out of scope | L-6 |
| Multisig / aggregation (L83-84) | **listed** — unchanged | L-8 |
| Ethereum post-quantum (tracking only) (L85-93) | **listed** — decision carried over | NEXT-2 |
| _(new)_ Substrate with no scheme guard (`substrate.go:183-193`) | **new → ✅ resolved in this PR (#19)** — only correctness gap | NOW-1 |
| _(new)_ `DEPENDENCIES.md` covers 3 of 10 modules | **new** | NOW-2 |
| _(new)_ Sui/NEAR/Bitcoin caveats in `COMPATIBILITY.md` in drift (SPEC-12/15/16) | **new** | NOW-3 |
| _(new)_ Copy-paste debt with no helper/gate (7 adapters) | **new** | NEXT-1 |
| _(new)_ Per-chain scheme-split note (SPEC-17) | **new** | NOW-3 |
| _(new)_ "Keccac" godoc typo (`aptos.go:254`) | **new** | NOW-3 |
| _(new)_ Real Sui/NEAR adapter over native ML-DSA | **new** (blocked) | L-2 / L-3 |

---

## What changed vs the previous plan (diff — a cycle with heavy drift)

The previous plan was at HEAD `4f7a4ba`, **before** adapters #13–#18 — so the
drift is large, not cosmetic.

- **Resolved / dropped:** the **previous NOW-1** (multi-scheme godoc sweep: `errors.go`,
  `doc.go`, `backend.go`, `ROADMAP.md`, `pqhdv010/path.go`) was applied in full —
  the auditor confirms prior-CODE-1..4 all FIXED. The **previous NEXT-2** (seam for the
  backend-unavailable path + `wallet` coverage headroom) is **resolved**:
  `signature` and `wallet` are now at **100.0%** (were 93.8% / 91.4%) via a test seam,
  no package near the floor.
- **Carried over:** the **previous NEXT-1** (Ethereum ML-DSA-44 / EIP-8051 decision) remains
  as **NEXT-2** — still a decision, still gated on draft.
- **New this cycle (fruit of the adapter wave):**
  - **NOW-1** — missing scheme guard in Substrate (CODE-1), the only real fix.
  - **NOW-2** — rewrite of `DEPENDENCIES.md` for 10 modules (CODE-2/3).
  - **NOW-3** — drift of the chain caveats against upstream reality: **Sui with
    native ML-DSA-65** (SPEC-15) and **NEAR with native ML-DSA** (SPEC-16) are genuinely new
    convergence signals; Bitcoin BIP-360 by name (SPEC-12); scheme-split
    (SPEC-17).
  - **NEXT-1** — copy-paste debt across the seven adapters (CODE-4), a new category.
  - **L-2 / L-3 / L-11** — real-adapter candidates (Sui/NEAR) and the Aptos mismatch,
    all new.
- **Headline re-prioritization:** the previous plan had "a cosmetic doc sweep" as its
  headline (the pins were already locked). **This cycle the headline is a real code
  fix (NOW-1)** — more substantive than the previous one, though still
  light overall.
- **Trackers (LATER):** L-1 (#26872 re-verified open/blocked), L-4 (PQHD),
  L-5 (SLH-DSA), L-6 (ML-KEM), L-7 (FN-DSA), L-8 (multisig), L-9/L-10 (EIPs/ERCs)
  carried over; no material upstream movement beyond the Sui/NEAR convergence.

---

## Open questions / maintainer decisions (nothing silently discarded)

1. **NEXT-1 — shared helper vs consistency gate.** Extract a shared core
   package (durable, L, makes the guard impossible to forget, but breaks the adapters'
   per-module isolation) or add a cross-adapter consistency test
   (cheap, M, keeps isolation)? The debt already caused CODE-1 and the
   `uint64` vs `int` drift in the estimators.
2. **SPEC-16 — NEAR's ML-DSA level (spec-vs-reality conflict).** The NEAR blog
   confirms native in-protocol ML-DSA signing (Q2-2026) **but does not state the level**
   (44/65/87). The current `COMPATIBILITY.md` caveat says "not a native key type".
   We keep both: the NOW-3 doc-fix acknowledges native existence **without** claiming
   parity; a real adapter (L-3) is blocked until the level is confirmed. _How
   far to soften the caveat before confirming the level?_
3. **SPEC-15 — Sui, how far to soften.** ML-DSA-65 is native on **devnet** (protocol 139);
   testnet already available (Sui blog, 3-Dec-2026; FAQ still says "progressing toward
   Testnet") and mainnet "Q1-2027" is a project target, with no formal SIP found. NOW-3 softens to "not on mainnet yet"; the real adapter (L-2) waits for the
   signature format to stabilize. _Confirm: softening now is safe, but do not
   claim mainnet._
4. **L-1 — final shape of #26872.** A breaking PR (`!`), still blocked on two
   change-requests; helper names / error sentinels / the spelling of `--legacy-bip44`
   read from the live PR may change before merge, and the "PQHD by default"
   decision itself may be revised. Do **not** build the parity test against the captured
   names until merge + tagged release.
5. **NEXT-2 — Ethereum ML-DSA-44 adapter.** Point scheme 200 at an EIP-8051 path now
   (accepting a Draft target + 1312 B → 20,512 B key conversion), or defer to
   track-only until Review/Last Call? The maintainer's memory (NEXT-1) favors deferring.
6. **Non-201 parity vectors.** Upstream exposes `public_key_sha256` keygen vectors
   but **no signature vectors** for 200/201/202 — sign/verify stays round-trip-
   tested, not vector-compared (consistent across the three schemes, but worth noting
   before any external parity claim).
7. **SPEC-17 — status of Aptos's AIP-137.** Sources diverge between "Accepted" and
   "proposed"; the canonical AIP-cycle state was not fetched from the AIP repo this pass.

---

## Signal conflicts made explicit (spec vs code/docs)

- **Native Sui/NEAR vs the "non-native" caveat (SPEC-15/16 vs `COMPATIBILITY.md`):** the biggest
  conflict this cycle. The spec-tracker verified native ML-DSA-65 on Sui devnet and
  native ML-DSA signing on NEAR; the docs say "no native ML-DSA verification
  exists". It is real drift. Resolved as a doc fix (NOW-3) **with limits**: Sui only on
  devnet/testnet (not mainnet), NEAR with level unconfirmed — we do not claim parity.
  Real adapters stay in LATER (L-2/L-3) behind format stabilization.
- **Ethereum scheme (SPEC-7/8 vs `adapters/ethereum`):** upstream targets ML-DSA-44; the
  adapter implements ML-DSA-65. Both kept as the NEXT-2 decision — "just switch to
  44" is not a safe default while EIP-8051 is Draft with divergent key encoding.
- No other conflicts. CODE-1 and CODE-4 share a root (copy-paste) and are chained
  (NOW-1 fixes the instance, NEXT-1 the cause), not double-counted.

---

## Input quality note

Both upstream artifacts are current (re-verified 2026-12-06 against HEAD `7cd448d`
and primary sources) and mutually consistent. The code-auditor ran and cited every
gate check across the 10 modules; the spec-tracker tied each claim to a primary
source with a confidence label. No decision-critical gap requires re-tasking
an agent. Aggregate confidence: **NOW-1 high** (verified bug, S); **NOW-2/NOW-3 high on
fact / medium on wording** (verified drift; NEAR level open); **NEXT-1
verified** (measured debt); **NEXT-2 likely** (gated on Draft); **LATER tier
blocked upstream by design** — the most valuable convergence bets (Cosmos
parity, real Sui/NEAR adapter, Ethereum ML-DSA-44) are all externally blocked,
and that is why the cycle is legitimately light.
