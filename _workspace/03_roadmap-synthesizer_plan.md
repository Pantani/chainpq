# chainpq — Next-Steps Plan (refresh)

_Synthesized 2026-12-06 by the chainpq next-steps harness (spec-tracker +
code-auditor → roadmap-synthesizer). Branch: `Pantani/next-steps-b10cae`,
HEAD `cbc6b0c` (PR #4 ML-DSA-44/87 + Wallet.Verify, PR #5 bip32 fuzz + NOW fixes
merged)._

Sources: `_workspace/01_code-auditor_findings.md` (internal, every check
executed and quoted), `_workspace/02_spec-tracker_candidates.md` (external, every
claim sourced to a primary reference), diffed against
`_workspace_prev/03_roadmap-synthesizer_plan.md`.

## Executive summary

This is an **update run, and most of last cycle shipped.** The prior plan's entire
NOW tier (NOW-1/3/5) and NEXT tier (NEXT-1/2/3) are **implemented and merged** via
PR #4 and PR #5 — ML-DSA-44/87 schemes are live behind the `signature` wrapper,
`Wallet.Verify` exists, the btcd supply-chain trim landed (root `govulncheck`
26→**0**), the hand-rolled `bip32.go` has a focused review + dedicated fuzzers, and
the registry-pin / doc / fuzz-corpus / vector-oracle fixes are in. All three
modules build, vet, lint (0 issues), pass complexity + race + ≥90% coverage gates,
and report **0 reachable** vulnerabilities. **No live correctness or secret-leak
bugs exist.**

What remains is narrow: NEXT-1 (adding the two schemes) quietly **reopened the old
registry-pin gap** for the newcomers — index 200 (ML-DSA-44) and 202 (ML-DSA-87)
have their OID/category/index asserted **nowhere**, and there are no
`registry-200.json`/`registry-202.json`. **The single most valuable move is
CODE-1: extend the pin regression to all three active schemes.** Everything else is
a small durability/accuracy fix or is blocked on upstream (cosmos-sdk PR #26872,
PQHD v1.0, EIP-8051 draft).

**The gate is unchanged and sits above all of this.**

## The hard gate (immovable — restated)

chainpq must **not** protect real funds / production keys until **all three** hold:

1. the PQHD derivation it targets reaches a **stable (v1.0, non-draft)** release,
2. the implementation passes an **independent, third-party security audit**, and
3. the release notes **drop the EXPERIMENTAL marker**.

**What currently blocks it:** (1) PQHD upstream is still the same pinned draft
commit `c98c938…` with **no release tags** (SPEC-1, re-verified 2026-12-06); (2) no
independent audit has happened. The merged btcd trim replaced a reviewed library
with an in-house 138-line `bip32.go` CKD — this *expands* the eventual audit
surface (it has its own review doc + fuzzers, but it is now in-house crypto glue),
so it does not shrink the gate. Nothing in this plan implies readiness.

## What shipped last cycle (closed since the prior plan)

| Prior item | Shipped as | Evidence |
|------------|-----------|----------|
| NOW-1 registry pin → executable test | `TestRegistryPinMLDSA65` pins 201 index/oid/category/output_bytes/inputs | code-auditor CODE-2 status (now **partial** — see CODE-1) |
| NOW-2 doc "reserved"→"active" + mldsa version | DERIVATION.md/ROADMAP say 200/201/202 active | SPEC-4 RESOLVED; SPEC-11 mostly (README L23 residual) |
| NOW-3 persist derivation fuzz corpus | `FuzzDeriveMLDSA65Seed/` (8 seeds) + `FuzzCombine/` + `FuzzDeriveNode/` | CODE-3 status FIXED |
| NOW-4 close vector-test oracle | `vectors_test.go:148-158` runs full xi→sha256(PublicKey()) oracle, all 3 schemes | CODE-4 status FIXED |
| NOW-5 EIP-8051 Ethereum caveat | COMPATIBILITY.md:189-202 spells out Draft/ML-DSA-44-only + encoding mismatch | SPEC-7 RESOLVED |
| NEXT-1 add ML-DSA-44 (200) + ML-DSA-87 (202) | derivable/signable/verifiable behind `signature`; `derivation.MLDSA44/65/87` | SPEC-3 RESOLVED |
| NEXT-2 btcd trim decision | **merged** — btcd gone from `go.mod`, root govulncheck 26→0, hand-rolled `bip32.go` + BIP32-REVIEW.md + fuzzers | CODE-1(prior) FIXED |
| NEXT-3 wallet Verify + coverage | `(*Wallet).Verify` added; wallet 91.4%, signature 93.8%, pqhdv010 94.9% | CODE-6 FIXED, CODE-5 improved |

Net: the prior plan is essentially burned down. The items below are what the new
pass surfaced plus the still-blocked trackers.

---

## NOW — small, verified, unblocked (lock the new schemes)

### [NOW-1] Pin ML-DSA-44 (200) and ML-DSA-87 (202) in the registry regression — _fix/coverage, S, verified_ ⭐
**From:** CODE-1 (medium). NEXT-1 promoted 200 (cat 2) and 202 (cat 5) to active,
but `derivation/registry_test.go` pins **only** 201. A `grep` for the ML-DSA-44 OID
(`…3.4.3.17`) and ML-DSA-87 OID (`…3.4.3.19`) across the whole repo returns
**nothing** — only the ML-DSA-65 OID (`…3.4.3.18`) appears anywhere. There are no
`registry-200.json`/`registry-202.json`; the index/OID/category/status for the two
new schemes live only in prose (`docs/DERIVATION.md:103`). A silent/wrong re-pin of
200 or 202 would pass CI. This is the exact CODE-2 gap from last cycle, **reopened**
for the schemes added since it was closed — the highest-value internal item.
**First step:** add `testdata/pqhd-v0.1.0/registry-200.json` (OID `…3.4.3.17`, cat
2, active, output_bytes 32, inputs `[{xi,32}]`) and `registry-202.json` (OID
`…3.4.3.19`, cat 5, …); convert `TestRegistryPinMLDSA65` into a table-driven test
over all three schemes, also asserting `MLDSA44==200`, `MLDSA65==201`,
`MLDSA87==202` and `Scheme.String()` round-trip.
**Done when:** editing any pinned field of 200/201/202 fails the suite — the
"STOP and re-pin" rule guards the whole active set, not just 201.

### [NOW-2] Fix the COMPATIBILITY.md pin-evidence citation — _fix/doc, S, verified_
**From:** CODE-2 (low). `docs/COMPATIBILITY.md:24` cites `registry-201.json` as the
pinned evidence that 200/201/202 are all active, but that file holds **only** the
201 entry; 200/202's active status is shown only by the case-vector files
(`200.json`/`202.json`), not registry-metadata. Minor, but it misrepresents what is
pinned.
**First step:** resolve with NOW-1 — once `registry-200.json`/`registry-202.json`
exist, cite all three; until then, soften the claim to name only what
`registry-201.json` actually contains.
**Done when:** the compat table's cited evidence matches the files on disk.

### [NOW-3] Decouple the signature xi-length gate from `mldsa.PrivateKeySize` — _fix/tech-debt, S, verified_
**From:** CODE-3 (low). `signature/signer.go:74-75` validates (and prints in a
user-facing error) the xi length against the stdlib constant
`mldsa.PrivateKeySize` instead of the chainpq/registry 32-byte invariant
(`output_bytes == 32`). It equals 32 today so it is **not a live bug**, but it
conflates "xi" (the KeyGen seed) with "ML-DSA private key", and a future Go
redefining `PrivateKeySize` (e.g. an expanded key) would silently change chainpq's
accepted seed length. `experimental/pqhdv010/derive.go:56` already keeps a local
`xiLen = 32`; `signature` should too.
**First step:** add a local `const xiLen = 32` in `signature`, validate/print
against it, and add a one-line test asserting `xiLen == mldsa.PrivateKeySize` so a
backend drift fails loudly instead of silently.
**Done when:** the xi contract is chainpq-owned and a drift in the stdlib constant
trips a test rather than changing behaviour.

### [NOW-4] Fix README `crypto/mldsa` version line — _nit/doc, S, verified_
**From:** SPEC-11 residual. `README.md:23` still says ML-DSA "lives in the standard
library `crypto/mldsa` from Go 1.27"; it has been stdlib **since Go 1.26**
(COMPATIBILITY.md was already corrected). Does not affect the build (chainpq's
1.27.4 floor is a conservative minimum). Pure wording.
**First step:** align README L23 with COMPATIBILITY.md:14. **Done when:** the two
docs agree.

---

## NEXT — a decision each (one real candidate this cycle)

### [NEXT-1] Decide whether to wire the Ethereum adapter to ML-DSA-44 (scheme 200) against EIP-8051 — _feature, M, likely — DECISION NEEDED_
**From:** SPEC-7/8 + code-auditor adapter note. Now that scheme 200 (ML-DSA-44)
exists in core, the ethereum adapter is **not** wired to it. EIP-8051 (the on-chain
ML-DSA verify precompile) aligns **only** on ML-DSA-44 — but it is still **Draft**,
takes an *expanded* public key (not chainpq's 1312-byte FIPS 204 encoding),
verifies a fixed-size message with no FIPS 204 framing, and exposes no context
input. So an adapter path would need a **key-encoding conversion** and would target
an unratified, unshipped precompile. EIP-8164 (ML-DSA-44 via EIP-7702 delegation)
points the same direction but is also draft.
**The tradeoff:** ML-DSA-44 is the one level every live Ethereum PQ proposal
actually targets, so an adapter path is the forward-looking interop move — **but**
building against a Draft EIP risks churn, and the encoding conversion is non-trivial
in-house glue.
**First step before any build:** confirm whether EIP-8051's expanded-key encoding is
stable enough to target, and scope the conversion from chainpq's FIPS 204 encoded
key. Keep it strictly EXPERIMENTAL and framed as "prototype, not a ratified ERC."
**Done when:** either (a) a scoped decision to defer until EIP-8051 reaches
Review/Last Call (track only), or (b) an adapter spike with the encoding conversion,
round-trip tested against EIP-8051 test vectors, behind the EXPERIMENTAL marker.
**This is a judgment call for the maintainer, not a free win.**

### [NEXT-2] Optional: test-seam the backend-unavailable path — _coverage/tech-debt, M (seam) / S (awareness), verified_
**From:** CODE-4 (awareness only). `ErrMLDSAUnavailable`/`backendProbe`
(`signature/backend.go:36-77`, `signer.go:142-144`) only fire when the
`crypto/mldsa` backend is absent (FIPS 140-3 build), which CI does not run — so
those branches are **structurally uncoverable** and every future `signature`/
`wallet` statement ships without their headroom. No regression; flagged so edits
there are sized as needing a paired test.
**First step:** either inject `backendProbe`/`newPrivateKey` behind a func-var seam
so a stubbed-unavailable case covers the wrapped-error paths, or accept the branches
as permanently uncovered and keep all `signature`/`wallet` edits test-paired.
**Done when:** a decision is recorded; if seamed, the unavailable path has a test.

---

## LATER — blocked on upstream or out of scope (track, don't build)

| Item | From | Why later |
|------|------|-----------|
| **[L-1] Cosmos mnemonic-level derivation-parity interop test** | SPEC-2 | cosmos-sdk **PR #26872** ("derive ML-DSA-65 account keys with PQHD (BIP85) by default") is **still open and blocked** — change-requests from Nov 13/17 unresolved, re-review requested Dec 3, no milestone. It adopts chainpq's **byte-identical** path + scheme 201 as the SDK **default**; helper names captured (`hd.AccountKeyDerivations`, `hd.DeriveBIP85Entropy`, `hd.CreateMlDsa65BIP85Path`, `hd.MlDsa65BIP85`), opt-out is `--legacy-bip44`. **Once it merges + ships in a tagged release**, add a same-mnemonic→same-xi/pubkey parity test against the PQHD-default SDK and promote the "derivation parity = NO" claim. Blocked until merge; keep the v0.55.2 parity caveat unchanged meanwhile. Confidence: path/default/state **verified**; final merged API **likely**. |
| **[L-2] PQHD re-pin to v1.0** | SPEC-1 | Upstream HEAD is still the pinned commit `c98c938…`, no tags. Pure monitoring; re-pin is a coordinated move (code + vectors + `PROVENANCE.json` + CHANGELOG) when it advances. Optionally record a dated "pin re-verified 2026-12-06" note. |
| **[L-3] SLH-DSA (FIPS 205) schemes** | SPEC-5 | Registry marks 300–311 active, but Go stdlib still has **no `crypto/slhdsa`** and no accepted proposal (re-confirmed) — adding it conflicts with the stdlib-only / no-hand-rolled-crypto rule. Track for a stdlib proposal. |
| **[L-4] ML-KEM (FIPS 203)** | SPEC-6 | Out of scope by design (chainpq is a *signature* library). Feasibility blocker is gone (`crypto/mlkem` is stdlib) — park as a note; if ever needed it is a *separate* capability, never on the signing path. |
| **[L-5] EIP-8164 / account abstraction** | SPEC-8 | Draft; ML-DSA-44-oriented via EIP-7702. Reinforces NEXT-1's direction. Keep the "prototype, not a ratified ERC" framing; cite EIP-8164/7702. |
| **[L-6] FN-DSA (FIPS 206)** | SPEC-10 | Genuinely *reserved* (400/401, params undefined) pending FIPS 206, still draft (no confirmed publication date). Revisit after finalization + registry params + a Go primitive. |
| **[L-7] Multisig / aggregation** | ROADMAP | No new signal from either agent; remains a candidate once single-key derivation + the scheme set are stable. |
| **[L-8] ERC-8499 / ERC-8517 tracking** | SPEC-9 | PQHD ≠ ERC-8499 (SLH-DSA/HKDF) section is accurate; ERC-8517 validator-key pointer already present. Pure tracking; nothing to add. |

---

## Reconciliation vs `docs/ROADMAP.md`

| ROADMAP item | Status | Plan item |
|--------------|--------|-----------|
| Additional schemes (ML-DSA-44/65/87) | **done** — all three implemented behind `signature` (ROADMAP L59-65 already updated) | shipped last cycle; pin gap → NOW-1 |
| Dependency trim (btcd) | **done** — merged, root govulncheck 0, `bip32.go` + BIP32-REVIEW.md + fuzzers (ROADMAP L39-44 already updated) | shipped last cycle |
| Wallet Verify | **done** — `(*Wallet).Verify` (ROADMAP L29-31) | shipped last cycle |
| PQHD draft tracking | **listed** — still pinned commit, no tags | L-2 |
| BIP-85 alignment w/ Cosmos (PR #26872) | **listed** — sharpened: PQHD is the *default* in #26872, still open/blocked | L-1 |
| Additional schemes (SLH-DSA) | **listed** — blocked on Go stdlib | L-3 |
| ML-KEM | **listed** — parked, out of scope | L-4 |
| Multisig / aggregation | **listed** — unchanged | L-7 |
| _(new)_ 200/202 registry-pin regression | **new** | NOW-1 |
| _(new)_ COMPATIBILITY.md pin-evidence citation | **new** | NOW-2 |
| _(new)_ signature xi-length invariant | **new** | NOW-3 |
| _(new)_ README mldsa 1.26 line | **new** | NOW-4 |
| _(new)_ Ethereum ML-DSA-44 / EIP-8051 adapter | **new** (decision) | NEXT-1 |
| _(new)_ backend-unavailable test seam | **new** (awareness) | NEXT-2 |

---

## What changed vs the prior plan (diff)

- **Resolved (removed):** prior NOW-1/2/3/4/5 and NEXT-1/2/3 — all merged (PR #4,
  PR #5). See "What shipped last cycle."
- **Reopened:** the registry-pin gap. Prior NOW-1 closed it for 201; NEXT-1's new
  schemes reopened it for 200/202 → new **NOW-1** (CODE-1, medium).
- **New:** NOW-2 (compat citation), NOW-3 (xi invariant), NOW-4 (README residual),
  NEXT-1 (Ethereum ML-DSA-44 adapter decision), NEXT-2 (backend seam).
- **Re-prioritized:** the prior plan's headline ("add ML-DSA-44/87") is done; the
  new headline is **locking those schemes' pins** (NOW-1). The btcd decision
  (prior NEXT-2) is resolved — merged, with the audit-surface tradeoff now a
  standing gate consideration, not an open item.
- **Trackers carried forward unchanged:** L-1 (sharpened with #26872's current
  blocked state + helper names), L-2, L-3, L-4, L-5, L-6, L-7; added L-8.

## Open questions / decisions needed from the maintainer

1. **Ethereum ML-DSA-44 adapter (NEXT-1).** Wire scheme 200 to an EIP-8051 path
   now (accepting a Draft target + key-encoding conversion), or defer to track-only
   until EIP-8051 reaches Review/Last Call? The encoding conversion is in-house
   glue against an unratified, unshipped precompile.
2. **Backend-unavailable coverage (NEXT-2).** Add a func-var test seam to cover the
   FIPS-only `ErrMLDSAUnavailable` path, or formally accept it as permanently
   uncovered and keep `signature`/`wallet` edits test-paired?
3. **#26872 (L-1) unknowns** (from spec-tracker): the PR is breaking (`!`) and
   still blocked on two change-requests; helper names and `--legacy-bip44` spelling
   are read from the live PR but may change before merge, "PQHD by default" could be
   revised in review, and the first tagged SDK release is unknown. Path + scheme-201
   adoption are verified; the API is not.
4. **Non-201 parity targets.** Upstream ships `public_key_sha256` vectors but no
   *signature* vectors for 200/201/202, so sign/verify stays round-trip-tested, not
   vector-compared — acceptable, consistent across all three schemes, worth noting
   before any parity claim.

## Input-quality note

Both upstream artifacts are current (re-verified 2026-12-06 against HEAD `cbc6b0c`
and primary sources) and mutually consistent — the code-auditor's adapter note and
the spec-tracker's SPEC-7/8 independently surfaced the same Ethereum ML-DSA-44
signal, merged here into NEXT-1. No decision-critical gap requires re-tasking an
agent. Confidence on the NOW tier is **high** (verified internal findings); NEXT-1
is **likely** (gated on a Draft EIP); the LATER tier is upstream-blocked by design.
