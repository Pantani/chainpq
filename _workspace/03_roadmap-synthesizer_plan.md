# chainpq — Next-Steps Plan: *Lift the five README Limits*

_Synthesized 2026-12-07 by the chainpq next-steps harness (spec-tracker +
code-auditor → roadmap-synthesizer). Worktree HEAD `7cd448d`, branch
`Pantani/chainpq-remove-limits-a228a4` (after PRs #14–#18)._

**Lens this cycle:** the maintainer asked *"how do we remove the README Limits?"*
This plan is organized around the five limits in `README.md:104–131`. For each
limit it gives a liftability verdict — **liftable in-repo / liftable only via an
external dependency / fundamentally permanent** — and the concrete work (if any)
that lifts or softens it. A NOW / NEXT / LATER ordering across all items follows,
each tagged with effort (S/M/L), dependencies, and a one-line *"what this removes
from Limits."*

Sources: `_workspace/01_code-auditor_findings.md` (internal — every check
executed and quoted at HEAD `7cd448d`, `go1.27.4`), `_workspace/02_spec-tracker_candidates.md`
(external — every claim primary-sourced and re-verified 2026-12-07), diffed
against the prior generic-tier plan in `_workspace_prev/03_roadmap-synthesizer_plan.md`.

---

## 1. Executive summary

**The honest headline: most of these limits are TRUE, and several are permanent.**
The plan's value is separating the 2–3 genuinely movable items from the rest, and
being precise about *movable* vs *removable*.

- **The only limit text that is now factually overbroad is Limit 1's "not
  FIPS-certified" clause** — *at the primitive level*. The Go Cryptographic Module
  behind `crypto/mldsa` is now CMVP-validated (FIPS 140-3 **cert #5581**, covering
  ML-DSA + ML-KEM, build-selectable via `GOFIPS140=v1.26.0`). chainpq's **own**
  derivation/wallet code remains neither validated nor audited, so the system-level
  gate is unchanged — but the flat "not FIPS-certified" sentence now misstates the
  primitive. **This synthesizer verified on disk today** that chainpq's core builds
  **and** passes all 342 core tests under `GOFIPS140=v1.26.0` on the pinned
  toolchain — so the code-auditor's hard prerequisite for any CMVP-inheritance doc
  claim is **satisfied**. That makes the single most important next move a **small,
  now-unblocked doc-precision fix** (NOW-1).
- **Nothing else is newly removable without new work.** Limit 2's movable sliver
  (Cosmos mnemonic parity) splits: current-SDK v0.55.x parity is **unblocked** and
  buildable now (LATER-1a, effort M), while parity with the future PQHD-default
  SDK stays blocked on cosmos-sdk PR #26872 (re-verified open/blocked, no release;
  LATER-1b). Limits 3 and 5's GC-copy clause are **permanent**.
  Limit 4 is **liftable at will** but is a *scope decision*, not a fix. Limit 5 has
  one cheap in-repo *softener* (a wipe barrier) that cannot lift it.
- **The cheap, high-value cluster** is doc/hardening: the FIPS doc precision
  (NOW-1), the still-scrambled `COMPATIBILITY.md` repair (NOW-2, protects the
  honesty-of-caveats that *is* chainpq's value), and the wipe barrier (NOW-3).

**The hard gate sits above all of this and nothing below implies real-funds
readiness.**

---

## 2. The hard gate (immovable — restated)

chainpq must **not** protect real funds, production keys, or anything of value
until **all three** hold (`docs/ROADMAP.md:95–106`):

1. the PQHD derivation it targets reaches a **stable (v1.0, non-draft)** release,
2. the implementation passes an **independent, third-party security audit**, and
3. the release notes **drop the EXPERIMENTAL marker**.

**What currently blocks it (re-verified 2026-12-07):**

- **(1) PQHD is still a draft with no release.** Upstream `pqdh/pqhd` HEAD is still
  the exact pinned commit `c98c938…`, **no tags, no Releases** (SPEC-L1a). ~8 weeks
  with no commits. Keys are not stable across draft revisions.
- **(2) No independent audit has happened.** CMVP cert #5581 validates the *Go
  module primitive*, **not** chainpq's `experimental/pqhdv010` glue, wallet
  lifecycle, or secret handling (SPEC-L1b). The in-house BIP-32/BIP-85 glue is
  small, isolated, fuzzed, and has `docs/BIP32-REVIEW.md`, but it is still the
  audit surface.
- **(3) EXPERIMENTAL marker stays** until (1) and (2) hold.

**Crucially: the CMVP primitive validation does NOT shrink this gate.** It removes
the "no FIPS-validated primitive exists anywhere" obstacle and lets the doc be
precise, but it is *necessary context, not sufficient*. Do not let any doc change
imply otherwise.

---

## 3. The five limits — liftability verdicts and work

### Limit 1 — "Not for real funds (draft, unaudited, not FIPS-certified)"

| Clause | Verdict | Work |
|--------|---------|------|
| "draft" (PQHD v0.1.0) | **permanent until upstream PQHD v1.0** (external-dep) | LATER-2 re-pin; nothing in-repo accelerates it |
| "unaudited" | **liftable only via an external, funded independent audit**, gated behind PQHD v1.0 | LATER-3; in-repo *audit-readiness* work NOW-4 + NEXT-1 shrinks the surface |
| "not FIPS-certified" | **the primitive clause is now overbroad and liftable in-repo as a doc-precision fix** (VERIFIED today); the *system* clause stays true | **NOW-1** |

**Concrete work that moves it:**

- **NOW-1 (the headline).** Correct the overbroad "not FIPS-certified" framing in
  README/ROADMAP/SECURITY to the precise statement: *chainpq's ML-DSA primitive
  runs in the CMVP-validated Go Cryptographic Module (FIPS 140-3 cert #5581) when
  built with `GOFIPS140=v1.26.0`; chainpq's own derivation and wallet code are
  neither FIPS-validated nor independently audited.* Add a FIPS-mode build recipe
  to `docs/COMPATIBILITY.md`. **This removes/softens one clause of Limit 1** and is
  now unblocked (see verification below).
- **NOW-4 / NEXT-1 (audit-readiness, don't lift but enable the audit).** Document
  the derivation's constant-time/side-channel posture (CODE-2, S) and add
  per-adapter fuzz targets (CODE-1, M). These shrink the eventual audit back-and-forth
  on the "unaudited" clause.
- **The system-level lift (audit + PQHD v1.0 + drop EXPERIMENTAL) is the hard gate
  above — out of in-repo scope.**

> **Verification done by this synthesizer (2026-12-07), turning the agents' open
> question into a fact):** on the pinned `go1.27.4` toolchain, `GOFIPS140=v1.26.0
> go build ./...` exits 0, and `GOFIPS140=v1.26.0 go test ./signature ./experimental/pqhdv010
> ./wallet ./mnemonic ./derivation` → **342 passed**. The FIPS module `v1.26.0` is
> present and selectable. **Nuance to carry into the doc:** this toolchain's
> bundled metadata lists `v1.26.0` in `lib/fips140/inprocess.txt` (go1.27.4
> predates the Nov-13 certification), and the spec-tracker notes the validated
> build is officially available from Go 1.26.12 / 1.27.5 / 1.28. So the primitive
> *runs in FIPS mode here and the CMVP cert exists*, but phrase the inheritance
> claim against the officially-certified toolchain floor, not go1.27.4's stale
> in-process label. Adapters (esp. cosmos, which pulls the SDK) were not FIPS-built
> this pass — scope the doc claim to the core, or verify adapters before extending
> it.

**Overall Limit-1 verdict:** the limit stays (real-funds use remains gated), but
one sub-clause becomes precise now; the rest is gated on the immovable audit gate.

---

### Limit 2 — "No native blockchain interop"

| Sub-claim | Verdict | Work |
|-----------|---------|------|
| Cosmos: mnemonic-parity with the **current SDK v0.55.x** default (secp256k1 BIP-32 → `GenPrivKeyFromSeed`) | **liftable in-repo now** — that derivation is already exported by the SDK; no PR #26872 dependency | LATER-1a |
| Cosmos: mnemonic-parity with the **future PQHD-default SDK** | **liftable only via external dependency** — cosmos-sdk PR #26872 (must merge + ship in a tagged release) | LATER-1b (blocked) |
| Cosmos: **no on-chain activation** | **fundamentally permanent in-repo** (needs a live chain) | none |
| Ethereum / Solana / Substrate / NEAR / Aptos / Sui / Bitcoin: prototype-only | **fundamentally not liftable in-repo** (needs a precompile / soft-fork / runtime upgrade off-repo) | none; keep honest caveats |
| Ethereum EIP-8051 (ML-DSA-44) could *eventually* consume one param set | **external-dep, Draft, years-off, ML-DSA-44-gated** | LATER-6 (tracking only) |

**Concrete work that moves it:** only the Cosmos mnemonic-parity sliver, and it
splits in two. **(a) Parity with the current SDK v0.55.x default is unblocked
now** (CODE-5 → LATER-1a): that SDK already exports its secp256k1-BIP-32 →
`GenPrivKeyFromSeed` derivation, so `DeriveSDKCompatibleSeed` + a golden test can
be built against it today, recording the exact SDK version targeted. **(b) Parity
with the *future* PQHD-default SDK is blocked** (SPEC-L2-cosmos → LATER-1b):
#26872 ("derive ML-DSA-65 account keys with PQHD (BIP85) by default") adopts
chainpq's **byte-identical** path and scheme index 201, but is **still open and
blocked** (two change-requests outstanding despite zmanian's Dec-3 re-review
request; no milestone, no target release). **Do not schedule the other 7
adapters' on-chain work — it is mis-scoped.** The only in-repo lever for them is
documentation realism (already strong) and the fuzzing in NEXT-1.

**Overall Limit-2 verdict:** keep the limit. The current-SDK parity sliver is
liftable now (LATER-1a); PQHD-default parity remains blocked until #26872 ships
(LATER-1b); everything else is honest and should not change.

---

### Limit 3 — "PQHD is not ERC-8499"

**Verdict: FUNDAMENTALLY PERMANENT — by design, and protective.** Both halves
agree. ERC-8499 uses a different derivation (HKDF-SHA512, never touches BIP-32)
**and** a different signature family (SLH-DSA/FIPS 205), whereas PQHD uses
BIP-85-over-BIP-32 and ML-DSA. ERC-8499 cites BIP-85 only as a *contrast* and
proposes no convergence. This is a true, protective distinction, not a gap.

**Concrete work: none.** Keep the `docs/DERIVATION.md` PQHD≠ERC-8499 table as
written. The *only* related decision is the separate, optional question of whether
chainpq should *also* implement ERC-8499 as a distinct capability — which would not
change the fact the limit states (LATER-8, tracking).

---

### Limit 4 — "ML-DSA, not ML-KEM"

**Verdict: LIFTABLE IN-REPO AT WILL — but it is a scope-changing feature decision,
not a fix.** The feasibility blocker is gone: `crypto/mlkem` is stdlib (FIPS 203)
and CMVP-validated (cert #5581). It is *not* spec-gated.

**Concrete work (CODE-4 / SPEC-L4), only if the maintainer decides to:** add a new
`kem/` package **parallel to** `signature/`, wrapping `crypto/mlkem`
`DecapsulationKey768`/`EncapsulationKey768` behind an opaque, redacted handle with
a new `ErrMLKEMUnavailable` sentinel; give it its own 64-byte derivation branch in
`experimental/pqhdv010` (ML-KEM-768's seed is 64 bytes, not the 32-byte `xi`
path); **never** add ML-KEM to `derivation.Scheme`'s ML-DSA registry or to
`wallet`. This preserves the "signatures-only" contract.

**Recommendation: a clear maintainer DECISION, not a default-to-build.** chainpq is
a signature library; absent a concrete key-establishment need, keeping the limit
(and a one-line doc note that the feasibility blocker is gone) is the honest
default. (NEXT-2 = the decision; build is M–L if chosen.)

---

### Limit 5 — "Best-effort secret wiping"

| Ceiling | Verdict | Work |
|---------|---------|------|
| Dead-store elimination risk | **liftable in-repo (hardening, zero deps)** | **NOW-3** |
| GC copies / stack temporaries | **FUNDAMENTALLY NOT LIFTABLE in pure Go** | none — keep caveat |
| Pages swapped / core-dumped | **liftable only via external dependency** (`x/sys` mlock) behind a build tag | LATER-4 (optional) |
| Stronger-than-best-effort guarantee | **can only ever be SOFTENED** (`runtime/secret`, experimental) | LATER-5 (tracking) |

**Concrete work that moves it:**

- **NOW-3 (CODE-3.1).** Add a barrier so the compiler cannot prove the zeroing
  store dead: `runtime.KeepAlive(b)` after the wipe loop, or route zeroing through
  a `//go:noinline` function var. Applies to the identical `wipe` in
  `wallet/wallet.go:193–197` and `experimental/pqhdv010/derive.go:147–151`. **Zero
  new dependencies**, keeps the stdlib-only posture. **This SOFTENS Limit 5 (makes
  the best-effort wipe robust against a future compiler) but does NOT lift it.**
- **LATER-4 (CODE-3.3), optional.** A build-tagged locked-buffer path
  (`golang.org/x/sys/unix` `Mlock` + `Madvise(MADV_DONTDUMP)`) **in a submodule or
  behind a build tag only**, so the core's stdlib-only posture is untouched. Buys
  swap/core-dump protection at a portability cost.
- **GC-copy ceiling is inherent.** Keep the honest caveat (`docs/SECURITY.md:61–68`,
  `wallet.Destroy` godoc). **Do not let NOW-3 imply a guarantee.** A cgo/locked-pool
  approach is **not worth it** for an experimental library — state so and stop.

**Overall Limit-5 verdict:** cannot be lifted; softenable in-repo (NOW-3) and,
optionally, via an external build-tagged dependency.

---

## 4. NOW / NEXT / LATER (ordered across all items)

### NOW — cheap, verified, unblocked, high-value

> **Status: ✅ all five NOW items (NOW-1 … NOW-5) are implemented and merged-pending in this PR (#20).** They are kept below for provenance and the "what this removes from Limits" mapping; a future refresh should treat them as done, not re-schedule them.

| # | Item | Type | Effort | Depends-on | What this removes/softens from Limits |
|---|------|------|--------|------------|----------------------------------------|
| **NOW-1** ⭐ | **FIPS doc precision** — replace the overbroad "not FIPS-certified" in README/ROADMAP/SECURITY with the CMVP-inheritance sentence; add a FIPS-mode build recipe to `COMPATIBILITY.md` | fix (doc) | **S** | none — **verified unblocked today** (core builds+passes under `GOFIPS140=v1.26.0`) | **Limit 1:** makes the "not FIPS-certified" clause precise at the primitive level (does not lift the system clause) |
| **NOW-2** | **Repair `docs/COMPATIBILITY.md`** — de-dup the `:7–12` warning block; separate the interleaved Sui/Aptos (`:503/:515`) and NEAR/Bitcoin (`:715/:726`) sections so each header owns its own block; cross-check each against adapter source/goldens (CODE-8) | fix (doc drift) | **M** | none | **Limit 2 (indirect):** restores the doc README cites as "what's actually tested" — protects the honesty-of-caveats that underpins Limit 2 |
| **NOW-3** | **Wipe barrier** — `runtime.KeepAlive`/`//go:noinline` on both `wipe` sites (CODE-3.1) | fix (hardening) | **S** | none | **Limit 5:** softens (robustness vs dead-store elimination); does **not** lift |
| **NOW-4** | **Document side-channel posture** of the derivation path in `SECURITY.md`/`BIP32-REVIEW.md` (CODE-2) | security/doc | **S** | none | **Limit 1:** audit-readiness for the "unaudited" clause |
| **NOW-5** | **Guard the discarded type-assertion** `pk, _ := priv.PubKey().(*sdkmldsa.PubKey)` in `adapters/cosmos` (CODE-9; `cosmos-next` reads the key via `.Bytes()`, so it has no such assertion) | tech-debt (nit) | **S** | none | none (robustness nit; general) |

### NEXT — bigger in-repo work, or a decision the maintainer owns

| # | Item | Type | Effort | Depends-on | What this removes/softens from Limits |
|---|------|------|--------|------------|----------------------------------------|
| **NEXT-1** | **Per-adapter fuzz targets** — `FuzzVerifyOperation` (+`FuzzDigest` where a decoder exists), seeded from each adapter's goldens, persisted `testdata/fuzz/`; start with cosmos (CODE-1) | coverage/test | **M** | none (but larger than a NOW) | **Limit 1:** shrinks the audit surface; hardens Limit 2 prototypes |
| **NEXT-2** | **DECISION: build an ML-KEM `kem/` capability?** If yes, scope per CODE-4 (parallel package, 64-byte seed branch, off the signing path) | feature **decision** | decision; build **M–L** | maintainer scope call only (feasibility unblocked) | **Limit 4:** *would* lift it — but only as a deliberate scope expansion |

### LATER — blocked upstream, tracking, or fundamentally permanent

| # | Item | From | Verdict / why later | What it would remove from Limits |
|---|------|------|---------------------|----------------------------------|
| **LATER-1a** | Cosmos mnemonic-parity against the **current SDK v0.55.x** derivation (`DeriveSDKCompatibleSeed` targeting secp256k1 BIP-32 → `GenPrivKeyFromSeed`, + golden test; record the exact SDK version targeted) | CODE-5 | **Unblocked** — the v0.55.x derivation is already exported, so this does **not** depend on #26872. A later SDK default change would need its own handling. Effort **M**. | Limit 2: lifts the *current-SDK* mnemonic-parity sliver (not on-chain activation) |
| **LATER-1b** | Cosmos mnemonic-parity against the **PQHD-default SDK** | SPEC-L2-cosmos | **Blocked** on cosmos-sdk #26872 merging **and** shipping in a tagged release (still open/blocked, no ETA). Effort **L**. | Limit 2: the future PQHD-default parity sliver |
| **LATER-2** | PQHD v1.0 re-pin (code+vectors+`PROVENANCE.json`+`DERIVATION.md`+CHANGELOG, together) | SPEC-L1a | **Blocked** — upstream still at `c98c938`, no tags. Gate (1). | Limit 1: necessary for the "draft" clause + gate |
| **LATER-3** | Commission the independent third-party audit | SPEC-L1b / ROADMAP | **Gated** behind PQHD v1.0; funding/scheduling decision. Gate (2). | Limit 1: the "unaudited" clause + gate |
| **LATER-4** | Optional build-tagged `mlock`/`MADV_DONTDUMP` locked-buffer path (submodule/tag only) | CODE-3.3 | **External-dep** (`x/sys`); keep out of core `go.mod`. Effort **M**. | Limit 5: softens swap/core-dump ceiling (never fully lifts) |
| **LATER-5** | `runtime/secret` adoption for `Destroy`/intermediate wiping | SPEC-L5 | **Blocked** — experimental, `GOEXPERIMENT`-gated, outside Go 1 compat promise; premature in a security lib. | Limit 5: future *softening* only |
| **LATER-6** | Ethereum adapter → ML-DSA-44 (scheme 200) against EIP-8051 | CODE-6 / SPEC-L2-eth | **Tracking** — EIP-8051/8164 both Draft, ML-DSA-44-only, expanded-key encoding ≠ chainpq's FIPS-204 key; defer until Review/Last Call (MEMORY: NEXT-1 tracking-only). | Limit 2: eventually, for ML-DSA-44 only |
| **LATER-7** | Solana / Substrate / NEAR / Aptos / Sui / Bitcoin on-chain | CODE-6 / SPEC-L2-other/btc | **Not liftable in-repo** — no native ML-DSA path exists or is activatable (Bitcoin ~7yr horizon, no `OP_CHECKMLDSA`). Keep caveats. | Limit 2: none achievable in-repo |
| **LATER-8** | ERC-8499 as a *separate* capability (does not lift Limit 3) | CODE-7 / SPEC-L3 | **Permanent distinction;** optional separate feature only. | Limit 3: none — the limit is correct by design |

---

## 5. Reconciliation vs `docs/ROADMAP.md`

| ROADMAP item | Status | Plan item |
|--------------|--------|-----------|
| Alpha scope: ML-DSA-44/65/87 behind `signature`, Cosmos address derivation across 2 SDK versions, 7 prototype adapters, dependency trim / `bip32.go` review+fuzzers | **done** (shipped; all 10 modules green per code-auditor) | — |
| Prior cycle's single-scheme godoc/`201'` drift (prior NOW-1) | **done** — code-auditor confirms `errors.go`/`doc.go`/ROADMAP/`path.go` all fixed; no TODO/FIXME in library | shipped since prior plan |
| Hard gate: PQHD v1.0 + independent audit + drop EXPERIMENTAL (`:95–106`) | **listed — unchanged** | §2 gate; LATER-2, LATER-3 |
| "not FIPS-certified" framing (`:104–106`; README `:106–107`; SECURITY) | **superseded / overbroad** at the primitive level (CMVP cert #5581; verified FIPS build) | **NOW-1** |
| PQHD draft tracking (`:61–62`) | **listed** — still pinned commit, no tags | LATER-2 |
| BIP-85 alignment w/ Cosmos #26872 (`:64–72`) | **listed** — re-verified still open/blocked | LATER-1b |
| Additional schemes → SLH-DSA (`:73–79`) | **listed** — blocked on `crypto/slhdsa` stdlib (no change) | (tracking; not re-opened this cycle) |
| ML-KEM (`:80–82`) | **listed** — feasibility unblocked; scope decision | **NEXT-2** |
| Multisig / aggregation (`:83–84`) | **listed** — no new signal | (tracking) |
| Ethereum PQ tracking-only (`:85–93`) | **listed** — EIP-8051/8164 still Draft | LATER-6 |
| _(new)_ `docs/COMPATIBILITY.md` scrambled by union merge (survived PR #18) | **new** | **NOW-2** |
| _(new)_ no adapter fuzz targets | **new** | **NEXT-1** |
| _(new)_ wipe has no DSE barrier | **new** | **NOW-3** |
| _(new)_ derivation side-channel posture undocumented | **new** | **NOW-4** |
| _(new)_ cosmos discarded type-assertion `ok` | **new** | **NOW-5** |

---

## 6. What changed vs the prior plan (this is a refresh + lens change)

The prior plan (`_workspace_prev/`, 2026-12-06, branch `proximos-passos`) was a
**generic NOW/NEXT/LATER** plan. This cycle is **re-framed around the five
Limits** per the maintainer's question, so items are re-homed rather than
rewritten. Diff:

- **Resolved / dropped:** the prior **NOW-1 doc-sweep** (single-scheme godoc /
  `201'` drift) is **done** — the code-auditor re-confirmed every location fixed.
  The prior NEXT-2 (backend-unavailable seam / wallet headroom) is **resolved** —
  signature/wallet are now **100%** coverage via the backend-probe seams.
- **New this cycle (material):** **NOW-1 FIPS doc precision**, promoted to the
  headline by the new CMVP cert #5581 finding **and verified buildable/testable
  under FIPS mode by this synthesizer today**. Also new: **NOW-2** COMPATIBILITY
  repair (PR #18 fixed the README lists but left this doc mangled), **NOW-3** wipe
  barrier, **NOW-4** side-channel doc, **NOW-5** type-assertion guard, **NEXT-1**
  adapter fuzz targets.
- **Re-prioritized:** the prior headline was a cosmetic doc-sweep; **this cycle's
  headline (NOW-1) is a genuine accuracy fix driven by a real external status
  shift** (CMVP validation) — the one place a limit's wording is now wrong.
- **Carried forward unchanged (still blocked/tracking):** Cosmos mnemonic parity
  (LATER-1b, #26872 still open/blocked), PQHD v1.0 (LATER-2), ML-KEM scope
  (NEXT-2, was a LATER park — promoted to an explicit decision), Ethereum EIP-8051
  (LATER-6), ERC-8499 (LATER-8). No upstream movement except the CMVP cert.

---

## 7. Open questions / decisions needed from the maintainer

1. **NOW-1 scope — core only, or adapters too?** Verified: the **core** (ML-DSA +
   derivation + wallet + mnemonic) builds and passes under `GOFIPS140=v1.26.0` on
   `go1.27.4`. **Not** verified: the cosmos/cosmos-next adapters under FIPS mode
   (they pull the SDK), and the official certified-toolchain floor (Go 1.26.12 /
   1.27.5 / 1.28 — this toolchain's bundled metadata still files `v1.26.0` under
   `inprocess.txt`). **Decision:** scope the inheritance claim to the core and the
   officially-certified toolchain floor, or authorize an adapter FIPS build first?
2. **NEXT-2 — build ML-KEM, or keep the limit?** Liftable at will, but a scope
   expansion for a signature library. Default recommendation: **keep the limit**
   plus a one-line "feasibility unblocked" doc note, unless a concrete
   key-establishment need exists. Maintainer's call.
3. **LATER-1b — do not build the Cosmos parity test against captured #26872 API
   names yet.** The PR is breaking (`!`) and still blocked on two change-requests;
   helper names / `--legacy-bip44` spelling / the PQHD-by-default decision may
   change before merge, and the first tagged SDK release carrying it is unknown.
4. **LATER-4 — is swap/core-dump protection wanted at all?** It requires an
   `x/sys` dependency (build-tagged, out of core). If the stdlib-only posture is
   sacrosanct, record "not worth it" and close it rather than carrying it.
5. **Limit 5 wording after NOW-3.** NOW-3 makes the wipe *robust*, not *guaranteed*.
   Confirm the limit text stays "best-effort" (it must — the GC-copy ceiling is
   inherent).

---

## 8. Conflicts surfaced (nothing silently dropped)

- **"FIPS-certified" — spec status vs repo text.** Spec-tracker: the primitive is
  CMVP-validated (cert #5581). Repo (README/ROADMAP/SECURITY): "not
  FIPS-certified." Both kept; reconciled as **NOW-1** (make the clause precise)
  rather than silently flipping it — because the *system* is still not validated,
  so a blanket "now FIPS-certified" would be a worse error than the current one.
- **Toolchain nuance.** Spec-tracker cites the certified build as available from Go
  1.26.12 / 1.27.5 / 1.28; the pinned `go1.27.4` predates that and lists `v1.26.0`
  as in-process in its own bundled metadata — yet the FIPS build **works** here.
  Surfaced as Open Question #1, not silently resolved.
- No other conflicts. The code-auditor (CODE-5/CODE-6) and spec-tracker
  (SPEC-L2-*) agree on every Limit-2 verdict; merged, not double-counted.

---

## 9. Input-quality note

Both upstream artifacts are current (re-verified 2026-12-07 at HEAD `7cd448d` and
against primary sources) and mutually consistent; each limit is covered from both
the internal and external side. This synthesizer independently **verified the one
decision-critical open question** (FIPS build/test), turning NOW-1 from "assumed
unblocked" into "verified unblocked." No decision-critical gap remains that
requires re-tasking an agent.

**Confidence per tier:** NOW-1 **verified** (FIPS build+tests run today; doc-only
change); NOW-2/3/4/5 **verified** (on-disk, code-auditor-confirmed locations);
NEXT-1 **verified** (gap confirmed); NEXT-2 **high** (feasibility verified, scope
is a judgment call); LATER tier **upstream-blocked or permanent by design** — which
is the honest reason this cycle has only one genuinely new, now-unblocked movable
item (NOW-1).
