# chainpq — Next-Steps Plan (refresh)

_Synthesized 2026-12-06 by the chainpq next-steps harness (spec-tracker +
code-auditor → roadmap-synthesizer). Branch `Pantani/proximos-passos-0ea483`,
HEAD `4f7a4ba` (merge of PR #6 on top of #4/#5). Prior plan was at HEAD
`cbc6b0c`._

Sources: `_workspace/01_code-auditor_findings.md` (internal — every check
executed and quoted), `_workspace/02_spec-tracker_candidates.md` (external —
every claim sourced to a primary reference), diffed against
`_workspace_prev/03_roadmap-synthesizer_plan.md`.

## Executive summary

**This is a light cycle, and that is the honest headline.** Last cycle's entire
actionable tier shipped: PR #6 closed the prior NOW block — the 200/202 registry
pins now exist and are table-driven over all three schemes (`TestRegistryPin`),
the `xiLen == 32` invariant is chainpq-owned, the COMPATIBILITY pin-citation is
fixed, and the README `crypto/mldsa` Go-1.26 wording is corrected. The
code-auditor's verdict at HEAD is **healthy: no correctness bug and no secret-leak
path** — all three modules build, vet, lint clean, pass complexity/race/≥90%
coverage gates, and report **0 reachable** vulnerabilities.

What is left internally is **cosmetic doc drift only** — stale single-scheme
("ML-DSA-65 only" / hardcoded `201'`) prose that PR #4's multi-scheme work left
behind in four spots and PR #6 did not sweep up. **The single most valuable move
this cycle is NOW-1: one cheap doc-sweep** that makes the library's exported
godoc and ROADMAP match what the code actually does (all three ML-DSA schemes).
It is accuracy polish, not a bug fix.

The one substantive **feature** candidate — a mnemonic-level derivation-parity
test against the PQHD-default cosmos SDK — and the Ethereum ML-DSA-44 adapter
decision are both **externally blocked** (cosmos-sdk PR #26872 still open/blocked;
EIP-8051/8164 still Draft). Nothing new is unblocked for building this cycle.

**The gate is unchanged and sits above all of this.**

## The hard gate (immovable — restated)

chainpq must **not** protect real funds, production keys, or anything of value
until **all three** hold:

1. the PQHD derivation it targets reaches a **stable (v1.0, non-draft)** release,
2. the implementation passes an **independent, third-party security audit**, and
3. the release notes **drop the EXPERIMENTAL marker**.

**What currently blocks it (re-verified 2026-12-06):**
- **(1) PQHD is still a draft with no release.** Upstream `pqdh/pqhd` HEAD is
  still the exact pinned commit `c98c938…` with **no tags/releases** (SPEC-1).
  The derivation is expected to change before v1.0; keys are not stable across
  draft revisions.
- **(2) No independent audit has happened.** The in-house `bip32.go` CKD glue
  (from the merged btcd trim) has a focused review doc + dedicated fuzzers, but it
  is still in-house crypto glue and remains part of the eventual audit surface — it
  does not shrink the gate.
- **(3) EXPERIMENTAL marker stays** until (1) and (2) are satisfied.

Nothing in the tiers below implies readiness. Using a stdlib primitive
(`crypto/mldsa`) does not make the surrounding system audited.

## What shipped last cycle (closed since the prior plan)

PR #6 burned down the prior plan's entire NOW tier. All verified green by the
code-auditor at HEAD `4f7a4ba`:

| Prior item | Shipped as | Evidence |
|------------|-----------|----------|
| NOW-1 pin ML-DSA-44/87 (200/202) | `registry-200.json` + `registry-202.json` added; `TestRegistryPin` now table-driven over 200/201/202 asserting index/name/family/OID (`…3.4.3.17/.18/.19`)/category (2/3/5)/status/output_bytes/app/inputs, both directions | code-auditor "prior CODE-1 FIXED" (`derivation/registry_test.go:47-118`) |
| NOW-2 COMPATIBILITY pin-evidence citation | `docs/COMPATIBILITY.md:24` now cites all three registry files + "pinned in a regression test" | code-auditor "prior CODE-2 FIXED" |
| NOW-3 decouple xi length from `mldsa.PrivateKeySize` | `const xiLen = 32` in `signature/signer.go:39-45`; `TestXiLenMatchesBackend` asserts `xiLen == 32 == mldsa.PrivateKeySize` | code-auditor "prior CODE-3 FIXED" |
| NOW-4 README `crypto/mldsa` Go-1.26 line | `README.md:23` now matches COMPATIBILITY.md:14 ("since Go 1.26; 1.27+ floor conservative") | spec-tracker SPEC-11 **RESOLVED** |

Net: the prior plan is essentially burned down. The items below are the residual
drift that PR #4's multi-scheme work left behind (which #6 did not sweep), plus
the two carried-forward decisions and the still-blocked trackers.

---

## NOW — small, verified, unblocked

### [NOW-1] One consolidated multi-scheme doc-sweep (CODE-1 + CODE-2 + CODE-3 + CODE-4) — _fix/doc, S, verified_ ⭐
**From:** CODE-1 (low), CODE-2 (low), CODE-3 (nit), CODE-4 (nit) — merged here
because they are the **same underlying drift**: PR #4 made the code accept all
three active ML-DSA schemes (200/201/202), but four doc spots still describe a
single-scheme ML-DSA-65 MVP or hardcode scheme level `201'`. The code is correct;
only the prose lies. This is the entire actionable internal surface this cycle, so
it ships as one small sweep, not four tickets. Each spot is verified on disk:
- **`errors.go:25`** — `ErrUnsupportedScheme` godoc: "the MVP supports only
  ML-DSA-65." A caller branching on `errors.Is(err, ErrUnsupportedScheme)` is told
  the wrong supported set; `Scheme.Valid()` accepts 200/201/202. → name the three
  active schemes (ML-DSA-44/65/87).
- **`errors.go:17`** — `ErrInvalidSeedLength` godoc: "ML-DSA-65 expects a 32-byte
  xi seed." All three active schemes take the same 32-byte xi
  (registry `output_bytes: 32`). → "every active ML-DSA scheme expects a 32-byte
  xi seed."
- **`doc.go:2`** — root package synopsis: "…for deriving and using ML-DSA-65
  (FIPS 204) signing keys…" This is the first line on pkg.go.dev / `go doc`, and
  it understates the whole library. → generalize to "ML-DSA (ML-DSA-44/65/87)."
- **`signature/backend.go:32`** — `newPrivateKey` comment references
  `mldsa.PrivateKeySize` for the seed contract, the backend constant #6
  deliberately stopped depending on. → reference the chainpq-owned `xiLen`.
  (Leave the legitimate `mldsa.PrivateKeySize` use in `backendProbe` at L75 as-is —
  that is real probe code, not a contract statement.)
- **`docs/ROADMAP.md:22` and `:26`** — Alpha-scope block hardcodes `201'` in the
  path and frames the signature layer as "ML-DSA-65 signatures," while the same
  file's near-term section (L59-65) correctly says all three are implemented — an
  internal contradiction. → write the path with `<scheme>'` and say "ML-DSA
  signatures (ML-DSA-44/65/87)."
- **`experimental/pqhdv010/path.go:20`** — `pathLevels` doc comment freezes the
  scheme level at `201'` though the code uses `uint32(params.Scheme)`. → `<scheme>'`
  to match `derive.go`'s already-generic example.

**First step:** edit the six locations above in one commit; no code change, no
test touched.
**Done when:** a repo-wide grep confirms no exported godoc or ROADMAP prose still
says "ML-DSA-65 only" / "MVP supports only" or hardcodes `201'` as the scheme level,
and the ROADMAP alpha-scope and near-term sections agree with each other.
**Why it is worth doing now:** no gate checks godoc prose, so this drift is
invisible to CI and compounds every time the front-door description understates
the library. Cheapest possible accuracy win, fully unblocked.

---

## NEXT — a decision each (both carried, both still gated)

### [NEXT-1] Decide whether to wire the Ethereum adapter to ML-DSA-44 (scheme 200) against EIP-8051 — _feature, M, likely — DECISION NEEDED (carried)_
**From:** CODE-6 + SPEC-7 + SPEC-8 — the code-auditor's adapter note and the
spec-tracker's EIP findings independently surfaced the same signal, merged here.
The Ethereum adapter is still **hardwired to ML-DSA-65** (`PubKeySize = 1952`,
`SignatureSize = 3309`, `SignOperation(key *signature.MLDSA65Key…)`,
`signature.VerifyMLDSA65` — all verified on disk at `adapters/ethereum/ethereum.go`
L62-67/140/165). Yet the one adapter whose **target spec is ML-DSA-44** cannot
exercise the ML-DSA-44 path that PR #4 added to core. Both live Ethereum PQ
proposals target ML-DSA-44 / NIST level II:
- **EIP-8051** (on-chain ML-DSA verify precompile) is **Draft**, ML-DSA-44-only
  (explicitly excludes levels III/IV), takes an **expanded** 20,512-byte public
  key (full `A_hat` + `tr` + `t1` in NTT) — **not** chainpq's 1312-byte FIPS 204
  encoded key — and verifies a fixed 32-byte message with **no FIPS 204 framing
  and no context input**, whereas chainpq signs FIPS-framed arbitrary-length
  messages.
- **EIP-8164** (native ML-DSA-44 key delegation via EIP-7702, `0xef0101`) is also
  **Draft**, reinforcing the same ML-DSA-44 direction.

**The tradeoff (unchanged from last cycle):** ML-DSA-44 is the one level every
live Ethereum PQ proposal targets, so an adapter path is the forward-looking
interop move — **but** it means building against a Draft EIP, and the
expanded-key encoding conversion is non-trivial in-house glue against an
unratified, unshipped precompile. If pursued it is a **new feature** with its own
vectors, not a patch.
**First step before any build:** confirm whether EIP-8051's expanded-key encoding
is stable enough to target, and scope the FIPS-204-encoded → expanded-key
conversion. Keep strictly EXPERIMENTAL / "prototype, not a ratified ERC."
**Done when:** either (a) a recorded decision to defer to track-only until
EIP-8051 reaches Review/Last Call, or (b) an adapter spike with the encoding
conversion, round-trip tested against EIP-8051 test vectors, behind the
EXPERIMENTAL marker.
**This is a judgment call for the maintainer, not a free win.**

### [NEXT-2] Backend-unavailable path + `wallet` coverage headroom — _coverage/tech-debt, M (seam) / S (awareness), verified (carried)_
**From:** CODE-5 (low). The `ErrMLDSAUnavailable` / `backendProbe` branches
(`signature/backend.go:36-77`) only fire when the `crypto/mldsa` backend is absent
(FIPS 140-3 Go module build), which CI does not run — so they are **structurally
uncoverable** and never contribute coverage. `wallet` sits at **91.4%**, the least
headroom above the 90% gate, so a `signature`/`wallet` edit that adds statements
without a paired test could dip the package under the floor. No regression.
**First step:** either inject `backendProbe`/`newPrivateKey` behind a func-var
test seam so a stubbed-unavailable case covers the wrapped-error paths, or formally
accept the branches as permanently uncovered.
**Done when:** a decision is recorded; if seamed, the unavailable path has a test.
**Sizing rule for the synthesizer/maintainer:** treat any `signature`/`wallet`
change this cycle as **needing a paired test** regardless of which option is chosen.

---

## LATER — blocked on upstream or out of scope (track, don't build)

| Item | From | Why later |
|------|------|-----------|
| **[L-1] Cosmos mnemonic-level derivation-parity interop test** | SPEC-2 | The one real feature candidate, and it is **blocked**. cosmos-sdk **PR #26872** ("derive ML-DSA-65 account keys with PQHD (BIP85) by default") is **still open and blocked** (re-verified 2026-12-06): change-requests from dianab-cl (Nov 13) and aljo242 (Nov 14/17, incl. a `keys add` overwrite-safety concern) still show as blocking despite zmanian's Dec 3 re-review request on head `7ba669f`; no milestone/target release. It adopts chainpq's **byte-identical** path + scheme 201 as the SDK **default**; helpers captured (`hd.AccountKeyDerivations`, `hd.DeriveBIP85Entropy`, `hd.CreateMlDsa65BIP85Path`, `hd.MlDsa65BIP85`), opt-out `--legacy-bip44`. **Once it merges + ships in a tagged release**, add a same-mnemonic → same-`xi`/pubkey parity test against the PQHD-default SDK and promote the "derivation parity = NO" claim. Until then keep the v0.55.2 parity caveat unchanged. Confidence: path/default/blocked-state **verified**; final merged API **likely**. |
| **[L-2] PQHD re-pin to v1.0** | SPEC-1 | Upstream HEAD is still the pinned commit `c98c938…`, no tags. Pure monitoring; a re-pin is a coordinated move (code + vectors + `PROVENANCE.json` + CHANGELOG), never a bare bump. Optional: record a dated "pin re-verified 2026-12-06" note in CHANGELOG/DERIVATION. |
| **[L-3] SLH-DSA (FIPS 205) schemes** | SPEC-5 | Registry marks 300–311 active, but Go stdlib still has **no `crypto/slhdsa`** and no accepted proposal (re-confirmed 2026-12-06). Adding it today needs a non-stdlib primitive, violating the stdlib-only / no-hand-rolled-crypto rule. Track for a stdlib proposal. (NIST SP 800-230 IPD, Apr 2026, proposes additional SLH-DSA params — informational, does not change the stdlib gap.) |
| **[L-4] ML-KEM (FIPS 203)** | SPEC-6 | Out of scope by design — chainpq is a *signature* library. Feasibility blocker is gone (`crypto/mlkem` is stdlib), but if ever needed it is a *separate* capability, never on the signing path. Parked note. |
| **[L-5] EIP-8164 / account abstraction** | SPEC-8 | Draft; ML-DSA-44 via EIP-7702 one-way `0xef0101` delegation. Reinforces NEXT-1's direction. Keep the "prototype, not a ratified ERC" framing; cite EIP-8164/7702. |
| **[L-6] FN-DSA (FIPS 206)** | SPEC-10 | Genuinely *reserved* (400/401, params undefined) pending FIPS 206, still draft (no confirmed IPD publication date from a primary NIST page this pass). Revisit after finalization + registry params + a Go primitive. |
| **[L-7] Multisig / aggregation** | ROADMAP | No new signal from either agent; remains a candidate once single-key derivation + the scheme set are stable. |
| **[L-8] ERC-8499 / ERC-8517 tracking** | SPEC-9 | PQHD ≠ ERC-8499 (SLH-DSA / HKDF-SHA512, no BIP-32) section is accurate; ERC-8517 validator-key pointer already present in docs. Pure tracking; nothing to add (lifecycle status still unexposed on the ERC page). |

---

## Reconciliation vs `docs/ROADMAP.md`

| ROADMAP item | Status | Plan item |
|--------------|--------|-----------|
| Additional schemes (ML-DSA-44/65/87) implemented behind `signature` (L59-65) | **done** — all three live; pins now table-driven (PR #6) | shipped last cycle |
| Dependency trim (btcd), root govulncheck 0, `bip32.go` + review + fuzzers (L39-44) | **done** — merged | shipped prior cycle |
| Wallet Verify (L29-31) | **done** — `(*Wallet).Verify` | shipped prior cycle |
| Alpha-scope block: path hardcodes `201'` (L22), "ML-DSA-65 signatures" (L26) | **superseded / drift** — contradicts the file's own near-term section; code is multi-scheme | NOW-1 (doc-sweep) |
| PQHD draft tracking (L51-53) | **listed** — still pinned commit, no tags | L-2 |
| BIP-85 alignment w/ Cosmos, PR #26872 (L54-58) | **listed** — sharpened: PQHD is the *default* in #26872, still open/blocked | L-1 |
| Additional schemes → SLH-DSA (L63-65) | **listed** — blocked on Go stdlib | L-3 |
| ML-KEM (L66-68) | **listed** — parked, out of scope | L-4 |
| Multisig / aggregation (L69-70) | **listed** — unchanged | L-7 |
| _(new)_ exported godoc single-scheme drift (`errors.go`, `doc.go`, `backend.go`) | **new** | NOW-1 |
| _(new)_ `pqhdv010/path.go` `pathLevels` `201'` comment | **new** | NOW-1 |
| _(new)_ Ethereum adapter ML-DSA-44 / EIP-8051 | **new** (decision, carried) | NEXT-1 |
| _(new)_ backend-unavailable seam + wallet headroom | **new** (awareness, carried) | NEXT-2 |

---

## What changed vs the prior plan (diff)

- **Resolved (removed):** prior **NOW-1/2/3/4** — all merged in PR #6 (registry
  200/202 pins + table-driven `TestRegistryPin`, COMPATIBILITY citation, `xiLen`
  invariant, README Go-1.26 line). See "What shipped last cycle."
- **New this cycle:** **NOW-1** — a single consolidated doc-sweep over the residual
  single-scheme drift (CODE-1/2/3/4) that PR #4 left and #6 did not pick up. This
  replaces the prior cycle's substantive NOW tier with pure accuracy polish.
- **Carried forward unchanged:** **NEXT-1** (Ethereum ML-DSA-44 / EIP-8051 decision
  — was prior NEXT-1) and **NEXT-2** (backend-unavailable seam — was prior NEXT-2,
  now also carries the `wallet` 91.4% headroom note from CODE-5). Both remain
  decisions, neither is newly unblocked.
- **Re-prioritized:** the prior headline was "lock the new schemes' pins" (a real
  fix); **this cycle's headline is a cosmetic doc-sweep** because the pins are now
  locked. The cycle is materially lighter — honestly so.
- **Trackers (LATER) carried forward unchanged:** L-1 (re-verified #26872 still
  open/blocked), L-2, L-3, L-4, L-5, L-6, L-7, L-8. No upstream movement since the
  prior same-day pass.

## Open questions / decisions needed from the maintainer

1. **Ethereum ML-DSA-44 adapter (NEXT-1).** Wire scheme 200 to an EIP-8051 path now
   (accepting a Draft target + a 1312-byte-FIPS-204 → 20,512-byte-expanded key
   conversion), or defer to track-only until EIP-8051 reaches Review/Last Call?
2. **Backend-unavailable coverage (NEXT-2).** Add a func-var test seam to cover the
   FIPS-only `ErrMLDSAUnavailable` path, or formally accept it as permanently
   uncovered and keep `signature`/`wallet` edits test-paired? (Either way: size any
   `signature`/`wallet` edit as needing a paired test — `wallet` is at 91.4%.)
3. **#26872 final form (L-1), from spec-tracker.** The PR is breaking (`!`) and
   still blocked on two change-requests; the captured helper names / error
   sentinels / `--legacy-bip44` spelling were read from the live PR and may change
   before merge, the "PQHD by default" decision could be revised in review, and the
   first tagged SDK release carrying it is unknown. Path + scheme-201 adoption are
   verified; the API surface is not — do not build the parity test against the
   captured names until merge.
4. **Non-201 parity targets, from spec-tracker.** Upstream ships `public_key_sha256`
   keygen vectors but **no signature vectors** for 200/201/202, so sign/verify stays
   round-trip-tested, not vector-compared — acceptable and consistent across all
   three schemes, worth noting before any external parity claim.

## Conflicts surfaced (nothing silently dropped)

- **Spec vs code on Ethereum scheme:** SPEC-7/8 say the live Ethereum PQ direction
  is **ML-DSA-44**; the code (`adapters/ethereum`) currently implements
  **ML-DSA-65**. Both sides are kept and raised as the NEXT-1 decision rather than
  silently reconciled — because EIP-8051 is Draft and its key encoding differs from
  chainpq's, "just switch the adapter to 44" is not a safe default.
- No other conflicts. The code-auditor's adapter note (CODE-6) and the
  spec-tracker's SPEC-7/8 agree on the ML-DSA-44 signal; they are merged, not
  double-counted.

## Input-quality note

Both upstream artifacts are current (re-verified 2026-12-06 against HEAD `4f7a4ba`
and primary sources) and mutually consistent. Every CODE-1…CODE-6 location was
independently re-confirmed on disk by this synthesizer before being scheduled. No
decision-critical gap requires re-tasking an agent. Confidence: **NOW-1 high**
(verified, doc-only, zero code risk); **NEXT-1 likely** (gated on a Draft EIP);
**NEXT-2 verified** (awareness, not a bug); **LATER tier upstream-blocked by
design** — the two most valuable items (cosmos parity test, EIP-8051 adapter) are
externally blocked, which is why this cycle is genuinely light.
