# chainpq — Next-Steps Plan

_Synthesized 2026-12-06 by the chainpq next-steps harness (spec-tracker +
code-auditor → roadmap-synthesizer). Branch: `Pantani/harness-build-new-features-2f829a`._

Sources: `_workspace/01_code-auditor_findings.md` (internal, evidence-backed,
every check run), `_workspace/02_spec-tracker_candidates.md` (external, every
claim sourced to a primary reference, researched 2026-12-06).

## Executive summary

chainpq is in **unusually good shape**: all three modules build, vet, lint (0
issues), pass complexity + ≥90% coverage + race gates, and `govulncheck` reports
**0 reachable** vulnerabilities everywhere. Secret-handling is verified clean and
guarded by active leak-scanning tests. There are **no live correctness or
secret-leak bugs** — so "next steps" are about *reach* (more schemes, real
interop) and *durability* (locking the pins/claims the docs make into executable
tests), not firefighting.

**The single most valuable move:** add **ML-DSA-44 (index 200)** and
**ML-DSA-87 (index 202)** behind the existing `signature` wrapper — the official
vectors are already pinned, the Go stdlib already supports them, no new
dependency, and ML-DSA-44 is the level that every live Ethereum PQ proposal
(EIP-8051/8164) actually targets. Everything else is either a small
durability/accuracy fix (do now) or blocked on upstream (track).

**The gate is unchanged and sits above all of this.**

## The hard gate (immovable — restated)

chainpq must **not** protect real funds / production keys until **all three**
hold:

1. the PQHD derivation it targets reaches a **stable (v1.0, non-draft)** release,
2. the implementation passes an **independent, third-party security audit**, and
3. the release notes **drop the EXPERIMENTAL marker**.

**What currently blocks it:** (1) PQHD upstream is still the same draft commit
with **no release tags** (SPEC-1, verified 2026-12-06); (2) no independent audit
has happened. Nothing in this plan implies readiness; a hand-rolled BIP-32 (see
N-2) would *expand* the audit surface, not shrink the gate.

---

## NOW — small, verified, unblocked (durability & accuracy)

### [NOW-1] Lock the registry pin into an executable test — _fix/coverage, S, verified_
**From:** CODE-2. The ML-DSA-65 pin (OID `2.16.840.1.101.3.4.3.18`, security
category 3, index 201, `output_bytes` 32) lives only in prose + `registry-201.json`;
**no Go test asserts it**, so a silent re-pin would pass CI. Byte sizes
(1952/3309/32) *are* well asserted — this is the one metadata gap.
**First step:** add a pin-regression test in `derivation`/`pqhdv010` reading
`testdata/pqhd-v0.1.0/registry-201.json` and asserting index/status/output_bytes/
oid/security_category + `derivation.MLDSA65==201`.
**Done when:** editing any pinned registry field fails the suite. Turns the
"STOP and re-pin" rule (`DERIVATION.md:36-38`) into a gate.

### [NOW-2] Doc accuracy: "reserved" → "active", and the `crypto/mldsa` version — _fix, S, verified_
**From:** SPEC-4 + SPEC-11. (a) `DERIVATION.md`/`ROADMAP.md`/README call 200/202
"reserved"; the pinned registry marks them **active** ("reserved" is really used
for FN-DSA 400/401). (b) README/COMPATIBILITY say `crypto/mldsa` is "from Go 1.27";
it's actually stdlib **since 1.26** (chainpq's 1.27.4 floor is fine — just the
attribution is off by a minor).
**First step:** correct the wording in the three docs. Pairs naturally with
NEXT-1. **Done when:** docs match the registry and pkg.go.dev.

### [NOW-3] Persist the derivation fuzz corpus — _coverage, S, verified_
**From:** CODE-3. `mnemonic` and `signature` ship persisted fuzz corpora, but the
most security-sensitive fuzzer — `FuzzDeriveMLDSA65Seed` — has none, so the
CHANGELOG's "extended fuzzing with persisted corpus" is only partly true.
**First step:** run the fuzzer briefly, commit
`experimental/pqhdv010/testdata/fuzz/FuzzDeriveMLDSA65Seed/`.
**Done when:** all three fuzzers are symmetric and the CHANGELOG claim is literal.

### [NOW-4] Close the vector-test oracle locally — _nit, S, verified_
**From:** CODE-4. `pqhdv010/vectors_test.go` decodes `public_key_sha256` but never
asserts it (the oracle is covered in `signature`/`wallet`/`e2e`, so not a hole).
**First step:** chain `derive xi → NewMLDSA65FromSeed → sha256(PublicKey())`
against the field inside `TestVectorXi`, so the derivation package self-verifies
the full oracle. **Done when:** pqhdv010 fails if keygen diverges from the vector.

### [NOW-5] Refresh the Ethereum-adapter caveats — _fix/doc, S, verified_
**From:** SPEC-7 (+ SPEC-9). On-chain ML-DSA verification is no longer merely
"absent" — **EIP-8051 (Draft)** proposes a verify precompile, but **only for
ML-DSA-44**, so it would **not** verify chainpq's ML-DSA-65 keys. Add this nuance
to `COMPATIBILITY.md`'s Ethereum section (and optionally note ERC-8517 as the
ERC-8499 validator-key sibling). **Done when:** the caveat distinguishes
"no precompile exists" from "a draft precompile exists but targets ML-DSA-44."

---

## NEXT — real reach, mostly unblocked (a decision each)

### [NEXT-1] Add ML-DSA-44 (200) + ML-DSA-87 (202) behind the `signature` wrapper — _feature, M, verified_ ⭐
**From:** SPEC-3 (joins NOW-2). Registry marks both **active**; chainpq already
ships `testdata/pqhd-v0.1.0/200.json` & `202.json`; Go stdlib exposes
`MLDSA44()`/`MLDSA87()` with the same 32-byte-seed API; the KDF output is 32
bytes for all three → **only the scheme constant + param-set selection change,
no new dependency.**
**Strategic note:** ML-DSA-44 is the level every live Ethereum PQ proposal
(EIP-8051/8164) targets — adding 200 is the forward-looking interop choice.
**First step:** extend the `Scheme` registry (200/202) and `signature` param
selection; gate each on its already-pinned vectors (round-trip for sign/verify,
as with 201 — upstream ships no signature vectors).
**Done when:** `derivation.MLDSA44`/`MLDSA87` derive + sign + verify, each with a
pin test (NOW-1 pattern) and ≥90% coverage. Keep EXPERIMENTAL.

### [NEXT-2] Decide the btcd dependency trim — _hardening, M, verified — DECISION NEEDED_
**From:** CODE-1. btcd is a real current dep here (docs accurate) that drags **26
uncalled `govulncheck` advisories** into root. An **unmerged** branch
`Pantani/dependency-trim-btcd-d3a91e` (commit `49ab095`) already takes root
26→0 — **but** replaces the "reviewed BIP-32 library" with a **hand-rolled
135-line `bip32.go`** (CKD over decred secp256k1; curve math still delegated).
**The tradeoff:** 26→0 advisories + a much smaller tree **vs** in-house BIP-32
key-combination code in a crypto library (expands the eventual audit surface).
**First step before any merge:** re-run all three modules' gates on that branch
and confirm **`TestVectorXi` 9/9** byte-parity still holds; give `bip32.go`
focused review + its own fuzzer.
**Done when:** either (a) parity holds + review clean → merge branch + lockstep
doc edits; or (b) keep btcd and instead document the advisories as uncalled
(suppression note only). **This is a judgment call for the maintainer, not a free win.**

### [NEXT-3] Round out the wallet API + lift the coverage floor — _tech-debt, S+M, verified_
**From:** CODE-6 (+ CODE-5). `wallet` signs but has no `Verify` (callers reach into
`signature.VerifyMLDSA65`, as the README shows). Add
`(*Wallet) Verify(msg, sig, opts)` delegating to `signature.VerifyMLDSA65`.
Separately, `wallet` (90.3%) and `signature` (91.4%) sit just above the floor and
the `ErrMLDSAUnavailable` branch is structurally uncoverable with the stdlib
backend present — so any wallet edit needs a paired test. **First step:** add
`Wallet.Verify` + round-trip/destroyed-wallet test; optionally add a backend-probe
test seam to cover the unavailable path and lift both packages off the floor.
**Done when:** symmetric sign/verify API + both packages have coverage headroom.

---

## LATER — blocked on upstream or out of scope (track, don't build)

| Item | From | Why later |
|------|------|-----------|
| **[L-1] Cosmos mnemonic-level parity interop test** | SPEC-2 | cosmos-sdk **PR #26872** (open) makes chainpq's exact PQHD path the *default* for ML-DSA-65 keys. Once it **merges + ships in a tagged release**, promote the current "derivation parity = NO" to a real same-mnemonic→same-key test against the PQHD-default SDK; keep the raw-bytes adapter for `--legacy-bip44`. Blocked until merge; keep the v0.55.2 parity caveat unchanged meanwhile. |
| **[L-2] PQHD re-pin to v1.0** | SPEC-1 | Upstream still the pinned commit, no tags. Pure monitoring; re-pin is a coordinated move (code + vectors + `PROVENANCE.json` + CHANGELOG) when it advances. |
| **[L-3] SLH-DSA (FIPS 205) scheme** | SPEC-5 | Registry marks 300–311 active, but **Go stdlib has no SLH-DSA package** — adding it conflicts with the stdlib-only / no-hand-rolled-crypto rule. Track for a `crypto/slhdsa` proposal. |
| **[L-4] ML-KEM (FIPS 203)** | SPEC-6 | Out of scope by design (chainpq is a *signature* library). Feasibility blocker is gone (`crypto/mlkem` is stdlib) — park as a note; if ever needed it's a *separate* capability, never on the signing path. |
| **[L-5] EIP-8164 / account abstraction** | SPEC-8 | Draft; ML-DSA-44-oriented. Confirms the AA direction the Ethereum prototype gestures at. Keep the "prototype, not a ratified ERC" framing; cite EIP-8164/7702. |
| **[L-6] FN-DSA (FIPS 206)** | SPEC-10 | Genuinely *reserved* (400/401, params undefined) pending FIPS 206. Revisit after finalization. |
| **[L-7] Multisig / aggregation** | ROADMAP | No new signal from either agent; remains a candidate once single-key derivation + scheme set are stable. |

---

## Reconciliation vs `docs/ROADMAP.md`

| ROADMAP near-term item | Status | Plan item |
|------------------------|--------|-----------|
| PQHD draft tracking | **listed** — confirmed current, monitoring | L-2 |
| BIP-85 alignment w/ Cosmos (PR #26872) | **listed** — sharpened: PQHD is now the *default* in #26872 | L-1 |
| Dependency trim (btcd) | **partial** — removal done on unmerged branch `…btcd-d3a91e`, not yet evaluated/merged | NEXT-2 |
| Additional schemes (200/202) | **listed → now actionable** — vectors pinned, stdlib-ready | NEXT-1 |
| Additional schemes (SLH-DSA) | **listed** — blocked on Go stdlib | L-3 |
| ML-KEM | **listed** — parked, out of scope | L-4 |
| Multisig / aggregation | **listed** — unchanged | L-7 |
| _(new)_ registry-pin regression test | **new** | NOW-1 |
| _(new)_ doc fixes (reserved→active, mldsa 1.26) | **new** | NOW-2 |
| _(new)_ derivation fuzz corpus | **new** | NOW-3 |
| _(new)_ vector-test oracle assertion | **new** | NOW-4 |
| _(new)_ EIP-8051 Ethereum caveat | **new** | NOW-5 |
| _(new)_ wallet Verify + coverage headroom | **new** | NEXT-3 |

---

## Open questions / decisions needed from the maintainer

1. **btcd trim (NEXT-2) — the big one.** Accept a **hand-rolled 135-line BIP-32**
   to take root advisories 26→0, or keep btcd and only *document* the uncalled
   advisories? This trades supply-chain weight against in-house crypto in a
   library whose whole pitch is "no hand-rolled crypto." Needs your call.
2. **Scheme scope (NEXT-1).** Add both ML-DSA-44 and -87, or just **ML-DSA-44**
   (the Ethereum-aligned level)? Adding all three siblings is cheap but widens
   the test matrix.
3. **#26872 (L-1) unknowns** (from spec-tracker's open questions): final helper
   name (`hd.AccountKeyDerivations`), flag spelling (`--legacy-bip44`), whether
   "PQHD by default" survives review, and which tagged SDK release carries it —
   all still open. The *path + scheme-201 adoption* are verified; the API is not.
4. **Non-201 parity targets.** Unconfirmed whether upstream ships signature
   vectors for 200/202 (or any for SLH-DSA/ML-KEM). If not, those stay
   round-trip-tested, not vector-compared — acceptable, but worth noting before
   NEXT-1.
