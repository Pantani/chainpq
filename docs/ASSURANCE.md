# Internal assurance reviews (pre-audit)

Internal assurance artifacts, **not** an independent audit. The hard gate in
[ROADMAP.md](ROADMAP.md) (stable PQHD v1.0 + independent third-party audit +
dropping the EXPERIMENTAL marker) is unchanged; nothing here implies production
readiness. Three reviews are recorded:

1. **[Clean-code audit](#1-clean-code-audit-2026-12-07)** — a whole-repo Go
   clean-code / architecture pass.
2. **[BIP-32 focused review](#2-bip-32-focused-review-2026-12-06)** — the single
   hand-rolled key-combination file (`experimental/pqhdv010/bip32.go`), the
   highest-value file for the eventual independent audit.
3. **[Derivation timing measurement](#3-derivation-timing-measurement-2026-12-09)**
   — a dudect-style statistical timing test over the PQHD derivation path.
4. **[Pre-audit security review and remediation](#4-pre-audit-security-review-and-remediation-2026-12-16)**
   — a whole-repo AI-assisted review across the root module and every adapter,
   with every finding remediated on the same branch.

---

## 1. Clean-code audit (2026-12-07)

**Scope:** `./...` (root module) plus a full lint/vet/test pass over all 9
per-module adapters. Manual line-reading covered every core file plus the
Ethereum adapter (the behavioral-contract, secret-handling, and architecture
judgments); the other 8 adapters were characterized with `vet`+`test`, **not**
line-audited. **Mode:** originally read-only; the four findings were then
acted on at the user's request (see each **Resolution**). **Toolchain:** go
1.27.4 · golangci-lint 2.15.0. **Standard:** Robert C. Martin's practices (Clean
Code, SOLID, component principles, Clean Architecture, TDD), adapted to
idiomatic Go — Go idioms win where they conflict.

> **Status:** F1, F3, F4 applied and verified; F2 kept by documented decision
> (§1.5). The adapter coverage gap is closed — the audit-config lint and the
> project's `gosec` config ran on every adapter module (all clean). After the
> changes: `go build`/`go vet` clean on all 10 modules, `go test -race` → 343
> passing (root), all adapter tests green, `golangci-lint` (project config incl.
> `gosec`) → 0 issues on every module.

### 1.1 Summary

Overall health: **excellent** — by a wide margin cleaner than typical Go at this
size. The core library (~1,200 non-test LOC across `chainpq`, `derivation`,
`mnemonic`, `signature`, `wallet`, `experimental/pqhdv010`) passes the project's
own strict gate (`golangci-lint` + `gosec`, cyclomatic ≤6 / cognitive ≤8) with
**zero issues**, `go vet` clean, `go test -race` green (342 tests). Coverage is
100% on `derivation`/`signature`/`wallet` and 93–95% on `mnemonic`/`pqhdv010`.

Top risks (all low) came only from the audit's *stricter-than-project* linters:
`signature.Verify` has 5 parameters, a few internal errors cross package
boundaries unwrapped, and the `examples/` demos called `log.Fatalf` outside
`main`. None is a correctness, security, or architecture defect. Of the four
items, three stylistic ones (F1, F3, F4) were applied; F2 was reviewed and
deliberately kept (§1.5).

### 1.2 Structure

Multi-module repo: one core module plus 9 independent adapter modules (each its
own `go.mod`, so an adapter's chain-specific dependency never enters the core).
Observed layering is clean and inward:

```
examples ─▶ wallet ─▶ {signature, pqhdv010, mnemonic, derivation} ─▶ chainpq(root)
                          (pqhdv010 also ─▶ derivation, mnemonic)
```

`chainpq` (root) imports nothing internal and is imported by everyone — a stable
base of error sentinels. `wallet` is the composition layer. No import cycles, no
inward→outward references. **Screaming architecture:** packages name the domain
(mnemonic/derivation/signature/wallet), not technical buckets — no
`util`/`common`/`helpers`.

### 1.3 Metrics

**Complexity outliers (library code): none.** No non-test function exceeds
cyclomatic 6 / cognitive 10; every `gocyclo`/`gocognit` hit lands in
table-driven *test* files (exempt by project config).

**Component metrics (core module, internal imports only):** instability rises
cleanly from the stable base (`chainpq`, I=0) to the composition layer
(`wallet`, I=1.0), and every dependency points less-stable → more-stable (SDP
holds). The library exposes **no interfaces** (concrete `Key`, `Wallet`,
`Scheme`, `Params`, `Options`), so abstractness `A≈0` everywhere — idiomatic for
a small crypto library, not a Zone-of-Pain defect.

### 1.4 Findings

All Low/Nit — no High or Medium. F2 is in §1.5.

| ID | Severity | Location | Principle | Why it matters | Resolution |
|----|----------|----------|-----------|----------------|------------|
| F1 | Low | `examples/sign-message/main.go` (`runDemo`) | Humble Object / `deep-exit` | `revive`: `log.Fatalf` only in `main()`/`init()`. A `Fatal` in a non-`main` helper is an un-testable exit, and the demos are what readers copy. | **Applied.** `runDemo` returns `error`; `main` owns the single `log.Fatalf`. `revive deep-exit` clean. |
| F3 | Nit | `wallet/wallet.go` (`Create` vs `newWallet`) | Consistency (G11) | `Create` wrapped `newMnemonic24()` while `newWallet` returned errors verbatim — cosmetic asymmetry; both yield `chainpq:`-prefixed, `errors.Is`-able errors. | **Applied.** `Create` returns the already-namespaced error verbatim, matching `newWallet`/`Restore`; avoids a doubled prefix. |
| F4 | Nit | `wipe()` in `wallet/`, `pqhdv010/`, `mnemonic/` | DRY (G5) | Three identical 4-line best-effort zeroing loops. | **Applied** (at user request). Extracted to a module-private `internal/wipe` package (`wipe.Bytes`) with its own test — not a generic `util` bucket. |

### 1.5 Deliberate non-findings

Uncle Bob rules checked and intentionally not reported, because a Go idiom
governs:

- **F2 — `signature.Verify` takes 5 parameters** (`revive argument-limit`, audit
  config only). The three `[]byte` are the inherent inputs; `scheme` is required
  for a multi-scheme verifier (explicit, not sniffed from key length); `opts` is
  the FIPS 204 context. Mirrors `ed25519.VerifyWithOptions`. The project lint
  does not enable `argument-limit`, and the ≤4-arg alternatives (a `VerifyInput`
  struct or a verifier type) would break the public API and the
  backward-compatible `VerifyMLDSA65` wrapper — speculative abstraction. **Kept
  by decision.**
- **`wrapcheck`: internal errors returned unwrapped** (`wallet.go`, `derive.go`,
  `backend.go`, every adapter's `Verify`). The callee already returns a
  `chainpq`-namespaced sentinel; re-wrapping would double the prefix and break
  `errors.Is`. External-boundary errors (`crypto/mldsa`, `crypto/pbkdf2`) *are*
  wrapped with context.
- **No consumer-side interfaces (`A≈0`) / DIP** — producers return concrete
  types; testability uses narrow function-value seams
  (`var mldsaNewPrivateKey = …`). Inventing single-implementation interfaces
  would be speculative abstraction.
- **`switch` on a closed scheme set** (`paramsFor`, `Scheme.Valid/String`) is not
  an OCP violation — the ML-DSA set is fixed by FIPS 204, dispatch is
  centralized.
- Getters without `Get`, the `chainpq` root as a "Zone of Pain", doc comments,
  LSP/behavioral contracts, and `gofmt`/`goimports` were all checked and are
  idiomatic/clean.

### 1.6 Work status

All actionable items resolved; nothing pending. F1/F3/F4 done, F2 closed by
decision, adapter coverage done (audit-config + `gosec` on all 9 modules, all
clean). Do not add interfaces, a generic `util` package, or wrapping for its own
sake — the current choices are correct.

---

## 2. BIP-32 focused review (2026-12-06)

_NEXT-2 assurance. Subject: the commit that replaced `btcsuite/btcd` +
`btcutil/hdkeychain` with a 135-line in-tree CKDpriv implementation (root
`govulncheck` 26 → 0). `experimental/pqhdv010/bip32.go` is the **only**
hand-rolled key-combination code in chainpq, so it carries the whole "no
hand-rolled crypto" caveat and is the one file that materially widens the
eventual independent-audit surface._

### 2.1 Scope and threat model

`bip32.go` implements exactly one BIP-32 operation: **hardened** private-child
derivation (CKDpriv, hardened index). PQHD v0.1.0 hardens every level, so:

- **No public-key or elliptic-curve point arithmetic is ever performed.** No
  CKDpub, no point addition, no base-point multiplication, no public-key
  serialization. Hardened CKDpriv needs only HMAC-SHA512 and one scalar addition
  mod the group order `n`.
- **All scalar arithmetic is delegated** to `decred/dcrd/dcrec/secp256k1/v4`
  (`ModNScalar`, constant-time). The in-house code contributes the BIP-32
  *wiring* (HMAC inputs, byte layout, overflow/zero rejection, index guard).

Attacker-controlled at this boundary: the BIP-39 seed and the path levels. The
derived leaf scalar is secret. The review checks (a) correctness vs BIP-32, (b)
that no invalid/zero key escapes, (c) that no secret leaks or is left un-wiped
beyond Go's limits.

### 2.2 Correctness vs BIP-32

| Step | Spec | Code | Verdict |
|------|------|------|---------|
| Master key | `I = HMAC-SHA512("Bitcoin seed", S)`; fail if `IL ≥ n` or `IL = 0` | `newMaster`: `"Bitcoin seed"`, `SetByteSlice(sum[:32])` overflow + `IsZero()`; chain code `sum[32:]` | ✅ |
| Seed length | 128–512 bits | `minSeedBytes=16`, `maxSeedBytes=64`; `errInvalidSeedLen` outside | ✅ |
| Hardened data | `0x00 ‖ ser256(k_par) ‖ ser32(i)`, `i ≥ 2³¹` | `data[0]=0x00`, `data[1:33]=k_par.Bytes()`, `data[33:]=BE32(hardenedKeyStart+index)` | ✅ |
| Child scalar | `k_i = (parse256(IL)+k_par) mod n`; fail if `parse256(IL) ≥ n` or `k_i = 0` | `combine`: `SetByteSlice(il)` overflow ⇒ `errInvalidChild`; `Add(kpar)`; `IsZero()` ⇒ `errInvalidChild` | ✅ |
| Index domain | hardened index `< 2³¹` | `deriveHardened` rejects `index ≥ hardenedKeyStart` **before** the offset, so a wrap into a non-hardened child is impossible | ✅ |

Byte-exact confirmation: `TestIntermediatePinning` pins every intermediate layer
(seed → path → bip85_entropy → output → xi) against the official vectors, and
`TestVectorXi` runs the full oracle for all three schemes — 27/27 cases (9 × 3),
asserting `xi` byte-parity **and** `sha256(public key)` vs the pinned
`public_key_sha256`.

### 2.3 Delegated/in-house boundary

- `ModNScalar.SetByteSlice` keeps the **first** 32 bytes of a longer input, so
  its overflow flag reflects only that leading value. This has no effect in
  chainpq: the scalar slice reaching `SetByteSlice` in production is always a
  32-byte HMAC half (`sum[:32]`, and the `IL = sum[:32]` passed to `combine`), so
  no truncation occurs and the flag is an exact `IL ≥ n` reject. (The 16–64-byte
  bound is on the *seed*, i.e. the HMAC message, not this scalar; `FuzzCombine`
  feeds arbitrary-length `il` to exercise the truncation path directly.)
- `ModNScalar.Add` and `IsZero`/`Zero` are the only group ops used; all
  constant-time per the decred library. No field element, point, or modular
  inverse is touched in-tree. The one secret-dependent timing signal is the early
  error return when a derived scalar overflows `n` or is zero — probability below
  1/2^127 for valid seeds. Overall side-channel stance: see
  [SECURITY.md](SECURITY.md)'s *Side-channel posture* (review-established, not
  timing-measured).
- `k.key.Bytes()` yields the canonical 32-byte big-endian scalar — one
  representation for both the HMAC input and the BIP-85 leaf, no ad-hoc padding.

### 2.4 Secret handling

- `newMaster` wipes the HMAC output; chain code is cloned so the source buffer
  can be wiped independently.
- `deriveHardened` wipes `sum`, the 37-byte `data` block, and the `kpar` copy via
  a single `defer`.
- `extKey.zero` zeroes the scalar and chain code; `deriveHardenedPath` zeroes each
  intermediate node as soon as its child is derived — including the current node
  when a *later* level fails, so an error unwind leaves no derived node un-wiped
  (only the caller-owned `master`). `combine` `defer`s a `Zero()` of its `ilNum`;
  `deriveXi`/`deriveNode` wipe `k` and the BIP-85 entropy.
- No `extKey`, scalar, or chain code is logged, formatted, or returned through an
  exported type. The BIP-32 leaf never leaves the package: `deriveNode` hands it
  to `deriveXi`, which wipes it and returns the 32-byte `xi` (the SHAKE256
  output). That `xi` — not the BIP-32 leaf — is the secret the caller receives.

**Residual limits (documented, not defects):** Go's GC may copy backing arrays
before a wipe, immutable `string` inputs cannot be wiped, and `ModNScalar` offers
no wipe stronger than `Zero()`. Same limits the whole library operates under.

### 2.5 Test and fuzz coverage

- **Vectors:** `TestIntermediatePinning` (per-layer) + `TestVectorXi` (27/27 full
  oracle across schemes).
- **Error branches (unit):** `TestCombineRejectsOverflow`,
  `TestCombineRejectsZero`, `TestDeriveHardenedRejectsOutOfRangeIndex`,
  `TestDeriveHardenedPathPropagatesError`, `TestDeriveNodeRejectsBadSeed`.
- **Fuzzers (white-box, `bip32_fuzz_test.go`):** `FuzzDeriveNode` drives
  `newMaster → deriveHardened → combine` (never panics; never returns bytes with
  an error; success leaf is a valid 32-byte nonzero non-overflowing scalar;
  deterministic). `FuzzCombine` drives the scalar add directly (only ever fails
  with `errInvalidChild`; success child nonzero) — its success-path cross-check
  re-applies the same `ModNScalar.SetByteSlice` + `Add` that `combine` uses, so
  it shares `combine`'s first-32-byte truncation and is a *consistency* check,
  not an independent oracle. Both ran clean for 20 s (6.2M
  and 8.3M executions, 0 crashers); corpus persisted under
  `experimental/pqhdv010/testdata/fuzz/`.

### 2.6 Verdict

A faithful, minimal implementation of hardened-only BIP-32: matches the spec
step-for-step, rejects exactly the cases BIP-32 marks unusable, delegates all
arithmetic to a constant-time reviewed library, reproduces the pinned vectors
bit-for-bit, and has both error-branch unit tests and invariant fuzzers over the
scalar path. No correctness or secret-leak issue found; the review tightened two
best-effort wipes it surfaced (the `ilNum` scalar and the current intermediate
node on failure). This does **not** substitute for the independent audit the
hard gate requires — when that audit happens, `bip32.go` is the single
highest-value file to put in front of it. Keep this file, its vectors, and its
fuzzers in lockstep with any PQHD re-pin.

---

## 3. Derivation timing measurement (2026-12-09)

**Scope:** the full PQHD v0.1.0 derivation hot path —
`pqhdv010.DeriveMLDSA65Seed`, i.e. mnemonic normalization + BIP-39 validation →
BIP-39 PBKDF2 → hardened BIP-32 scalar walk (`bip32.go`) → BIP-85 HMAC →
SHAKE256 expansion. The normalization/validation step is itself
content-dependent (it indexes the word list with secret-derived words and
branches on their index bits), and it is inside the measured region — not
excluded. **Harness:**
`experimental/pqhdv010/timing_test.go` (build-tagged `timing`, run with
`make test-timing`; excluded from the default test/coverage/race runs, like the
e2e and liboqs harnesses). **Method:** a dudect-style statistical leakage test —
Welch's two-sample t-test over percentile-cropped wall-clock samples.
**Toolchain:** go 1.27.4, Apple-silicon macOS.

### 3.1 Design

Two secret inputs are timed and interleaved by a per-call `crypto/rand` coin: a
fixed mnemonic **A** and a second mnemonic **B** generated fresh each run (so it
is not cherry-picked). Both are valid 24-word BIP-39 mnemonics with the empty
passphrase, so neither is rejected by validation — the only difference is the
secret content flowing through normalization, validation, and the primitives.
40 000 measurements (after a 2 000-call warmup) are collected per rotation,
each class cropped to its fastest 90 % to drop scheduling spikes, then compared
with Welch's t. The leak threshold is `|t| > 10` (the dudect "clear leak" bar);
the test fails above it.

A fixed-vs-**random** design was deliberately rejected: repeatedly deriving one
fixed secret gains a steady branch-predictor/cache advantage a varying-input
class cannot match. Measured directly, that confound alone produced a spurious
`|t| ≈ 20` with the fixed class ~0.2 % faster — not a code-path leak. Two
repeated fixed secrets receive identical microarchitectural treatment, so a
residual `|t|` reflects genuine content dependence.

**Rotation extension (2026-12-23).** A single `secretB` could be an outlier —
drawn by luck into a word set whose PBKDF2 / BIP-32 walk is slightly faster or
slower than the mean. The harness now runs `timingRotations = 8` independent
Welch rounds, each against a freshly drawn `secretB` from
`mnemonic.NewMnemonic24()`, and reports the **maximum** `|t|` across the
rotation. Rotation (a) protects against cherry-picking in the worst direction,
(b) gives a consistent upper bound rather than a single draw's value, and (c)
fails on the max, not the mean, so a sufficiently unlucky draw cannot be
averaged away.

### 3.2 Result

8-rotation run, Apple-silicon macOS, 320 000 total measurements
(`timingMeasurements = 40000`, `timingWarmup = 2000`, `timingCrop = 0.90`,
`timingRotations = 8`):

| Rotation | secret A mean | secret B mean | Welch \|t\| | Verdict |
|:--------:|---------------|---------------|-------------|---------|
| 1 | 1 021 558 ns | 1 023 749 ns | **2.80** | PASS (≪ 10) |
| 2 | 1 281 903 ns | 1 281 026 ns | **0.11** | PASS (≪ 10) |
| 3 | 1 032 860 ns | 1 034 490 ns | **3.03** | PASS (≪ 10) |
| 4 | 1 252 347 ns | 1 241 113 ns | **1.62** | PASS (≪ 10) |
| 5 | 1 039 795 ns | 1 039 826 ns | **0.04** | PASS (≪ 10) |
| 6 | 1 027 117 ns | 1 027 776 ns | **1.34** | PASS (≪ 10) |
| 7 | 987 621 ns | 988 495 ns | **1.10** | PASS (≪ 10) |
| 8 | 821 140 ns | 821 712 ns | **0.44** | PASS (≪ 10) |
| **max across rotation** | — | — | **3.03** | **PASS (≪ 10)** |
| control (fix-vs-random, 2026-12-09) | — | — | ~20 (artifact) | repetition confound, see §3.1 |

Across eight rotations the two secrets derive in statistically indistinguishable
time, with `max |t| = 3.03` — well under the dudect leak threshold of 10. The
earlier two-rotation measurement (`|t| = 1.15` and `0.13`, 2026-12-09) is
consistent with the wider distribution observed here. No content-dependent
timing is detectable in the derivation path. This is consistent with the
primitives in play — SHA-512/SHAKE256/HMAC have no secret-dependent branches or
memory accesses, and the BIP-32 scalar arithmetic is delegated to decred's
constant-time `ModNScalar` (see §2.3).

### 3.3 Honest scope

- The ML-DSA primitive itself is inherited from the standard-library
  `crypto/mldsa` backend and is **out of scope** here.
- The two secret-data-dependent reject branches in `bip32.go`
  (`newMaster`/`combine` early-returns on an overflowing or zero scalar) fire
  only with probability below `1/2^127` for valid seeds, so random inputs never
  exercise them; they stay covered by the §2 review, not by this harness.
- This is a wall-clock statistical test on a general-purpose machine — evidence
  against a gross data-dependent-timing bug, **not** a claim of resistance to a
  physical (power, EM, cache-timing) side-channel attacker. The hard gate and
  the independent audit it requires are unchanged.

---

## 4. Pre-audit security review and remediation (2026-12-16)

An internal, AI-assisted security review read the whole repository — the root
module (`mnemonic`, `derivation`, `experimental/pqhdv010`, `signature`,
`wallet`, `keyring`, the CLI) and every `adapters/<chain>` submodule — against
chainpq's non-negotiables (no secret leaks, no hand-rolled crypto, the quality
gates, the PQHD pin discipline). The brief, the review, and the remediation plan
are recorded in [AUDIT.md](AUDIT.md),
[AUDIT-REVIEW-2026-12-16.md](AUDIT-REVIEW-2026-12-16.md), and
[AUDIT-REMEDIATION-2026-12-16.md](AUDIT-REMEDIATION-2026-12-16.md).

The review raised findings N1–N8 (core and CLI) and A1–A10 (adapters). Every
behaviour-changing one was fixed on this branch, in six grouped commits:
passphrase-env and argument-echo hardening in the CLI (N1, N2); keyring symlink
and lock hardening (N3, N6); entry format/derivation versioning with strict
JSON decoding (O2 remainder, N8); per-adapter FIPS 204 operation-context domain
separation (A1–A4); and adapter length checks, Sui sender binding, nil-receiver
guards, defensive copies, and SDK key wiping (A5–A9). The documentation-only
findings (the real scope of wiping, the BIP-32 scalar stack residue, the
`ToSeed` whitespace contract) and the informational A10 were addressed by
comments and `docs/` updates. See the resolution table in
[AUDIT-REVIEW-2026-12-16.md §9](AUDIT-REVIEW-2026-12-16.md#9-resolution-status-2026-12-16)
for the per-finding commit mapping.

As with §1–§3, this is an internal artifact with no independent review of its
own. It does not satisfy and does not alter the hard gate.
