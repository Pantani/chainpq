# Go Clean Code Audit — chainpq

**Scope:** `./...` (root module) plus a full lint/vet/test pass over all 9 per-module adapters.
**Mode:** originally a read-only audit; the four findings below were subsequently acted on at the user's request (see **Resolution** per finding).
**Date:** 2026-12-07 · **Toolchain:** go 1.27.4 · golangci-lint 2.15.0
**Standard:** Robert C. Martin's practices (Clean Code, SOLID, component principles, Clean Architecture, TDD), adapted to idiomatic Go — Go idioms win where they conflict.

> **Status:** F1, F3, F4 applied and verified; F2 kept by documented decision (see §6). The §5 coverage gap is closed — the audit-config lint and the project's `gosec` config were run on every adapter module (all clean). After the changes: `go build`/`go vet` clean on all 10 modules, `go test -race` → 343 passing (root), all adapter tests green, `golangci-lint` (project config incl. `gosec`) → 0 issues on every module.

---

## 1. Summary

Overall health: **excellent**. This is, by a wide margin, cleaner than typical Go at this size. The core library (~1,200 non-test LOC across `chainpq`, `derivation`, `mnemonic`, `signature`, `wallet`, `experimental/pqhdv010`) passes the project's own strict gate — `golangci-lint` with `gosec` and a cyclomatic ≤6 / cognitive ≤8 budget — with **zero issues**, `go vet` clean, and `go test -race` green (342 tests). Coverage is 100% on `derivation`/`signature`/`wallet` and 93–95% on `mnemonic`/`pqhdv010`.

Top risks (all low): the audit's *stricter-than-project* linters surface a few stylistic items — package-level `signature.Verify` has 5 parameters, several internal errors cross package boundaries unwrapped, and the `examples/` demos call `log.Fatalf` outside `main`. None is a correctness, security, or architecture defect; most are deliberate, documented choices that are correct for Go. Of the four reported items, three stylistic ones (F1, F3, F4) were applied; the fourth (F2) was reviewed and deliberately kept (§6).

Tools covered: `go vet`, `go test -race -count=1`, `go test -cover`, `golangci-lint` (both the audit config from the brief and the project's own config incl. `gosec`), and manual reading of every core file plus the Ethereum adapter. Manual-only: the behavioral-contract (LSP), secret-handling, and architecture judgments; the 8 remaining adapters were characterized (`vet`+`test`), not line-audited.

---

## 2. Structure discovered

Multi-module repo: one core module plus 9 independent adapter modules (each its own `go.mod`, so an adapter's chain-specific dependency — e.g. keccak256 — never enters the core).

**Core module `github.com/Pantani/chainpq`** — packages and what each does:
- `chainpq` (root) — sentinel errors only (`errors.go`) + `doc.go`. The shared vocabulary everyone branches on with `errors.Is`.
- `derivation` — public, crypto-free surface: `Scheme` registry (ML-DSA-44/65/87) and `Params` (path scope) + validation.
- `mnemonic` — BIP-39 layer: generate/validate 24-word phrase, derive 64-byte seed. All crypto delegated to stdlib.
- `signature` — the only user of `crypto/mldsa`; `Key` handle, `Sign`/`Verify`, backend seams.
- `experimental/pqhdv010` — PQHD v0.1.0 draft derivation (BIP-32 hardened path → BIP-85 → SHAKE256 → 32-byte xi). Version in the package name signals instability.
- `wallet` — high-level composition: ties mnemonic + derivation + signature into one handle.
- `examples/{create-wallet,sign-message}` — runnable demos.

**Observed layering (dependency direction is clean and inward):**
```
examples ─▶ wallet ─▶ {signature, pqhdv010, mnemonic, derivation} ─▶ chainpq(root)
                          (pqhdv010 also ─▶ derivation, mnemonic)
```
`chainpq` (root) imports nothing internal and is imported by everyone — a stable base. `wallet` is the top/composition layer. No import cycles (compiler-enforced), no inward→outward references. **Screaming architecture:** the layout names the domain (mnemonic/derivation/signature/wallet), not technical buckets. No `util`/`common`/`helpers` packages.

**Entry points / wiring:** the two `examples/*` mains; construction/composition is concentrated in `wallet.newWallet` and the example `main`s, not in globals or `init()`.

---

## 3. Metrics

### 3.1 Complexity outliers (library code)

**None.** No non-test function in the core module exceeds cyclomatic 6 or cognitive 10. Every `gocyclo`/`gocognit` hit from the audit config lands in table-driven **test** files (`wallet_test.go`, `scheme_test.go`, `mnemonic_test.go`, `bip32_fuzz_test.go`, `vectors_test.go`, …), which are exempt per the project config and §2 of the brief (test-table setup, not production cognitive load). The project's own `revive` runs an even tighter budget (cyclo ≤6 / cognit ≤8) and reports nothing on library code.

### 3.2 Component metrics (core module, internal imports only)

`A` (abstractness) is the Go rough-proxy = exported interface types / exported types; this library exposes **no interfaces** (concrete `Key`, `Wallet`, `Scheme`, `Params`, `Options`), so `A≈0` everywhere — see the note below. Example mains excluded as consumers.

| package | Ca | Ce | I = Ce/(Ca+Ce) | A | D = \|A+I−1\| |
|---|---|---|---|---|---|
| `chainpq` (root) | 5 | 0 | 0.00 | 0 | 1.00 |
| `derivation` | 5 | 1 | 0.17 | 0 | 0.83 |
| `mnemonic` | 2 | 1 | 0.33 | 0 | 0.67 |
| `signature` | 1 | 2 | 0.67 | 0 | 0.33 |
| `experimental/pqhdv010` | 1 | 3 | 0.75 | 0 | 0.25 |
| `wallet` | 0* | 5 | 1.00 | 0 | 0.00 |

\* `wallet`'s only importers are the example mains (excluded); counting them gives Ca=2, I≈0.71.

**Reading (Go-adapted — the brief calls `A` a rough proxy, and it is):** instability increases cleanly from the stable base (`chainpq`, I=0) outward to the composition layer (`wallet`, I=1.0), and **every dependency points from less-stable to more-stable** — SDP holds. The high `D` on `chainpq`/`derivation` is entirely the `A=0` proxy: a small crypto library correctly uses concrete types and introduces interfaces only at the consumer/test seam. This is idiomatic Go, **not** a Zone-of-Pain defect — `chainpq` is error sentinels that essentially never change. No SDP, CCP, or CRP violation worth acting on.

---

## 4. Findings

Sorted by severity. All are Low/Nit — there are no High or Medium findings. F2 was reviewed and intentionally not applied; it now lives in §6 with its rationale.

| ID | Severity | Location | Principle | Evidence | Why it matters | Resolution | Confidence |
|---|---|---|---|---|---|---|---|
| F1 | Low | `examples/sign-message/main.go` (`runDemo`) | Clean Code — Humble Object / `deep-exit` | `revive`: "calls to `log.Fatalf` only in main() or init()". `runDemo` called `log.Fatalf("sign message: %v", err)` | A `Fatal` buried in a non-`main` helper is an un-testable, non-composable exit. Harmless in a demo, but the demos are what readers copy. | **Applied.** `runDemo` now returns `error`; `main` owns the single `log.Fatalf`. (`create-wallet` already had `log.Fatal` only in `main`.) `revive deep-exit` now clean. | verified (tool + code) |
| F3 | Nit | `wallet/wallet.go` (`Create` vs `newWallet`) | Consistency (G11) | `Create` wrapped `newMnemonic24()` with `"chainpq: create wallet: %w"`; `newWallet` returned `DeriveSeed`/`NewFromSeed` errors verbatim | Minor asymmetry in how much context the two wallet-construction paths add. Both still yield `chainpq:`-prefixed, `errors.Is`-able errors, so it was cosmetic. | **Applied.** `Create` now returns the already-`chainpq:`-namespaced error verbatim, matching `newWallet`/`Restore`. Avoids a doubled prefix; `errors.Is(err, errSeam)` test still passes. | verified |
| F4 | Nit | `wipe()` in `wallet/`, `pqhdv010/`, `mnemonic/` | DRY (G5) | Three identical 4-line best-effort zeroing loops | Trivial duplication. | **Applied** (at user request, overriding the original "leave as-is"). Extracted to a single-purpose, module-private `internal/wipe` package (`wipe.Bytes`) with its own test — *not* a generic `util` bucket, so it stays cohesive (one reason to change, every importer uses the whole thing). Its test replaces the old `pqhdv010.TestWipe`. | verified |

---

## 5. Coverage of the adapter modules (gap now closed)

The earlier pass flagged the 9 adapter modules as not fully linted (each is its own `go.mod`, so root `./...` does not reach them). That gap has since been closed: the §2 audit config **and** the project's `gosec`-enabled config were run inside every adapter module, alongside `go build` / `go vet` / `go test`.

Result: **all 9 adapters are clean.** No complexity, duplication, argument-count, or `gosec` finding anywhere. The only audit-config hit, identical in all of them, is the `wrapcheck` passthrough of `signature.VerifyMLDSA65` — the adapter `Verify` returns the already-`chainpq.ErrVerification` sentinel verbatim so callers can branch with `errors.Is`. That is the same deliberate idiom as the core (see §6), not a defect. The Ethereum adapter was also read in full; its "what this is NOT" documentation is exemplary.

No unverified suspicions remain.

---

## 6. Deliberate non-findings

Uncle Bob rules I checked and intentionally did **not** report, because a Go idiom governs:

- **F2 — `signature.Verify` takes 5 parameters** (`revive argument-limit`, audit config only). The three `[]byte` (`publicKey`, `message`, `signature`) are the inherent inputs to signature verification; `scheme` is required for a multi-scheme verifier (and is explicit here rather than sniffed from key length, matching `Sign`/`NewFromSeed`); `opts` is the FIPS 204 context. This mirrors the stdlib idiom (`ed25519.VerifyWithOptions(pub, msg, sig, opts)` = 4; the extra arg is the scheme). The project's own lint does **not** enable `argument-limit`, and the only ≤4-arg alternatives — a `VerifyInput` struct or a receiver/verifier type — would change the public API, break the backward-compatible `VerifyMLDSA65` wrapper, and are exactly the speculative abstraction §0.5 forbids. It has a single internal caller (`wallet.Verify`); the 9 adapters all go through the 4-arg `VerifyMLDSA65`. **Kept by decision.**
- **`wrapcheck`: internal errors returned unwrapped** (`wallet.go`, `derive.go`, `backend.go`, and every adapter's `Verify`). These cross package boundaries *within/into the chainpq surface*, and the callee already returns a `chainpq`-namespaced sentinel (`params.Validate`, `DeriveSeed`, `Key.Sign`, `signature.Verify`/`VerifyMLDSA65` → `chainpq.ErrVerification`). Re-wrapping would double the `chainpq:` prefix and add no information; passthrough preserves `errors.Is`. External-boundary errors (`crypto/mldsa`, `crypto/pbkdf2`) *are* wrapped with context everywhere I looked (`newPrivateKey`, `ToSeed`, `Sign`). Correct per §3's "wrap at boundaries," not literal `wrapcheck`.
- **No consumer-side interfaces (`A≈0`) / DIP.** Producers return concrete types (`*Key`, `*Wallet`); testability is achieved with narrowly-scoped function-value seams (`var mldsaNewPrivateKey = …`, `var newSignatureKey = …`) to reach otherwise-unreachable error paths. That is the idiomatic Go realization of DIP; inventing interfaces with a single implementation would be speculative abstraction.
- **`switch` on a closed scheme set** (`paramsFor`, `Scheme.Valid`, `Scheme.String`) is **not** an OCP violation — the ML-DSA set is fixed by FIPS 204, new cases are rare, and the dispatch is centralized.
- **Getters without `Get`** — already idiomatic (`Scheme()`, `PublicKey()`, `Fingerprint()`). No violation.
- **`chainpq` root as a "Zone of Pain"** (low A, low I, many dependents) — it is error sentinels that do not change; stability is the point, so the metric is not a defect here.
- **Doc comments** — every exported identifier has an intention-revealing doc comment; comments explain *why* (secret-handling, FIPS contracts), not *what*. No stale or commented-out code seen.
- **LSP / behavioral contract** — `Key`/`Wallet` methods guard the destroyed/zero state (`w.key == nil`) and `String`/`Format` are redacted for every verb, so no method lies about or leaks its contract.
- **`gofmt`/`goimports`** — not separately re-run; `go vet` and both lint configs are clean, which implies formatting is in order.

---

## 7. Work status

All actionable items are resolved; nothing is pending.

1. **F1 — done.** `log.Fatalf` moved to `main` in `examples/sign-message`.
2. **F3 — done.** One error-context convention across wallet construction.
3. **F4 — done.** `wipe` de-duplicated into `internal/wipe` (+ test).
4. **F2 — closed by decision.** Kept as-is (§6); changing it would be speculative abstraction.
5. **Adapter coverage — done.** Audit-config + `gosec` lint run on all 9 modules; all clean (§5).

Nothing else to do. Do not add interfaces, a generic `util` package, or wrapping for its own sake — the current choices are correct. The code remains at the same **excellent** standard, now with zero outstanding findings.
