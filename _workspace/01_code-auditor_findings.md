# code-auditor findings — chainpq next-steps (refresh after the adapter wave, PRs #10–#18)

Scope: **all 10 Go modules** — root (`.`) plus `adapters/{cosmos, cosmos-next,
ethereum, bitcoin, near, aptos, sui, substrate, solana}` — plus `examples/` and
`e2e/`. Branch under audit `Pantani/next-steps-63e41e`, HEAD `7cd448d` (#18
"repair adapter lists mangled by union merges"). Every check in the
**Verification run** section was actually executed; output is quoted there.
Date 2026-12-06, `go1.27.4 darwin/arm64`.

## Status of the previous cycle's findings — all resolved

The prior pass (`_workspace_prev/01_code-auditor_findings.md`, HEAD `4f7a4ba`)
left five low/nit items. At this HEAD:

- **prior CODE-1 (`ErrUnsupportedScheme` godoc said "MVP supports only ML-DSA-65"):**
  FIXED. `errors.go:27-28` now reads "the active schemes are ML-DSA-44, ML-DSA-65,
  and ML-DSA-87."
- **prior CODE-2 (`doc.go` single-scheme synopsis):** FIXED. `doc.go:1-3` now says
  "ML-DSA (ML-DSA-44/65/87, FIPS 204) signing keys" and names "the blockchain adapters".
- **prior CODE-3 (`ErrInvalidSeedLength` / `backend.go` single out ML-DSA-65):**
  FIXED. `errors.go:17-19` now says "every active ML-DSA scheme (ML-DSA-44/65/87)
  expects a 32-byte xi seed."
- **prior CODE-4 (ROADMAP path hardcoded `201'`):** FIXED. `docs/ROADMAP.md:22` now
  uses `<scheme>'` and `:26-28` describes ML-DSA-44/65/87 signing.
- **prior CODE-5 (signature/wallet near the 90% floor; backend-unavailable path
  uncoverable):** RESOLVED. `signature` and `wallet` are now **100.0%** (were
  93.8% / 91.4%), so the backend-unavailable branches are now exercised through a
  test seam and no package sits near the floor.
- **prior CODE-6 (Ethereum ML-DSA-65-only pointer):** now an explicit, documented
  decision — `docs/ROADMAP.md:85-93` "Ethereum post-quantum (tracking only)" and
  the NEXT-1 memory note. Not re-flagged here; it belongs to the spec-tracker.

Headline: the codebase is in excellent shape. **All 10 modules** build, vet,
golangci-lint clean (0 issues), pass gocyclo ≤6 / gocognit ≤8, test race-clean,
meet ≥90% per-package coverage, and `govulncheck` reports **0 called**
vulnerabilities everywhere (cosmos and cosmos-next each carry the same 3 uncalled
transitive advisories; every other module 0/0). CI (`.github/workflows/ci.yml`)
runs the full gate suite inside each of the 10 module directories, so the new
adapters are genuinely gated, not just present. No secret-leak path was found in
any of the seven new adapters. The findings below are one correctness/consistency
gap the parallel adapter work left behind, two documentation-drift items the
adapter wave outran, and some copy-paste debt — none blocks a release.

---

### [CODE-1] Substrate adapter's `SignOperation` is the lone adapter missing the non-ML-DSA-65 scheme guard
- **Status (PR #19, `fb688ce`):** ✅ RESOLVED — this PR added the `key.Scheme() == derivation.MLDSA65` guard to `substrate.SignOperation` (wrapped `chainpq.ErrUnsupportedScheme`) plus a table-driven `TestSignOperationWrongScheme` over ML-DSA-44/87; all 7 Go-only adapters now reject the wrong scheme. The finding below is preserved as it stood at the `7cd448d` baseline.
- **Kind:** correctness/consistency + coverage/test (copy-paste drift)
- **Severity:** medium
- **Location:** `adapters/substrate/substrate.go:183-193` (`SignOperation` does only the `key == nil` check; the package imports only `.../signature`, not `chainpq`/`derivation`, line 68-76). Crossing boundary: every sibling guards it — `adapters/ethereum/ethereum.go:150-152`, `adapters/solana/solana.go:169-171`, `adapters/near/near.go:204-206`, `adapters/aptos/aptos.go:179-181`, `adapters/sui/sui.go:186-188`, `adapters/bitcoin/bitcoin.go:214-216` — and `CHANGELOG.md:11-19` records the fix (#12) as applied to Ethereum "Mirror[ing] the guard already in the Solana adapter."
- **Finding:** `signature.MLDSA65Key` is a type alias for the scheme-tagged `signature.Key`, so a key built with `signature.NewFromSeed(derivation.MLDSA44/87, xi)` is assignable to `substrate.SignOperation`. Six of the seven Go-only prototype adapters reject that with a wrapped `chainpq.ErrUnsupportedScheme`; substrate does not. The substrate adapter (#11) predates the #12 guard and the later adapters (#13–#17) all shipped with it, leaving substrate the only straggler. Impact is a confusing fail-closed trap rather than a security hole: substrate would sign the digest with ML-DSA-44/87, return a 2420/4627-byte signature while advertising `SignatureSize = 3309`, and its own `VerifyOperation` would then reject that signature on length (`substrate.go:204`). The contract is inconsistent with every sibling and the failure surfaces late. This is also a **test gap**: substrate is the only adapter with no cross-scheme rejection test (`grep` over `*_test.go`: 6/7 adapters have one, substrate 0).
- **Proposed fix/step:** Add, after the nil check, `if key.Scheme() != derivation.MLDSA65 { return nil, nil, fmt.Errorf("%w: adapter requires ML-DSA-65, got %s", chainpq.ErrUnsupportedScheme, key.Scheme()) }`; add the `chainpq` + `derivation` imports; add a table-driven ML-DSA-44/87 rejection test mirroring the siblings; update the `SignOperation` doc comment and the CHANGELOG "Fixed" block. Holds all gates.
- **Effort:** S

### [CODE-2] `docs/DEPENDENCIES.md` documents 3 of 10 modules — 7 adapters, their third-party deps, and their govulncheck rows are missing
- **Kind:** drift / supply-chain
- **Severity:** medium
- **Location:** `docs/DEPENDENCIES.md:8-16` ("The repository is three Go modules:" root, Cosmos, Ethereum), the per-module dependency tables (`:41-59`, only cosmos + ethereum), and the govulncheck table (`:66-70`, 3 rows). Crossing boundary: `find . -name go.mod` returns 10 modules; `docs/COMPATIBILITY.md` already has per-chain sections for all of them (`:75,181,288,399,503,515,715,726`).
- **Finding:** DEPENDENCIES.md's stated purpose is to list "every **direct** dependency per module … its license, and why it is used," yet it still describes a three-module repo and omits `cosmos-next`, `bitcoin`, `near`, `aptos`, `sui`, `substrate`, and `solana` entirely. Concretely undocumented: `golang.org/x/crypto` (BLAKE2b) is a new direct dep of **sui** and **substrate** (plus `golang.org/x/sys` indirect); `cosmos-sdk v0.55.1`'s full transitive graph is a new dep surface in **cosmos-next**; bitcoin/near/aptos/solana are stdlib-only (a genuinely reassuring fact the doc fails to claim). The govulncheck table (the document's supply-chain centerpiece) has 3 rows when CI scans 10 modules. A reviewer reading this file to assess the dependency/license surface gets an incomplete and misleading picture — and a minimal, reviewed dependency surface is one of chainpq's headline claims.
- **Proposed fix/step:** Rewrite the module enumeration to all 10; add dependency/license rows for the new adapters (x/crypto BSD-3-Clause for sui+substrate; cosmos-sdk Apache-2.0 for cosmos-next; "standard library only" for bitcoin/near/aptos/solana); extend the govulncheck table to 10 rows (verified this pass: all **0 called**; cosmos and cosmos-next each **3 uncalled**; every other module **0/0**).
- **Effort:** M

### [CODE-3] "govulncheck across all three modules" / "all three modules have 0" is a stale current-state claim
- **Kind:** drift
- **Severity:** low
- **Location:** `docs/ROADMAP.md:46` ("`govulncheck` across all three modules") and `docs/DEPENDENCIES.md:64` ("all three modules have **0**"). (The identical phrasing in `CHANGELOG.md:303,320` sits inside dated historical release blocks — a Keep-a-Changelog file is append-only, so leave those; this finding is the *current-state* assertions only.)
- **Finding:** Both lines assert a present-tense scope of "three modules" for the vulnerability posture, but the project now ships and gates 10. The claim is actually *stronger* than stated (CI govulnchecks all 10 and all are 0-called), so this is accuracy drift, not a false safety claim — but it undercounts the hardening surface the reader is being asked to trust.
- **Proposed fix/step:** Change to "every module" / "all 10 modules" in ROADMAP.md:46 and DEPENDENCIES.md:64 (the DEPENDENCIES edit folds into CODE-2).
- **Effort:** S

### [CODE-4] Copy-paste drift across the seven Go-only prototype adapters; no shared helper and no consistency gate
- **Kind:** tech-debt
- **Severity:** medium
- **Location:** `adapters/{bitcoin,solana,near,aptos,sui,substrate,ethereum}/*.go`. Each re-declares, byte-for-byte or nearly: `PubKeySize = 1952` / `SignatureSize = 3309`; the `ErrNilKey` / `ErrInvalidPubKey` / `ErrInvalidSignature` trio; `clampNonNegative`; a `sha256sum`/`sha3sum`/`blake2256` helper; `leUint64`/`appendLEUint64`/`appendLEUint32`; the nil+scheme guard; and the `VerifyOperation` length-check preamble.
- **Finding:** The duplication has already produced real divergence, which is the cost of carrying it: (a) CODE-1 — substrate silently lost the scheme guard the other six share; (b) API-shape drift — `substrate.EstimateExtrinsicBytes` returns `uint64` and its `clampNonNegative` returns `uint64`, while the structurally identical byte-count estimators in aptos/bitcoin/near/solana/sui return `int` (ethereum's `uint64` is defensible — it is a gas figure, not a byte count). There is no test or lint that pins cross-adapter consistency, so the next adapter can drift the same way. The structural obstacle is that each adapter is its own module with a `replace … => ../..`; a shared helper must therefore live in the importable core module (e.g. a small `adapters`-support package under the root module, or an `internal/`-style exported-to-adapters package) rather than in a sibling adapter.
- **Proposed fix/step:** Either (i) extract the shared constants/errors/encoders/guards into one core-module package the adapters import, collapsing ~7× duplication and making the guard impossible to forget; or (ii) if keeping adapters dependency-isolated is preferred, add a cross-adapter consistency test (sizes equal, guard present, estimator signatures uniform). Flagged as a tradeoff for the synthesizer; (i) is the durable fix, (ii) the cheap guardrail.
- **Effort:** M (consistency test) / L (shared package + re-point all adapters)

### [CODE-5] Doc typo "Keccac-256" in the aptos adapter
- **Kind:** nit
- **Severity:** low
- **Location:** `adapters/aptos/aptos.go:254` ("distinct from Ethereum's legacy Keccac-256").
- **Finding:** Should be "Keccak-256". Exported-package godoc, so it reaches `go doc`/pkg.go.dev. (Minor sibling observation, not itself a finding: the bitcoin package doc says "PURELY ILLUSTRATIVE" where the others say "EXPERIMENTAL" — this is a deliberate *stronger* caveat, since nothing bitcoin produces is spendable, and README/ROADMAP use the same wording, so it is consistent, not drift.)
- **Proposed fix/step:** s/Keccac/Keccak/.
- **Effort:** S

---

## Secret-handling review (top priority) — no leak found, including the seven new adapters

Re-verified the core claim at HEAD: no mnemonic, passphrase, seed, `xi`, or
private key reaches any log, `error` string, `String()`, `%v` formatter, or
serialization; `Destroy` wipes best-effort. The root/signature/wallet/pqhdv010
paths are unchanged from the prior pass (which verified them in detail) and still
pass their `TestErrorsNoSecretLeak` / redaction tests (root gate green).

For the seven new prototype adapters specifically: every one takes an
already-constructed `*signature.MLDSA65Key` and only ever calls `key.Sign(...)`
and `key.Scheme()` — none extracts or stores private-key bytes. All material they
touch (digest, public key, signature, the opaque `Operation` fields) is public.
Every error value carries only lengths, scheme names, and sentinel wrapping
(e.g. `bitcoin.go:233`, `substrate.go:202`); none embeds key or seed bytes, and
no adapter imports a logger or calls `print`/`log`. `cosmos-next` operates on raw
xi/pub byte slices via the SDK and returns only fresh copies of **public**
material (`cosmosnext.go:52-104`); the xi it receives is the caller's to protect,
consistent with the documented contract. No secret-handling regression.

---

## Verification run

All commands run from the stated module directory. `rtk bypass` used where the
condensed wrapper would hide coverage %/govulncheck counts.

| # | Command | Dir | Result |
|---|---------|-----|--------|
| 1 | `go build ./... && go vet ./...` | root | **PASS** (exit 0) |
| 2 | `go test ./... -cover` | root | **PASS** — derivation 100%, pqhdv010 94.9%, mnemonic 93.1%, signature **100%**, wallet **100%**; examples 0% (excluded) |
| 3 | `bash scripts/gates.sh 90.0` | root | **GATE PASS** — gofmt/vet/golangci-lint(0)/gocyclo≤6/gocognit≤8/test/race/cover≥90/govulncheck all PASS |
| 4 | `go build/vet; go test ./... -race -cover` | bitcoin | **PASS** — 97.4% |
| 5 | same | near | **PASS** — 96.4% |
| 6 | same | aptos | **PASS** — 97.2% |
| 7 | same | sui | **PASS** — 96.9% |
| 8 | same | substrate | **PASS** — 97.6% |
| 9 | same | solana | **PASS** — 96.6% |
| 10 | same | ethereum | **PASS** — 96.9% |
| 11 | same | cosmos | **PASS** — 93.6% |
| 12 | same | cosmos-next | **PASS** — 95.8% |
| 13 | `golangci-lint run; gocyclo -over 6; gocognit -over 8; govulncheck ./...` | each of the 7 lightweight adapters | **PASS** — 0 lint issues, cyclo/cognit PASS, "No vulnerabilities found" everywhere |
| 14 | `govulncheck ./...` | cosmos / cosmos-next | **PASS** — 0 called; 3 uncalled in required modules (matches COMPATIBILITY/DEPENDENCIES) |
| 15 | `go test -tags=e2e ./e2e/` | root | **PASS** |
| 16 | `find . -name go.mod` | repo | 10 modules confirmed |
| 17 | grep: scheme-guard test per adapter | adapters | 6/7 have a cross-scheme rejection test; **substrate 0** (CODE-1) |
| 18 | grep: `func Estimate*` signatures | adapters | substrate returns `uint64`, five byte-count siblings return `int` (CODE-4) |
| 19 | grep: merge markers in docs/README/CHANGELOG | repo | none (— #18 repair is complete) |
| 20 | grep: "three modules" / current-state counts | docs | ROADMAP:46, DEPENDENCIES:8/64 stale (CODE-2/3) |

Toolchain: `go1.27.4 darwin/arm64`; `golangci-lint` v2 (homebrew), `gocyclo`,
`gocognit`, `govulncheck` all present on PATH.
