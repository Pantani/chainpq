# code-auditor findings — chainpq next-steps (refresh after PRs #4 + #5)

Scope: root module (`.`), `adapters/cosmos`, `adapters/ethereum`, plus `examples/`
and `e2e/`. Branch under audit: `Pantani/next-steps-b10cae`, HEAD `cbc6b0c`
(merges of PR #4 ML-DSA-44/87 + Wallet.Verify, PR #5 bip32 fuzz + NOW fixes).
Every deterministic check in the **Verification run** section at the bottom was
actually executed; output is quoted there.

## Status of the previous audit's findings (all addressed)

The prior pass (`_workspace_prev/01_code-auditor_findings.md`, against branch
`…2f829a` / `47cf1b2`) raised CODE-1…CODE-6. Re-verified against current HEAD:

- **CODE-1 (btcd supply-chain):** FIXED/merged. btcd is gone from `go.mod`;
  `experimental/pqhdv010/bip32.go` (138 lines, hand-rolled hardened CKD over
  decred secp256k1) replaces it. `govulncheck` root is now **0/0** (0 called, 0
  required) vs the old 26 uncalled.
- **CODE-2 (registry pin unasserted):** PARTIALLY FIXED. `derivation/registry_test.go`
  `TestRegistryPinMLDSA65` now pins 201's index/oid/category/output_bytes/inputs.
  **Reopened for the two new schemes — see CODE-1 below.**
- **CODE-3 (no persisted derivation corpus):** FIXED. `experimental/pqhdv010/testdata/fuzz/`
  now holds `FuzzDeriveMLDSA65Seed/` (8 seeds), `FuzzCombine/`, `FuzzDeriveNode/`.
- **CODE-4 (unused public_key_sha256 field):** FIXED. `vectors_test.go:148-158`
  now closes the full oracle (xi → `signature.NewFromSeed` → `sha256(PublicKey())`)
  for all three schemes.
- **CODE-5 (coverage on the floor):** IMPROVED. wallet 90.3→91.4%, signature
  91.4→93.8%, pqhdv010 91.5→94.9%. The `ErrMLDSAUnavailable`/`backendProbe`
  statements remain structurally uncoverable with the backend present — see
  CODE-4 below (awareness only).
- **CODE-6 (no Wallet.Verify):** FIXED. `wallet/wallet.go:132-137` adds
  `(*Wallet).Verify`; README example at `README.md:82` uses it.

Headline: the codebase remains in excellent shape. All three modules build, vet,
golangci-lint clean (0 issues), pass cyclo ≤6 / cognit ≤8, test race-clean, meet
≥90% per-package coverage, and `govulncheck` reports 0 called vulnerabilities in
every module (cosmos carries 3 uncalled, ethereum 0, root now 0). The new
findings below are hardening / coverage-locking of the NEW schemes and the
hand-rolled BIP-32, not live bugs. Secret-handling claims still hold in the new
code (`bip32.go`, `Wallet.Verify`, multi-scheme `signature.Key`).

---

### [CODE-1] Registry pin regression is ML-DSA-65-only; the two newly-activated schemes (200/202) are pinned nowhere
- **Kind:** coverage/test (drift-risk introduced by NEXT-1)
- **Severity:** medium
- **Location:** `derivation/registry_test.go:13,41-92` (201-only); only `testdata/pqhd-v0.1.0/registry-201.json` exists (no `registry-200.json`/`registry-202.json`); crossing boundary: `docs/DERIVATION.md:103` ("ML-DSA-44 … cat 2", "ML-DSA-87 … cat 5") & `docs/COMPATIBILITY.md:24,35`
- **Finding:** NEXT-1 promoted ML-DSA-44 (index 200, security category 2) and
  ML-DSA-87 (index 202, category 5) to active schemes, but the executable pin
  only guards ML-DSA-65. `grep` for `3.4.3.17` (ML-DSA-44 OID) and `3.4.3.19`
  (ML-DSA-87 OID) across `*.go`/`*.json`/`*.md` returns **nothing** — only
  `2.16.840.1.101.3.4.3.18` (ML-DSA-65) appears anywhere in the repo. The
  category-2 / category-5 and OID claims for 200/202 live only in prose
  (`docs/DERIVATION.md:103`), with no pinned registry-metadata JSON and no test.
  `TestRegistryPinMLDSA65` would not catch a wrong/silent re-pin of 200 or 202.
  The numeric constants `MLDSA44==200` / `MLDSA87==202` are only *indirectly*
  guarded (the vector path `m/83696968'/505153'/…/<scheme>'/…` in
  `vectors_test.go:31-33` would diverge if the constant changed), but index,
  OID, category and status are not. This is the exact CODE-2 gap, reopened for
  the schemes added since it was closed.
- **Proposed fix/step:** Add `testdata/pqhd-v0.1.0/registry-200.json` and
  `registry-202.json` (OID `…3.4.3.17` cat 2; OID `…3.4.3.19` cat 5; status
  active; output_bytes 32; inputs `[{xi,32}]`), then convert
  `TestRegistryPinMLDSA65` into a table-driven test over all three schemes that
  also asserts `derivation.MLDSA44==200`, `MLDSA65==201`, `MLDSA87==202` and
  `Scheme.String()` round-trips the name. Locks the "STOP and re-pin" rule for
  the whole active set, not just 201.
- **Effort:** S

### [CODE-2] COMPATIBILITY.md cites registry-201.json as evidence that all three schemes are active
- **Kind:** drift (doc vs testdata)
- **Severity:** low
- **Location:** `docs/COMPATIBILITY.md:24` ("`registry-201.json` … 200/201/202 ML-DSA-44/65/87 = `active`") vs `testdata/pqhd-v0.1.0/registry-201.json` (holds only the 201 entry)
- **Finding:** The compatibility table points at a single-scheme metadata file as
  the pinned evidence for the active status of all three schemes. The 200/202
  active status is actually only demonstrated by the vector files
  (`200.json`/`202.json`, which are case vectors, not registry-metadata entries).
  Minor but it misrepresents what is pinned.
- **Proposed fix/step:** Resolve together with CODE-1 — once `registry-200.json`
  / `registry-202.json` exist, cite all three (or a combined registry file) in
  the table; otherwise soften the claim to name only what `registry-201.json`
  actually contains.
- **Effort:** S

### [CODE-3] signature xi-length gate and its user-facing error are coupled to `mldsa.PrivateKeySize`, not the chainpq/registry 32-byte invariant
- **Kind:** tech-debt (correctness-robustness)
- **Severity:** low
- **Location:** `signature/signer.go:74-75` (`if len(xi) != mldsa.PrivateKeySize { … "xi must be %d bytes", … mldsa.PrivateKeySize }`); contrast `experimental/pqhdv010/derive.go:56-58` (local `xiLen = 32`) and `derivation` registry `output_bytes: 32`
- **Finding:** The xi seed is 32 bytes because the PQHD registry pins
  `output_bytes == 32` for every ML-DSA scheme — a chainpq/registry contract. The
  signature package instead validates against, and prints in a public error, the
  stdlib constant `crypto/mldsa.PrivateKeySize`. It happens to equal 32 today
  (the probe at `backend.go:75` and all tests confirm), so this is not a live
  bug. But it silently re-defines chainpq's accepted seed length if a future Go
  changed what `PrivateKeySize` means (e.g. an expanded-key size), and it reads
  as if "xi" and "ML-DSA private key" are the same object, which they are not
  (xi is the KeyGen seed). `pqhdv010` already keeps its own `xiLen`; `signature`
  should too.
- **Proposed fix/step:** Introduce a local `const xiLen = 32` (or export
  `derivation` output-bytes) in `signature`, validate/print against it, and add a
  one-line test asserting `xiLen == mldsa.PrivateKeySize` so a backend drift
  fails loudly instead of silently changing the contract.
- **Effort:** S

### [CODE-4] Backend-unavailable path (`ErrMLDSAUnavailable`/`backendProbe`) stays structurally uncoverable
- **Kind:** coverage/test (gate-strain awareness)
- **Severity:** low
- **Location:** `signature/backend.go:36-42` (`newPrivateKey`), `:49-58` (`newPublicKey` probe branch), `:74-77` (`backendProbe`); `signer.go:142-144` propagation
- **Finding:** These branches only fire when the `crypto/mldsa` backend is
  absent (FIPS 140-3 Go module build), which CI does not run, so the statements
  cannot be exercised. Coverage is comfortably above 90% now, but every future
  statement added to `signature`/`wallet` ships without headroom from these dead
  branches. Carried forward from prior CODE-5; no new regression, flagged so the
  synthesizer sizes any `signature`/`wallet` edit as needing a paired test.
- **Proposed fix/step:** Optional: inject `backendProbe`/`newPrivateKey` behind a
  test seam (func var) so a stubbed-unavailable case can cover the wrapped-error
  paths; otherwise treat the branches as permanently uncovered and keep edits
  test-paired.
- **Effort:** M (seam) / S (awareness only)

---

## Secret-handling review (top priority) — no leak found in the new code

Re-verified every `String()`/`Format`/error path in the code added by PRs #4/#5:

- `signature.Key` (now scheme-tagged, `MLDSA65Key = Key` alias): private key in
  unexported `sk`; `String()` → `"chainpq.Key(<scheme>, <redacted>)"` naming only
  the non-secret scheme; `Format` routes every value verb through `String`
  (`signer.go:117-126`). `Sign`/`Verify`/`NewFromSeed` errors wrap sentinels and
  the scheme only, never the message, xi, or key (`signer.go:75,110,146-148`).
- `wallet.Wallet.Verify` (new) verifies against `w.key.PublicKey()` (public,
  non-secret); errors are `ErrWalletDestroyed`/`ErrVerification` with no secret
  context (`wallet.go:132-137`). `Destroy` still wipes `xi` and drops refs
  (`:175-179`).
- `experimental/pqhdv010/bip32.go` (new hand-rolled CKD): all secret buffers are
  wiped on every path — `newMaster` defers `wipe(sum)` (`:61`); `deriveHardened`
  defers `wipe(sum)/wipe(data)/wipe(kpar)` (`:82-86`); `combine` defers
  `ilNum.Zero()` so the IL/child scalar never lingers (`:102`); `(*extKey).zero`
  wipes scalar + chain code (`:121-124`). `bytes()` returns an independent array
  copy, so `deriveNode`'s `defer leaf.zero()` does not clobber the returned slice
  while the caller (`deriveXi`) wipes it via `defer wipe(k)`. No xpub/xprv,
  marshaler, or `String()` on the extended key — nothing to leak. Delegation note
  holds: scalar math is decred `secp256k1.ModNScalar`; only HMAC-SHA512 CKD glue
  is in-house.
- `secret_test.go` scanners (`TestErrorsNoSecretLeak`, `TestSchemeStringNoSecret`)
  still present and green.

## Adapter-vs-core review — clean, and a note for spec-tracker

Both adapters build/vet/test/vuln clean and use only exported core API. New
signal: now that ML-DSA-44 (scheme 200) exists in core, `docs/COMPATIBILITY.md:189-202`
correctly states the EIP-8051 precompile aligns *only on the parameter set*
(ML-DSA-44) and still requires key-encoding conversion + fixed-size message
matching — the ethereum adapter has **not** been wired to 200. That is a
spec/feature decision, not a code bug; **pointer for spec-tracker:** evaluate
whether the ethereum adapter should expose an ML-DSA-44 path against EIP-8051's
encoding, and whether that encoding is stable enough to target.

## Doc-accuracy spot check — mostly in sync post-merge

- btcd prose: now consistently *absent* (DEPENDENCIES/README/ROADMAP/CHANGELOG
  updated with the trim). ✅
- Multi-scheme sizes (1312/2420, 1952/3309, 2592/4627) asserted in
  `signature`/`wallet` tests and COMPATIBILITY:26. ✅
- README package table + sign-message example updated for `NewFromSeed`,
  `Verify`, and `Wallet.Verify`. ✅
- Gaps: the 200/202 registry metadata pin (CODE-1) and the COMPATIBILITY:24
  evidence citation (CODE-2).

---

## Verification run

All commands run from the stated module directory. `rtk bypass` used where
condensed output would hide coverage %/govulncheck counts. Date 2026-12-06,
`go1.27.4 darwin/arm64`.

| # | Command | Dir | Result |
|---|---------|-----|--------|
| 1 | `go build ./... && go vet ./...` | root | **PASS** (exit 0, no output) |
| 2 | `go test ./... -cover` | root | **PASS** — derivation 100%, pqhdv010 94.9%, mnemonic 93.1%, signature 93.8%, wallet 91.4%; examples 0.0% (excluded) |
| 3 | `go test ./... -race` | root | **PASS** — 334 tests, 8 packages |
| 4 | `govulncheck ./...` | root | **PASS** — "No vulnerabilities found" (0 called, 0 required) — btcd trim merged |
| 5 | `bash scripts/gates.sh 90.0` | root | **GATE PASS** — gofmt, vet, golangci-lint 0 issues, gocyclo ≤6, gocognit ≤8, test, race, coverage ≥90%, govulncheck all PASS |
| 6 | `go test -tags=e2e ./e2e/ ./wallet/` | root | **PASS** — e2e + wallet-lifecycle green |
| 7 | `go build/vet/test -race -cover` | adapters/cosmos | **PASS** — coverage 93.5% |
| 8 | `govulncheck ./...` | adapters/cosmos | **PASS** — 0 called, **3** uncalled (cometbft/cosmos-sdk), matches COMPATIBILITY |
| 9 | `bash ../../scripts/gates.sh 90.0` | adapters/cosmos | **GATE PASS** |
| 10 | `go build/vet/test -race -cover` | adapters/ethereum | **PASS** — coverage 96.7% |
| 11 | `govulncheck ./...` | adapters/ethereum | **PASS** — 0 |
| 12 | `bash ../../scripts/gates.sh 90.0` | adapters/ethereum | **GATE PASS** |
| 13 | `git log --oneline -20` | root | confirmed PR #4 (`9abd534`,`9c417e2`) + PR #5 (`40555be`,`c6bbfc5`,`56f788a`,`0350373`) merged at `cbc6b0c` |
| 14 | `grep` for `3.4.3.17/.18/.19`, `PrivateKeySize`, `registry-*.json`, fuzz corpora, vector consumers | all | evidence for CODE-1/2/3 and the prior-findings status table |

Toolchain used: `go1.27.4`, `golangci-lint` (homebrew v2, CI pins v2.15.0 —
version skew possible in principle but 0 issues both ways), `gocyclo`,
`gocognit`, `govulncheck`.
