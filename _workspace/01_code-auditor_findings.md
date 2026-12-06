# code-auditor findings — chainpq next-steps (refresh after PRs #4 + #5 + #6)

Scope: root module (`.`), `adapters/cosmos`, `adapters/ethereum`, plus `examples/`
and `e2e/`. Branch under audit: `Pantani/proximos-passos-0ea483`, HEAD `4f7a4ba`
(merge of PR #6 on top of #4/#5). Every deterministic check in the
**Verification run** section at the bottom was actually executed; output is
quoted there. Date 2026-12-06, `go1.27.4 darwin/arm64`.

## Status of the previous cycle's findings — the NOW block is DONE

The prior pass (`_workspace_prev/01_code-auditor_findings.md`, HEAD `cbc6b0c`)
left three open items (CODE-1/2/3) plus two carry-forward awareness items. All
three open items are resolved at HEAD by PR #6:

- **prior CODE-1 (200/202 registry pins missing):** FIXED. `derivation/testdata/pqhd-v0.1.0/registry-200.json`
  and `registry-202.json` now exist; `derivation/registry_test.go:47-118`
  (`TestRegistryPin`) is table-driven over all three schemes and asserts
  index/name/family/OID (`…3.4.3.17/.18/.19`)/security-category (2/3/5)/status/
  `output_bytes`/app/inputs against both the on-disk files and the
  `derivation.Scheme` constants, in both directions. Verified green.
- **prior CODE-2 (COMPATIBILITY cites only registry-201.json):** FIXED.
  `docs/COMPATIBILITY.md:24` now cites `registry-200.json` / `registry-201.json`
  / `registry-202.json` and says "pinned in a regression test".
- **prior CODE-3 (xi length coupled to `mldsa.PrivateKeySize`):** FIXED.
  `signature/signer.go:39-45,82-83` introduces `const xiLen = 32` and validates
  against it; `signature/invariant_internal_test.go` (`TestXiLenMatchesBackend`)
  asserts `xiLen == 32 == mldsa.PrivateKeySize`. Verified green.
- **prior CODE-4 (backend-unavailable branches uncoverable):** CARRIED FORWARD as
  CODE-5 below — awareness only, no regression.

Headline: the codebase remains in excellent shape. All three modules build, vet,
golangci-lint clean, pass cyclo ≤6 / cognit ≤8, test race-clean, meet ≥90%
per-package coverage, and `govulncheck` reports **0 called** vulnerabilities in
every module (cosmos carries 3 uncalled, matching COMPATIBILITY; ethereum 0; root
0). No correctness bug and no secret-leak path were found in the code added by
#4/#5/#6. The remaining findings are documentation drift left by the multi-scheme
work (#4) that #6 did not sweep up, plus one carried-forward coverage-awareness
note and one spec pointer. Nothing here blocks a release; they are accuracy and
hardening polish.

---

### [CODE-1] `ErrUnsupportedScheme` godoc still says "the MVP supports only ML-DSA-65"
- **Kind:** drift (code vs godoc)
- **Severity:** low
- **Location:** `errors.go:24-26` ("`ErrUnsupportedScheme` indicates a signature scheme this build does not support; the MVP supports only ML-DSA-65."); crossing boundary: `derivation/scheme.go:35-42` (`Valid()` accepts 200/201/202) and `CHANGELOG.md:27-33` ("chainpq now derives, signs, and verifies with all three active … parameter sets").
- **Finding:** This is a factually wrong statement in exported godoc. PR #4 made
  `Params.Validate`/`Scheme.Valid` accept ML-DSA-44 (200), ML-DSA-65 (201), and
  ML-DSA-87 (202), but the sentinel's doc comment — the text a `go doc` /
  pkg.go.dev reader sees to understand *when* the error fires — was never
  updated and still describes a single-scheme MVP. A user branching on
  `errors.Is(err, ErrUnsupportedScheme)` is told the wrong set of supported
  schemes. The README table (`README.md:51`) and ROADMAP near-term section
  already list all three, so the repo now contradicts itself here.
- **Proposed fix/step:** Change the comment to name the three active schemes, e.g.
  "…this build does not support; the active schemes are ML-DSA-44, ML-DSA-65, and
  ML-DSA-87." Doc-only, no test impact.
- **Effort:** S
- **Regression vs new surface:** Pre-existing doc left stale by new surface (#4);
  not caught because no gate checks godoc prose.

### [CODE-2] Root package synopsis (`doc.go`) still describes chainpq as ML-DSA-65-only
- **Kind:** drift (code vs godoc)
- **Severity:** low
- **Location:** `doc.go:1-3` ("Package chainpq is an EXPERIMENTAL post-quantum wallet library for deriving and using ML-DSA-65 (FIPS 204) signing keys …"); contrast `signature/signer.go:5-13` (doc already updated to "three active PQHD ML-DSA parameter sets").
- **Finding:** The module's top-level package comment — the first line shown on
  pkg.go.dev and `go doc github.com/Pantani/chainpq` — still frames the whole
  library as single-scheme. The `signature`, `wallet`, and `derivation` package
  docs were updated for multi-scheme in #4, but the root synopsis was not, so the
  library's front-door description understates what it does.
- **Proposed fix/step:** Generalize to "…for deriving and using ML-DSA (FIPS 204)
  signing keys — ML-DSA-44/65/87 — from BIP-39 mnemonics …". Doc-only.
- **Effort:** S
- **Regression vs new surface:** Same class as CODE-1 — stale synopsis after #4.

### [CODE-3] `ErrInvalidSeedLength` godoc and `backend.go` comment single out ML-DSA-65 / `PrivateKeySize`
- **Kind:** drift / tech-debt (comment accuracy)
- **Severity:** nit
- **Location:** `errors.go:17-18` ("…ML-DSA-65 expects a 32-byte xi seed."); `signature/backend.go:31-34` ("…a seed the caller has already validated to be `mldsa.PrivateKeySize` bytes").
- **Finding:** Two leftover single-scheme references. (a) `ErrInvalidSeedLength`'s
  doc names only ML-DSA-65, but all three active schemes take the same 32-byte xi
  (registry `output_bytes: 32`), and `NewFromSeed` raises this error for any
  scheme. (b) `newPrivateKey`'s comment still says the seed was validated to
  `mldsa.PrivateKeySize` bytes, whereas #6 moved the public validation to the
  chainpq-owned `xiLen` constant; the comment now points at the backend constant
  the code deliberately stopped depending on. Neither is a bug (`xiLen ==
  PrivateKeySize == 32`), but both read as if the contract is scheme- or
  backend-specific when it is neither.
- **Proposed fix/step:** Say "every active ML-DSA scheme expects a 32-byte xi
  seed" in `errors.go`, and update the `backend.go` comment to reference `xiLen`
  (the chainpq contract) rather than `mldsa.PrivateKeySize`.
- **Effort:** S

### [CODE-4] ROADMAP alpha-scope and two path examples still hardcode ML-DSA-65 / `201'`
- **Kind:** drift (doc internal inconsistency)
- **Severity:** nit
- **Location:** `docs/ROADMAP.md:22` (path `m/83696968'/505153'/<coin_type>'/201'/<account>'/<index>'` hardcodes `201'`) and `:24` ("ML-DSA-65 signatures (`signature`): FIPS 204 signing/verification …" as if single-scheme) vs `docs/ROADMAP.md:58-60` (near-term section: "The three active ML-DSA parameter sets … are now implemented"); `experimental/pqhdv010/path.go:19-21` (`pathLevels` doc example also hardcodes `201'` where the code uses `uint32(params.Scheme)`).
- **Finding:** The ROADMAP "Alpha scope (done)" block still describes the
  signature layer as ML-DSA-65 and pins the scheme level of the example path to
  `201'`, while the same document's near-term section correctly states all three
  are implemented — an internal contradiction. `path.go`'s `pathLevels` comment
  likewise freezes the scheme level at `201'` even though it is now variable.
  (`docs/DERIVATION.md` uses the generic `<scheme>` form, so only these two spots
  drift.)
- **Proposed fix/step:** In ROADMAP alpha-scope, say "ML-DSA signatures
  (ML-DSA-44/65/87)" and write the path with `<scheme>` at that level; update the
  `pathLevels` doc comment to `<scheme>'` to match `derive.go`'s already-generic
  example.
- **Effort:** S

### [CODE-5] Backend-unavailable path (`ErrMLDSAUnavailable` / `backendProbe`) stays structurally uncoverable; `wallet` sits nearest the 90% floor
- **Kind:** coverage/test (gate-strain awareness)
- **Severity:** low
- **Location:** `signature/backend.go:36-42` (`newPrivateKey`), `:49-58` (`newPublicKey` probe branch), `:69-77` (`backendProbe`); `wallet` coverage 91.4% (lowest of the root packages).
- **Finding:** These branches only fire when the `crypto/mldsa` backend is absent
  (FIPS 140-3 Go module build), which CI does not run, so the statements cannot be
  exercised; they will never contribute coverage. `wallet` at 91.4% has the least
  headroom above the 90% gate, so a `signature`/`wallet` edit that adds a few
  statements without a paired test could dip the package under the floor. No new
  regression — carried forward from prior CODE-4/CODE-5, flagged so the
  synthesizer sizes any `signature`/`wallet` change as needing a paired test.
- **Proposed fix/step:** Optional: inject `backendProbe`/`newPrivateKey` behind a
  test seam (func var) so a stubbed-unavailable case covers the wrapped-error
  paths; otherwise treat them as permanently uncovered and keep edits test-paired.
- **Effort:** M (seam) / S (awareness only)

### [CODE-6] Ethereum adapter is hardwired to ML-DSA-65 even though core now exposes ML-DSA-44 (EIP-8051's parameter set) — pointer for spec-tracker
- **Kind:** drift / feature-decision (adapter vs core)
- **Severity:** low
- **Location:** `adapters/ethereum/ethereum.go:62-67` (`PubKeySize = 1952`, `SignatureSize = 3309` — ML-DSA-65 sizes), `:140` (`SignOperation(key *signature.MLDSA65Key, …)`), `:165` (`signature.VerifyMLDSA65`); crossing boundary: `docs/COMPATIBILITY.md` Ethereum row ("EIP-8051 … ML-DSA-44-only") and `derivation/scheme.go:18-20` (MLDSA44 doc: "the security level targeted by the live Ethereum post-quantum proposals (EIP-8051 / EIP-8164)").
- **Finding:** PR #4 added ML-DSA-44 (scheme 200) to core, and the code's own doc
  notes EIP-8051/8164 target precisely ML-DSA-44 — yet the Ethereum adapter still
  only signs/verifies ML-DSA-65 (hardcoded 1952/3309, `MLDSA65Key`,
  `VerifyMLDSA65`). So the one adapter whose target spec is ML-DSA-44 cannot
  exercise the ML-DSA-44 path that now exists in core. This is a feature/spec
  decision (whether to expose an ML-DSA-44 operation against EIP-8051's encoding,
  and whether that encoding is stable enough to target), not a code bug. The
  cosmos adapter's ML-DSA-65-only scope is correct — the SDK's `mldsa65` package
  is ML-DSA-65.
- **Proposed fix/step:** Hand to spec-tracker to evaluate wiring an ML-DSA-44
  path in `adapters/ethereum` (scheme-parameterized sizes + `signature.Verify`)
  against EIP-8051, gated on the encoding being stable. If pursued, it is a new
  feature with its own vectors, not a patch.
- **Effort:** M (if pursued) — flagged as pointer, not scheduled here.

---

## Secret-handling review (top priority) — no leak found

Re-verified every `String()`/`Format`/error path across the modules; the claim
"no mnemonic, passphrase, seed, xi, or private key reaches a log, error, String,
value-verb formatter, or serialization" holds at HEAD:

- `signature.Key` holds the backend key in unexported `sk`; `String()` →
  `"chainpq.Key(<scheme>, <redacted>)"` (scheme only, non-secret); `Format`
  routes every value verb through `String` (`signer.go:125-134`). `NewFromSeed`
  rejects a wrong-length seed with an error that carries the scheme and length
  only, never the seed (`signer.go:82-83`). `Sign`/`Verify` wrap sentinels and
  the scheme (`signer.go:118,155`).
- `wallet.Wallet`: `String()`/`Format` expose only the public fingerprint
  (`wallet.go:155-165`); `Verify` checks against `w.key.PublicKey()` (public);
  `Destroy` wipes `xi` and drops `key`/`xi` refs (`wallet.go:175-179`). No
  exported accessor for mnemonic/seed/xi.
- `experimental/pqhdv010` BIP-32/BIP-85/SHAKE path: secret buffers wiped on every
  path — `newMaster` defers `wipe(sum)` (`bip32.go:61`); `deriveHardened` defers
  `wipe(sum)/wipe(data)/wipe(kpar)` (`:82-86`); `combine` defers `ilNum.Zero()`
  (`:102`); `(*extKey).zero` wipes scalar + chain code (`:121-124`);
  `deriveHardenedPath` zeroes each intermediate including on the error-unwind path
  (`path.go:44-54`); `deriveXi`/`deriveNode`/`DeriveSeed` defer `wipe` on
  seed/entropy/k (`derive.go:83,121,123,136,141`). `bytes()` returns an
  independent array copy, so `deriveNode`'s `defer leaf.zero()` does not clobber
  the returned slice before `deriveXi` wipes it. No xpub/xprv, marshaler, or
  `String()` on the extended key. Only HMAC-SHA512 glue is in-house; scalar math
  is delegated to decred `secp256k1.ModNScalar`.
- Adapters: both handle only public material (public key, digest, signature) and
  take xi / a built key as the caller's to protect; no secret in any error.

`signature`/`wallet` secret-scanner tests (`TestErrorsNoSecretLeak`,
redaction/String tests) remain present and green.

---

## Verification run

All commands run from the stated module directory. `rtk bypass` used where
condensed output would hide coverage %/govulncheck counts.

| # | Command | Dir | Result |
|---|---------|-----|--------|
| 1 | `go build ./... && go vet ./...` | root | **PASS** (exit 0, no output) |
| 2 | `go test ./... -cover` | root | **PASS** — derivation 100%, pqhdv010 94.9%, mnemonic 93.1%, signature 93.8%, wallet 91.4%; examples 0.0% (excluded) |
| 3 | `bash scripts/gates.sh 90.0` | root | **GATE PASS** — gofmt, vet, golangci-lint 0 issues, gocyclo ≤6, gocognit ≤8, test, race, coverage ≥90%, govulncheck all PASS |
| 4 | `govulncheck ./...` | root | **PASS** — "No vulnerabilities found" (0 called, 0 required) |
| 5 | `go test -tags=e2e ./e2e/` | root | **PASS** — e2e green |
| 6 | `go build/vet; go test ./... -race -cover` | adapters/cosmos | **PASS** — coverage 93.5% |
| 7 | `govulncheck ./...` | adapters/cosmos | **PASS** — 0 called, **3** uncalled (cometbft/cosmos-sdk), matches COMPATIBILITY |
| 8 | `go build/vet; go test ./... -race -cover` | adapters/ethereum | **PASS** — coverage 96.7% |
| 9 | `govulncheck ./...` | adapters/ethereum | **PASS** — 0 |
| 10 | `git log --oneline -20` | root | confirmed #4 (`9abd534`,`9c417e2`), #5 (`40555be`,`0350373`,`c6bbfc5`,`56f788a`), #6 (`da135f2`) merged at HEAD `4f7a4ba` |
| 11 | grep OIDs `3.4.3.17/.18/.19`, `xiLen`/`PrivateKeySize`, `registry-*.json`, `only ML-DSA-65`/`MVP supports`, `TODO/FIXME`, `201'` path | all | evidence for prior-item resolution (CODE-1/2/3 fixed) and CODE-1…CODE-4 drift; no TODO/FIXME in library code |

Toolchain: `go1.27.4 darwin/arm64`, `golangci-lint` v2, `gocyclo`, `gocognit`,
`govulncheck`.
