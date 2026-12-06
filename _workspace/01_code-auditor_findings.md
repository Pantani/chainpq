# code-auditor findings — chainpq next-steps

Scope: root module (`.`), `adapters/cosmos`, `adapters/ethereum`, plus `examples/`
and `e2e/`. Branch under audit: `Pantani/harness-build-new-features-2f829a`
(cut from `main`, commit `47cf1b2`). Every deterministic check in the
**Verification run** section at the bottom was actually executed; output is
quoted there.

Headline: the codebase is in unusually good shape. All three modules build,
vet, lint (golangci-lint v2, 0 issues), pass complexity gates (cyclo ≤6,
cognit ≤8), test race-clean, and meet the ≥90% per-package coverage floor.
`govulncheck` reports **0 reachable** vulnerabilities in all three modules. The
findings below are therefore mostly hardening / coverage-locking candidates, not
live bugs. Secret-handling claims hold up under reading and are backed by tests.

---

### [CODE-1] btcd supply-chain surface vs the unmerged trim branch
- **Kind:** supply-chain
- **Severity:** medium
- **Location:** `go.mod:6-18`, `go.sum` (btcd entries); `experimental/pqhdv010/derive.go:41-42`, `path.go:6`; crossing boundary: root code ↔ `docs/DEPENDENCIES.md:23-34,75-80` / `docs/ROADMAP.md:52` / `README.md:28` ↔ branch `Pantani/dependency-trim-btcd-d3a91e`
- **Finding:** On this branch btcd **is** a real, current dependency and the prose
  describes it accurately — the "btcd removed on an unmerged branch" drift
  hypothesis is **not** true here; nothing is stale. The real signal is
  supply-chain weight: `govulncheck ./...` on root reports "0 vulnerabilities in
  called code" but **26 vulnerabilities in required (uncalled) modules**, all
  from the btcd BIP-32 transitive graph (cosmos adapter carries 3 more; ethereum
  0). Those counts match `docs/DEPENDENCIES.md`/`CHANGELOG.md:60-62` exactly, so
  the docs are correct. An unmerged branch `Pantani/dependency-trim-btcd-d3a91e`
  (single commit `49ab095`, "deps: remove btcd BIP-32 dependency (govulncheck
  26 -> 0)") already does the removal: it drops btcd from `go.mod` (leaving only
  `decred/dcrd/dcrec/secp256k1/v4` + `golang.org/x/text`), adds a new
  **hand-rolled 135-line** `experimental/pqhdv010/bip32.go` (BIP-32 CKD via
  `crypto/hmac` + a white-box `combine()` over decred secp256k1), and updates
  README/DEPENDENCIES/ROADMAP/DERIVATION/CHANGELOG in lockstep.
- **Tradeoff the synthesizer must weigh:** merging the trim takes root
  advisories 26→0 and shrinks the dependency tree sharply, **but** it replaces a
  "reviewed BIP-32 library" (the repeated promise in `derive.go:17-18`,
  `docs/DERIVATION.md:68-69`, README) with the project's own BIP-32
  key-combination code. Curve math stays delegated to decred secp256k1, so "no
  hand-rolled *curve* math" survives, but BIP-32 CKD/serialization becomes
  in-house crypto in a crypto library. This is a judgment call, not a free win.
- **Proposed fix/step:** Adopt the trim as a next-steps item **only after**
  (a) re-running all three modules' gates on that branch to confirm the pinned
  PQHD vector parity (`TestVectorXi`, 9/9) still holds byte-for-byte, and
  (b) giving `bip32.go` focused review + fuzzing. If parity holds and review is
  clean, merge it (and the lockstep doc edits). If not, keep btcd and instead
  pursue `govulncheck`-suppression documentation only. Pointer for spec-tracker:
  confirm the trim's hand-rolled BIP-32 still produces the registry-pinned xi.
- **Effort:** M (branch exists; cost is verification + review, not writing)

### [CODE-2] Registry pin (OID, security category, index, output_bytes) asserted nowhere in Go
- **Kind:** coverage/test (also drift-risk)
- **Severity:** medium
- **Location:** crossing boundary: `docs/COMPATIBILITY.md:35-36` & `docs/DERIVATION.md:30-36` & `testdata/pqhd-v0.1.0/registry-201.json` ↔ `derivation/scheme.go:13-16` (code)
- **Finding:** COMPATIBILITY/DERIVATION state the ML-DSA-65 pin as "registry-pinned":
  OID `2.16.840.1.101.3.4.3.18`, security category 3, PQHD index 201, registry
  `output_bytes` 32. Those values live only in prose and in the pinned
  `testdata/pqhd-v0.1.0/registry-201.json`; **no Go test asserts them.**
  `grep` for `2.16.840` / `security_category` / `output_bytes` across `*.go`
  returns nothing. `derivation/scheme.go` hardcodes `MLDSA65 Scheme = 201` and
  mentions "security category 3" only in a comment. The byte-size constants
  (xi 32, pubkey 1952, sig 3309) and `public_key_sha256` oracle **are** well
  asserted (`signature/mldsa65_test.go:22-23,137`, `wallet/wallet_test.go:126`,
  `e2e/e2e_test.go:41-42,256`), but the registry-pin metadata is unguarded, so a
  silent re-pin of `registry-201.json` (changed index/oid/category) would pass CI.
- **Proposed fix/step:** Add a small pin-regression test in `derivation` (or
  `pqhdv010`) that reads `testdata/pqhd-v0.1.0/registry-201.json` and asserts
  `index==201`, `status=="active"`, `output_bytes==32`, `inputs.xi.bytes==32`,
  `oid=="2.16.840.1.101.3.4.3.18"`, `security_category==3`, and that
  `derivation.MLDSA65==201`. Locks the "STOP and re-pin" rule
  (`docs/DERIVATION.md:36-38`) into an executable gate.
- **Effort:** S

### [CODE-3] Derivation fuzzer has no persisted corpus, unlike the other two
- **Kind:** coverage/test (also minor drift)
- **Severity:** low
- **Location:** `experimental/pqhdv010/fuzz_test.go:13` (`FuzzDeriveMLDSA65Seed`); crossing boundary: `CHANGELOG.md:41-43` claim "extended fuzzing with persisted corpus"
- **Finding:** `mnemonic/testdata/fuzz/FuzzValidate/` (5 seed files) and
  `signature/testdata/fuzz/FuzzVerifyMLDSA65/` (1 file) carry persisted corpora,
  but `experimental/pqhdv010/` has **no** `testdata/fuzz/` directory — the most
  security-sensitive fuzzer (the full derivation path) relies only on inline
  `f.Add` seeds. The CHANGELOG's "persisted corpus" wording is thus only
  partially true. Not a correctness bug; a regression-durability gap.
- **Proposed fix/step:** Run `go test -run=xxx -fuzz=FuzzDeriveMLDSA65Seed -fuzztime=…`
  in `experimental/pqhdv010`, commit the generated `testdata/fuzz/FuzzDeriveMLDSA65Seed/`
  corpus (seed an interesting-input or two by hand). Keeps all three fuzzers
  symmetric and makes the CHANGELOG claim literally true.
- **Effort:** S

### [CODE-4] Unused `public_key_sha256` field in the PQHD vector test
- **Kind:** nit
- **Severity:** low
- **Location:** `experimental/pqhdv010/vectors_test.go:38` (`PublicKeySHA256` decoded, never read; `TestVectorXi` asserts xi only)
- **Finding:** The PQHD vector test decodes `public_key_sha256` into the struct
  but never asserts it — it checks xi byte-for-byte and stops. The xi→keygen→
  pubkey oracle *is* covered end-to-end in `signature`, `wallet`, and `e2e`
  (CODE-2 refs), so this is not a coverage hole, just a dangling field. Either
  (a) chain the assertion here for locality (derive xi → `signature.NewMLDSA65FromSeed`
  → `sha256(PublicKey())` == field) so the derivation package's own test closes
  the loop, or (b) drop the field. Option (a) is the stronger regression guard.
- **Proposed fix/step:** Prefer (a): add the pubkey-hash assertion inside
  `TestVectorXi` (or a sibling) so pqhdv010 self-verifies the full oracle.
- **Effort:** S

### [CODE-5] Two library packages sit one branch above the coverage floor
- **Kind:** coverage/test (gate-strain note)
- **Severity:** low
- **Location:** `wallet` 90.3%, `signature` 91.4%; uncoverable branch `signature/signer.go:39-41` (`newPublicKey` → `ErrMLDSAUnavailable`) and `backendProbe` (`signature/mldsa65.go:58-61`)
- **Finding:** The ≥90% gate passes, but `wallet` (90.3%) and `signature`
  (91.4%) have almost no headroom. The `ErrMLDSAUnavailable` path cannot be
  exercised while the stdlib `crypto/mldsa` backend is present (it only fires
  under a FIPS 140-3 build that disables the backend), so those statements are
  structurally uncoverable in CI. Any future statement added to `wallet` without
  a matching test risks dipping it below 90% and failing the gate. Flagging so
  the synthesizer accounts for it when sizing any wallet-package change.
- **Proposed fix/step:** Optional: inject the backend probe behind a test seam
  (or a build-tagged stub) so the unavailable path can be covered, which also
  lifts both packages off the floor. Otherwise, treat any wallet/signature edit
  as requiring a paired test.
- **Effort:** M (if the seam is added) / S (awareness only)

### [CODE-6] `wallet` offers Sign but no Verify
- **Kind:** tech-debt (API ergonomics)
- **Severity:** low
- **Location:** `wallet/wallet.go` (methods: `PublicKey`, `Sign`, `Fingerprint`, `Destroy`, `String`; no `Verify`)
- **Finding:** The high-level handle signs but a caller verifying must reach into
  the `signature` package: `signature.VerifyMLDSA65(w.PublicKey(), msg, sig, nil)`
  (as the README example does, `README.md:80`). Minor asymmetry; not a defect.
  A thin `(*Wallet) Verify(msg, sig []byte, opts *signature.Options) error`
  (delegating to `signature.VerifyMLDSA65` with `w.PublicKey()`) would round out
  the API and is trivially testable. Weigh against CODE-5: adding it to `wallet`
  needs a paired test to protect the 90.3% floor.
- **Proposed fix/step:** Add `Wallet.Verify` delegating to `signature.VerifyMLDSA65`;
  add a round-trip + destroyed-wallet test.
- **Effort:** S

---

## Secret-handling review (top priority) — no leak found

Verified by reading every `String()`/`Format`/error path and by the existing
tests; no mnemonic, passphrase, seed, `xi`, or private key reaches a log, error
string, `String()`, `%v`/`%#v` formatter, or serialization:

- `signature.MLDSA65Key`: private key in unexported `sk`; `String()` returns
  `"chainpq.MLDSA65Key(<redacted>)"`; `Format` routes **every** value verb
  through `String()` so `%#v`/`%d` cannot reflect out the key
  (`signature/signer.go:88-98`). No marshaler.
- `wallet.Wallet`: holds only `key`, retained `xi` (solely so `Destroy` can wipe),
  and non-secret `params`; deliberately does **not** retain mnemonic/passphrase
  (`wallet/wallet.go:15-21,47-51`). `String()` exposes only the public
  fingerprint; `Format` covers all value verbs (`wallet/wallet.go:131-141`).
  `Destroy` wipes `xi` and drops refs (`:151-155`), best-effort as documented.
- `mnemonic`: entropy and intermediate buffers wiped (`mnemonic.go:58,155,220`);
  errors never name the bad word or carry the phrase (`:112-122,128-136`).
- `pqhdv010`: seed/`k`/entropy wiped via `defer wipe(...)` and extended keys
  zeroed with `(*ExtendedKey).Zero`/`priv.Zero` (`derive.go:75,105,107,120,125,130`);
  xpub/xprv never serialized (`derive.go:30-32,114-115`).
- Error wrapping is coarse sentinels only (`errors.go`), never secret context.
- Tests actively enforce this: `experimental/pqhdv010/secret_test.go`
  (`TestErrorsNoSecretLeak`, `TestSchemeStringNoSecret`) scans every error and
  stringified value for the pinned seed/entropy/xi/mnemonic substrings and
  `xpub`/`xprv`. `mnemonic/secret_internal_test.go` and
  `signature`/`wallet` redaction tests exist as well.

Caveat (already documented, not a finding): wiping is best-effort — Go's GC may
copy backing arrays, and the `crypto/mldsa` key exposes no wipe API — stated in
`wallet.go:143-154`, `mnemonic.go:11-17`, README Limits, SECURITY.md.

## Adapter-vs-core review — clean

Both adapters use only the exported core API. `adapters/cosmos` uses
`signature.MLDSA65Key.PublicKey` and `signature.VerifyMLDSA65`; copies pubkey
bytes so returned keys don't alias (`cosmos.go:76-78,101-103`); documents
derivation-parity = NO (`cosmos.go:16-20`) matching `docs/COMPATIBILITY.md:93-99`.
`adapters/ethereum` uses `signature.MLDSA65Key.Sign` / `signature.VerifyMLDSA65`
and keeps keccak256 out of core via a separate module (`ethereum.go:3-4,50-60`);
every caveat (EOA can't verify ML-DSA, no on-chain verification, calldata-only
gas, ERC-8499 ≠ PQHD) is stated in code and matches
`docs/COMPATIBILITY.md:119-206`. Both pin size constants (1952/3309/32) locally
and the cosmos test asserts cross-engine key-gen + both-direction verify parity.

## Doc-accuracy spot check — no drift on this branch

- btcd prose (README:28, DEPENDENCIES:23-34, ROADMAP:52, CHANGELOG:60-62):
  **accurate** for this branch (btcd present; counts 26/3/0 match govulncheck).
- ML-DSA-65 size constants in COMPATIBILITY/DERIVATION: asserted in tests ✅.
- Go 1.27 / `crypto/mldsa` stdlib claim (COMPATIBILITY:14, README:23): confirmed
  — root/adapters build and test on go1.27.4 ✅.
- Only metadata gap is the registry pin (CODE-2) and the partial "persisted
  corpus" wording (CODE-3).

---

## Verification run

All commands run from the stated module directory (root commands do not cover
the adapter submodules). `rtk bypass` used where condensed output would hide
needed detail (coverage %, govulncheck counts). Date 2026-12-06.

| # | Command | Dir | Result |
|---|---------|-----|--------|
| 1 | `go version` | — | **PASS** — `go1.27.4 darwin/arm64` |
| 2 | `go build ./...` | root | **PASS** (exit 0) |
| 3 | `go vet ./...` | root | **PASS** (no output) |
| 4 | `go test ./... -race -cover` | root | **PASS** — 254 tests, 8 packages |
| 5 | `go test ./... -cover` | root | **PASS** — derivation 100%, pqhdv010 91.5%, mnemonic 93.1%, signature 91.4%, wallet 90.3%; examples 0.0% (excluded by design) |
| 6 | `govulncheck ./...` | root | **PASS (0 called)** — "0 vulnerabilities in called code; **26** in required-but-uncalled modules" (btcd graph) |
| 7 | `go build ./... && go vet ./... && go test ./... -race -cover` | adapters/cosmos | **PASS** — coverage 93.5% |
| 8 | `govulncheck ./...` | adapters/cosmos | **PASS (0 called)** — **3** uncalled (cometbft/cosmos-sdk), matches COMPATIBILITY:106-117 |
| 9 | `go build ./... && go vet ./... && go test ./... -race -cover` | adapters/ethereum | **PASS** — coverage 96.7% |
| 10 | `govulncheck ./...` | adapters/ethereum | **PASS** — "No vulnerabilities found" (0) |
| 11 | `bash scripts/gates.sh 90.0` | root | **GATE PASS** — gofmt PASS, vet PASS, golangci-lint 0 issues, gocyclo ≤6 PASS, gocognit ≤8 PASS, test PASS, race PASS, coverage ≥90% PASS, govulncheck 0-called |
| 12 | `bash ../../scripts/gates.sh 90.0` | adapters/cosmos | **GATE PASS** — golangci-lint 0 issues, cyclo/cognit PASS, coverage ≥90% PASS |
| 13 | `bash ../../scripts/gates.sh 90.0` | adapters/ethereum | **GATE PASS** — golangci-lint 0 issues, cyclo/cognit PASS, coverage ≥90% PASS |
| 14 | `git log --oneline -15`, `git branch -a`, `git show --stat …/dependency-trim-btcd-d3a91e` | root | inspected — trim branch `49ab095` removes btcd (26→0), adds hand-rolled `bip32.go`, updates all docs (see CODE-1) |
| 15 | `grep` for `1952`/`3309`/`2.16.840`/`security_category`/`public_key_sha256`/`Fuzz`/`f.Add`/`btcd` across `*.go` + testdata | all | evidence for CODE-1/2/3/4 and the doc-accuracy check |

Toolchain present and used: `golangci-lint` (homebrew v2), `gocyclo`,
`gocognit`, `govulncheck` v1.9.0 (DB updated 2026-12-04). Note: local
`golangci-lint` is homebrew-current; CI pins v2.15.0 (`.github/workflows/ci.yml:22`)
— results matched (0 issues) but a version skew is possible in principle.

Not run (by design): `-tags=e2e` wallet-lifecycle tests are excluded from the
default `./...` / gate runs and are exercised in a dedicated CI step
(`.github/workflows/ci.yml:58-59`); `go test ./e2e/` without the tag is a no-op
package here.
