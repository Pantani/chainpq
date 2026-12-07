# code-auditor findings — chainpq next-steps

Scope: all 10 modules — root (`.`) + `adapters/{aptos,bitcoin,cosmos,cosmos-next,
ethereum,near,solana,substrate,sui}` — plus `examples/` and `e2e/`. Branch under
audit: `Pantani/compat-native-pq-drift`, HEAD `be3deb7` (after PRs #18–#25 and the
branch's COMPATIBILITY native-PQ corrections). Date 2026-12-07,
`go1.27.4 darwin/arm64`. Every command in the **Verification run** was actually
executed; output is quoted there.

**This cycle's job:** find what is NOW open after #19 (substrate scheme guard),
#21 (DEPENDENCIES → 10 modules), #22 (Cosmos ML-DSA-65 threshold multisig,
`adapters/cosmos/multisig.go`), #24 (clean-code fixes → `internal/wipe`, examples),
#20 (FIPS framing + wipe barriers), and the branch's COMPATIBILITY repair. The
freshest surface — `multisig.go` and `internal/wipe` — was audited specifically.
Headline: **all 10 modules are green** (build/vet/lint/gocyclo/gocognit/race/
coverage/govulncheck) and **no secret-leak or correctness bug was found.**

## Headline health (so the synthesizer can size the gate)

- All 10 modules build, vet, and test race-clean. Root: 343 tests + 17 e2e.
  Coverage per package all ≥90%: `internal/wipe` 100%, derivation 100%, signature
  100%, wallet 100%, pqhdv010 94.8%, mnemonic 92.9% (lowest); adapters 94.6–97.7%.
- Root `gocyclo -over 6` / `gocognit -over 8` clean (lib code); `golangci-lint` 0
  issues in every one of the 10 modules; `govulncheck` 0 **called** everywhere.
  cosmos & cosmos-next carry the same 3 uncalled transitive advisories, documented
  in COMPATIBILITY.md and DEPENDENCIES.md.
- No `TODO`/`FIXME`/`HACK` in library code. No key marshaler anywhere.

## Prior-cycle findings — re-verified on disk

| Prior | Status now | Evidence |
|-------|-----------|----------|
| CODE-1 — no adapter fuzz target | **STILL OPEN** (now also covers `multisig.go`) | `grep -rl "func Fuzz" adapters/` → none; core still has fuzz |
| CODE-2 — side-channel posture undocumented | **FIXED** | `docs/SECURITY.md:66-91` "Side-channel posture" section now exists |
| CODE-3 — wipe lacks DSE barrier | **FIXED** | `internal/wipe/wipe.go`: `//go:noinline` + `runtime.KeepAlive(b)`; documented `SECURITY.md:93-103` |
| CODE-8 — COMPATIBILITY scrambled | **FIXED** | one clean `##` header per chain (11 headers), no duplicated warning block |
| CODE-9 — cosmos discarded type-assert | **FIXED** | `cosmos.go:216` `cosmosPubKeyOf` checks `ok`, returns `ErrUnexpectedPubKeyType` |
| (prior guard divergence) | **FIXED** | #19 propagated: all 7 prototype adapters share a byte-identical `key.Scheme() != MLDSA65` guard in `SignOperation` |
| CODE-4/5/6/7 — ML-KEM / mnemonic-parity / prototype / ERC-8499 | feature/assessment — **spec-tracker territory** | left as pointers below, not re-raised as code findings |

---

## Open findings

### [CODE-1] No fuzz target exists in any of the 9 adapters (now including the fresh multisig surface)
- **Kind:** coverage/test
- **Severity:** medium
- **Location:** `adapters/*/` — `grep -rl "func Fuzz" adapters/` returns nothing. Contrast the core: `experimental/pqhdv010/fuzz_test.go`, `bip32_fuzz_test.go`, `signature/*_test.go:FuzzVerifyMLDSA65`, `mnemonic/mnemonic_test.go:FuzzValidate`.
- **Finding:** Every adapter exposes a byte-consuming `VerifyOperation(pubKey, op, sig)` (length-guarded then `signature.VerifyMLDSA65`) and a `Digest`. The newly-merged `adapters/cosmos/multisig.go` adds *more* attacker-shaped byte surface — `NewMultisigPubKey`/`convertMembers` (member pubkeys, `[][]byte`), `AssembleMultisig`/`addMultisigPart` (per-part 1952-byte pubkey + 3309-byte signature), and `VerifyMultisig` (SDK `MultiSignatureData`). None of this is fuzzed. The project's own gate names "fuzzing with persisted corpus" as a quality bar and the core honors it; the adapters do not. Malformed-length / boundary / duplicate-member inputs are exactly the class a pre-audit hardening pass should fuzz.
- **Proposed fix/step:** Add `FuzzVerifyOperation` (+ `FuzzDigest` where a decoder exists) per prototype adapter, seeded from existing golden vectors with a persisted `testdata/fuzz/` corpus. For cosmos add `FuzzAssembleMultisig`/`FuzzNewMultisigPubKey` over random member-set/threshold/part shapes (asserting no panic and that the SDK constructor is never reached with invalid args). Start with cosmos (multisig + `VerifyWithCosmos`/`AccountAddress` length paths).
- **Effort:** M

### [CODE-2] COMPATIBILITY.md Cosmos section omits the merged multisig surface and its distinct address scheme
- **Kind:** drift (code ↔ docs) — crossing boundary: `adapters/cosmos/multisig.go` ↔ `docs/COMPATIBILITY.md` / `docs/DEPENDENCIES.md`
- **Severity:** medium
- **Location:** `docs/COMPATIBILITY.md:93-198` ("## Cosmos SDK v0.55") documents only single-key keygen/cross-verify parity and the single-key address `SHA256(pub)[:20]`. It never mentions `multisig.go`. Meanwhile `CHANGELOG.md:119-142` and `docs/ROADMAP.md:106-114` *do* describe the multisig wiring, and the capability is tested (`adapters/cosmos/multisig_test.go`: `TestMultisigThresholdMatrix`, `TestMultisigAddress`, `TestAssembleMultisigRejects`, …).
- **Finding:** COMPATIBILITY.md is the document the README cites as "what has actually been tested." It is now stale on two tested facts: (1) the k-of-n threshold multisig surface (`NewMultisigPubKey`/`MultisigAccountAddress`/`MultisigBech32Address`/`AssembleMultisig`/`VerifyMultisig`/`VerifyMultisigParts`), and (2) the multisig address is a **different scheme** from the single-key one — `multisig.go:28-32,145-153` derives it as `LegacyAminoPubKey.Address()` = `AddressHash` (`RIPEMD160(SHA256(...))`, the secp256k1-style scheme), explicitly **not** the single-key `SHA256(pub)[:20]` the same doc documents. A reader verifying cosmos caveats against COMPATIBILITY.md learns nothing of the multisig path or that its address scheme differs. Secondary: `docs/DEPENDENCIES.md:52` Notes column enumerates the cosmos-sdk subpackages the adapter uses (`crypto/keys/mldsa65`, address derivation, cross-verify) but omits the new `crypto/keys/multisig`, `crypto/types/multisig`, and `types/tx/signing` imports now pulled in by `multisig.go` (same already-listed module, so no new supply-chain surface — a description gap only).
- **Proposed fix/step:** Add a "Threshold multisig (TESTED, derivation parity only)" subsection to the Cosmos section of COMPATIBILITY.md: name the six functions, state the `RIPEMD160(SHA256(...))` multisig-address scheme and that it is order- and member-set-dependent, note "no FIPS 204 signature aggregation → k-of-n collection of independent 3309-byte signatures," and reuse the golden from `multisig_test.go`. Extend `DEPENDENCIES.md:52` Notes to mention the multisig subpackages.
- **Effort:** S

### [CODE-3] Untested defensive-integrity error paths (wordlist hash/count, crypto/rand) — seam opportunity mirroring wallet's existing pattern
- **Kind:** coverage/test
- **Severity:** low
- **Location:** `mnemonic/wordlist.go:38` `init` (50%), `:46` `loadWordlist` (80%), `:64` `verifyWordlistHash` (80%); `mnemonic/mnemonic.go:53` `NewMnemonic24` (83.3%), `:76` `ToSeed` (83.3%); `experimental/pqhdv010/shake.go:27` `expandSHAKE256` (71.4%).
- **Finding:** `mnemonic` is the lowest-covered package (92.9%). The uncovered branches are the security-relevant integrity guards: `verifyWordlistHash` rejecting a tampered embedded BIP-39 wordlist and `loadWordlist` rejecting a wrong word count — exactly the fail-fast the package doc promises — plus the `crypto/rand` read-error path in `NewMnemonic24`. These are unreachable without a seam, the same situation the prior cycle solved for `wallet` (the `newMnemonic24`/`newSignatureKey` function-var seams at `wallet/wallet.go:48-51`). The package still passes the ≥90% gate, so this is low priority, but it leaves the tamper-detection code itself unexercised.
- **Proposed fix/step:** Introduce a test-only seam over the embedded `englishWordlistRaw` (or factor `loadWordlist` to take the raw string) so a corrupted-wordlist and wrong-count case can be asserted; add a `crypto/rand` reader seam for `NewMnemonic24` as `wallet` already does. Pins the integrity guard to a test instead of trusting it by inspection.
- **Effort:** S

### [CODE-4] Cross-adapter estimator API is inconsistent (return type + helper presence)
- **Kind:** tech-debt (consistency) — crossing boundary: all 9 adapters
- **Severity:** nit
- **Location:** byte-count estimators return `int` — `aptos.go:212 EstimateTxnBytes`, `bitcoin.go:250 EstimateWitnessBytes`, `near.go:237 EstimateActionBytes`, `solana.go:201 EstimateInstructionBytes`, `sui.go:219 EstimateTxnBytes` — **except** `substrate.go:228 EstimateExtrinsicBytes` which returns `uint64` for a byte count. `ethereum.go:188 EstimateCalldataGas` returns `uint64`, which is correct (gas, not bytes). The `Fits…` companion exists only for aptos (`FitsInMaxTxnSize`), sui (`FitsInMaxTxnSize`), and solana (`FitsInSingleTransaction`); bitcoin/near/substrate/ethereum have none.
- **Finding:** Substrate's `uint64` return for a byte estimate is gratuitously different from the other five byte-estimators' `int`; a byte count cannot overflow `int` here, so there is no justification for the wider type and it forces callers to branch on adapter. The `Fits…` asymmetry is defensible per-chain (only some chains have a hard single-tx size cap worth a boolean helper), but is worth a deliberate note so it reads as intentional rather than an omission. Neither is a correctness bug.
- **Proposed fix/step:** Normalize the byte-count estimators to `int` (change `substrate.EstimateExtrinsicBytes` to `int`), keeping `ethereum.EstimateCalldataGas` as `uint64` since it returns gas. Optionally document in each adapter doc why a `Fits…` helper is or isn't provided. Low priority; batch with the next adapter touch.
- **Effort:** S

### [CODE-5] Multisig assembly mislabels an unexpected SDK error as `ErrUnknownMember` on a path it has already proven is a member
- **Kind:** tech-debt (robustness nit) — `adapters/cosmos/multisig.go`
- **Severity:** nit
- **Location:** `adapters/cosmos/multisig.go:214-229` (`addMultisigPart`): after `memberIndex(pk, keys)` has returned a valid index (membership proven) and `seen[idx]` is false, it calls `multisigtypes.AddSignatureFromPubKey(...)` and, on any error, wraps it as `ErrUnknownMember` (`:228`).
- **Finding:** The code's own comment at `:226-227` acknowledges membership is already proven, so by construction this is *not* the unknown-member case; yet the catch-all wraps the unexpected SDK error under the `ErrUnknownMember` sentinel. If the SDK ever returned an error here for a different reason (API drift, internal bit-array inconsistency), `errors.Is(err, ErrUnknownMember)` would mislead a caller diagnosing it. The surrounding code is otherwise meticulous about sentinel precision. This is defensive, currently-unreachable, and not a leak (the error carries no secret), hence nit severity.
- **Proposed fix/step:** Introduce a distinct `ErrMultisigAssembly` (or reuse `ErrMultisigVerification`-style wording) for this genuinely-unexpected fallback instead of `ErrUnknownMember`, so the sentinel keeps its meaning. One-line change plus the sentinel declaration.
- **Effort:** S

---

## Secret-handling review (top priority) — no leak found

Re-verified across all 10 modules at HEAD `be3deb7`, including the fresh surface:
- `signature.Key` / `wallet.Wallet`: secret material in unexported fields only;
  `String()`/`Format` redact every value verb (`signer.go:125-134`,
  `wallet.go:166-176`). No marshaler anywhere (`grep MarshalJSON|MarshalText|
  MarshalBinary|GobEncode|json:"` over non-test `.go` → none). `NewFromSeed` error
  carries scheme + required length, never the seed (`signer.go:83`).
- `internal/wipe/wipe.go`: the single zeroing helper; no secret ever logged or
  formatted; `//go:noinline` + `runtime.KeepAlive(b)` barrier present (hardening
  from #20/#24). Wired everywhere a secret buffer dies (`wallet.go:100,187`,
  `pqhdv010/derive.go:84,122,124`).
- `adapters/cosmos/multisig.go` (new): handles only public keys, signatures, and
  caller `msg` — no secret material enters it. Signature bytes are copied
  (`:222-223`), pubkeys copied via `ToCosmosPubKey`. The only `%v` on an error
  (`:228`) wraps the SDK's own (public) error text. No leak.
- The seed-touching errors in cosmos/cosmos-next/pqhdv010/mnemonic all wrap an
  SDK/stdlib length or `%w` error, never the seed bytes. Confirmed by the
  error/format-string grep in the Verification run.

The wipe limits (GC may have copied the backing array; immutable `string`
phrase/passphrase cannot be wiped) are documented caveats (`SECURITY.md:93-103`),
not leaks.

## Pointers for the synthesizer / spec-tracker (not code findings)

- **ML-KEM capability** (prior CODE-4): `crypto/mlkem` is in the 1.27.4 stdlib;
  adding a `kem/` package parallel to `signature/` is implementable in-repo but is
  a **scope decision** (chainpq is currently signatures-only). Feature, not a fix.
- **Cosmos mnemonic-level parity** (prior CODE-5): depends on what cosmos-sdk
  PR #26872 ultimately derives — a spec-tracker question, external-dep.
- **Native on-chain interop for the 8 prototype adapters** and **ERC-8499 vs PQHD**
  remain definitional / not liftable in-repo; only the fuzz hardening (CODE-1) and
  doc realism are in-repo levers.

---

## Verification run

All commands run from the stated module directory on `go1.27.4 darwin/arm64`.
`rtk bypass` used where condensed output would hide coverage %/govulncheck counts.

| # | Command | Dir | Result |
|---|---------|-----|--------|
| 1 | `go build ./... && go vet ./...` | root | **PASS** (BUILD_OK / VET_OK) |
| 2 | `go test ./... -race -cover` | root | **PASS** — 343 tests, 9 packages |
| 3 | `go test ./... -cover` (per-pkg %) | root | **PASS** — wipe 100%, derivation 100%, signature 100%, wallet 100%, pqhdv010 94.8%, mnemonic 92.9%; examples 0% (excluded) |
| 4 | `gocyclo -over 6 .` / `gocognit -over 8 .` (lib, non-test) | root | **PASS** — none |
| 5 | `golangci-lint run ./...` | root | **PASS** — No issues found |
| 6 | `govulncheck ./...` | root | **PASS** — No vulnerabilities found |
| 7 | `go test -tags=e2e ./e2e/...` | root | **PASS** — 17 tests |
| 8 | build + vet + `go test -race -cover` | each of 9 adapters | **PASS** — aptos 97.2, bitcoin 97.4, cosmos 94.6, cosmos-next 95.8, ethereum 96.9, near 96.4, solana 96.6, substrate 97.7, sui 96.9 |
| 9 | `golangci-lint run ./...` | each of 9 adapters | **PASS** — 0 issues each |
| 10 | `gocyclo -over 6` / `gocognit -over 8` (non-test) | each of 9 adapters | **PASS** — none each |
| 11 | `govulncheck ./...` | each of 9 adapters | **PASS** — 0 called everywhere; cosmos & cosmos-next report 3 uncalled transitive advisories (matches COMPATIBILITY/DEPENDENCIES) |
| 12 | `grep -rl "func Fuzz" adapters/` | adapters | **none** — basis for CODE-1 |
| 13 | SignOperation body diff across 7 prototype adapters | adapters | byte-identical `Scheme()!=MLDSA65` guard — prior guard divergence resolved (#19) |
| 14 | `grep -nE "^## " docs/COMPATIBILITY.md` + head | docs | 11 clean headers, no dup warning — prior CODE-8 resolved; Cosmos section has no multisig subsection — basis for CODE-2 |
| 15 | `grep -ni multisig` CHANGELOG/ROADMAP/COMPATIBILITY/DEPENDENCIES/README | repo | CHANGELOG:119-142 present, ROADMAP:106-114 present, COMPATIBILITY cosmos section absent, DEPENDENCIES multisig subpackages absent, README absent — basis for CODE-2 |
| 16 | secret-leak grep (Marshal/json/gob; Errorf/Sprintf w/ seed·xi·mnemonic·private) | all 10 modules | only scheme/length labels and `%w`-wrapped SDK length errors; no key marshaler; no secret bytes — no leak |
| 17 | `grep String/Format/noinline/KeepAlive` signature/signer.go, internal/wipe | root | redaction intact; wipe barrier present |
| 18 | `grep -nE SECURITY side-channel/wipe` docs/SECURITY.md | docs | §"Side-channel posture" :66-91 and wipe caveat :93-103 present — prior CODE-2/CODE-3 docs resolved |
| 19 | `go tool cover -func` | mnemonic, pqhdv010 | uncovered = wordlist-hash/count + crypto/rand + SHAKE error paths — basis for CODE-3 |
| 20 | `grep TODO/FIXME/HACK` (non-test) + `go build ./examples/...` | root | none; EXAMPLES_OK |
| 21 | `git log --oneline -14` | root | HEAD `be3deb7`; #18–#25 + branch COMPATIBILITY corrections confirmed present |

Toolchain: `go1.27.4 darwin/arm64`; `golangci-lint` (homebrew), `gocyclo`,
`gocognit`, `govulncheck` all present and used.
