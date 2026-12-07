# code-auditor findings — chainpq next-steps (LIMITS-LIFTING lens)

Scope: all 10 modules — root (`.`) + `adapters/{aptos,bitcoin,cosmos,cosmos-next,
ethereum,near,solana,substrate,sui}` — plus `examples/` and `e2e/`. Branch under
audit: `Pantani/chainpq-remove-limits-a228a4`, HEAD `7cd448d` (after PRs #14–#18).
Date 2026-12-07, `go1.27.4 darwin/arm64`. Every command in the **Verification
run** section was actually executed; output is quoted there.

**This cycle's lens:** the README "Limits" section (`README.md:104–131`) lists five
limits. The maintainer wants, for each, the concrete internal code/test/hardening
work needed to make the limit no longer true — or an honest verdict that it is
fundamental. Every finding is tagged **[LIFT: in-repo | external-dep | not-liftable]**
and mapped to a README limit. The routine build/vet/lint/race/coverage/govulncheck
pass is in the Verification run; the headline is that **all 10 modules are green**
and no secret-leak or correctness bug was found.

## Headline health (so the synthesizer can size the gate)

- All 10 modules build, vet, and test race-clean. Coverage: derivation 100%,
  signature 100%, wallet 100%, pqhdv010 94.9%, mnemonic 93.1%; adapters 93.6–97.6%.
- Root `gocyclo ≤6`, `gocognit ≤8`, `golangci-lint` all clean; `govulncheck` 0
  called in every module (cosmos/cosmos-next carry the same 3 uncalled transitive
  advisories documented in COMPATIBILITY).
- **Prior cycle's drift findings are all fixed:** `errors.go` no longer says "MVP
  supports only ML-DSA-65"; `doc.go` synopsis now reads "ML-DSA (ML-DSA-44/65/87)";
  ROADMAP no longer hardcodes `201'`; the prior coverage-headroom note is moot
  (signature/wallet are now 100%, via the NEXT-2 backend-probe seams). No
  TODO/FIXME in library code.

---

## Limit 1 — "Not for real funds" (draft, unaudited, not FIPS-certified)

The audit surface is the in-house crypto *glue* (it is not a crypto
implementation): `experimental/pqhdv010/bip32.go` (hardened-only BIP-32 CKDpriv),
`bip85`/`shake.go` (HMAC-SHA512 + SHAKE256 expansion), `path.go`, and the wipe
helpers. All primitive math is stdlib (`crypto/hmac`, `crypto/sha512`,
`crypto/sha3`, `crypto/mldsa`, `crypto/pbkdf2`) plus one delegated dependency for
secp256k1 scalar arithmetic (`decred/dcrd/.../secp256k1/v4.ModNScalar`). The glue
is already fuzzed with a persisted corpus and pinned to byte-for-byte vectors, and
`docs/BIP32-REVIEW.md` exists. The verdict: the surface is small and well-isolated;
the work below shrinks it further so an external audit is worth commissioning.

### [CODE-1] No fuzz target exists in any of the 9 adapters
- **Kind:** coverage/test — **[LIFT: in-repo]** — helps lift **Limit 1** (audit surface) and hardens **Limit 2** prototypes
- **Severity:** medium
- **Location:** `adapters/*/` (none match `func Fuzz`); contrast core: `experimental/pqhdv010/fuzz_test.go`, `bip32_fuzz_test.go`, `signature/mldsa65_test.go:FuzzVerifyMLDSA65`, `mnemonic/mnemonic_test.go:FuzzValidate`.
- **Finding:** `grep -rl "func Fuzz" adapters/` returns nothing. Every adapter exposes a `VerifyOperation`/`Digest`/decoder that consumes attacker-shaped bytes (1952-byte pubkeys, 3309-byte signatures, digest preimages), yet none is fuzzed. The project's own gate description names "fuzzing with persisted corpus" as a quality bar, and the core honors it; the adapters do not. Malformed-length or boundary inputs into `VerifyOperation` are the exact class a pre-audit hardening pass should fuzz.
- **Proposed fix/step:** Add a `FuzzVerifyOperation` (and a `FuzzDigest` where a decoder exists) per adapter, seeded from each adapter's existing golden vectors, with a persisted `testdata/fuzz/` corpus. Start with cosmos (`VerifyWithCosmos`/`AccountAddress` length paths) and the prototype `VerifyOperation`s.
- **Effort:** M

### [CODE-2] Constant-time / secret-independence posture of the derivation path is neither documented nor asserted
- **Kind:** security/tech-debt — **[LIFT: in-repo]** — prerequisite for **Limit 1** audit
- **Severity:** low
- **Location:** `experimental/pqhdv010/bip32.go:98-111` (`combine`: `ModNScalar.SetByteSlice`/`Add`/`IsZero`), `:72-93` (`deriveHardened`).
- **Finding:** The derivation branches on secret-derived values (`overflow`, `IsZero` in `newMaster`/`combine`) for the BIP-32 "unusable key" cases. These are the <1/2^127 cases and the branch outcome is not itself sensitive, but chainpq makes no written claim about timing/side-channel posture and has no test pinning it. An auditor will ask; answering it now (document that the delegated `ModNScalar` ops are constant-time and that the only data-dependent branches are the negligible-probability reject paths) is cheap and shrinks audit back-and-forth.
- **Proposed fix/step:** Add a short "side-channel posture" paragraph to `docs/SECURITY.md` and/or `docs/BIP32-REVIEW.md` stating the constant-time assumptions and which branches are secret-dependent and why they are safe. Optional: a comment at `combine`.
- **Effort:** S

---

## Limit 5 — "Best-effort secret wiping" (the most fundamental one)

Assessed first because it is the limit the maintainer flagged as inherent. Current
wipe implementation: identical `wipe(b []byte){ for i := range b { b[i]=0 } }` in
`wallet/wallet.go:193-197` and `experimental/pqhdv010/derive.go:147-151`, plus
`extKey.zero()` (`bip32.go:121-124`) and `ModNScalar.Zero()`/`ilNum.Zero()`. The
secret buffers that are zeroed: BIP-39 seed, BIP-32 scalars + chain codes, BIP-85
entropy, xi. **Honest verdict below.**

### [CODE-3] `wipe` has no barrier against dead-store elimination and no memory-locking; the ceiling in pure Go is real
- **Kind:** security/secret-handling — mixed liftability (see tags inline) — **Limit 5**
- **Severity:** medium
- **Location:** `wallet/wallet.go:193-197`, `experimental/pqhdv010/derive.go:147-151`, `bip32.go:115-124`.
- **Finding:** Three distinct ceilings, each with a different honest verdict:
  1. **Dead-store elimination — [LIFT: in-repo].** The zeroing loop writes bytes that are never read again. Go's current gc compiler does **not** eliminate these stores for heap-escaping slices, so today it works — but nothing in the code *guarantees* it (no `runtime.KeepAlive`, no compiler barrier, no linkname to a DSE-resistant primitive). A future compiler or inliner change could silently drop the stores. This is cheaply hardenable without new deps.
  2. **GC copies / stack temporaries — [LIFT: not-liftable in pure Go].** `ModNScalar.Bytes()` returns a value `[32]byte` copied onto the stack (`bip32.go:79 kpar`, `:115-118 bytes()`); the BIP-39 seed and intermediate sums may be relocated by a moving/copying collector before `wipe` runs. chainpq cannot reach those copies. This is the inherent limit the README states, and it is correctly documented in `docs/SECURITY.md:61-68` and the `wallet.Destroy` godoc.
  3. **Pages swapped / core-dumped — [LIFT: external-dep].** Pure Go cannot `mlock`/`madvise(MADV_DONTDUMP)` without `golang.org/x/sys/unix` or cgo.
- **Proposed fix/step:**
  - (1) Harden the wipe cheaply, in-repo: after the loop add `runtime.KeepAlive(b)`, or route zeroing through a `//go:noinline` function var so the store cannot be proven dead. Zero new dependencies, keeps the stdlib-only posture. **Do this.**
  - (3) Offer an *optional*, build-tagged locked-buffer path (`golang.org/x/sys/unix` `Mlock`+`Madvise(MADV_DONTDUMP)`, or a memguard-style enclave) **only in a submodule or behind a build tag**, so the core's "stdlib-only / no hand-rolled crypto" posture is untouched. `x/sys` is already a transitive dependency of several adapters, so the supply-chain cost is contained if it stays out of the core `go.mod`.
  - (2) Not fixable in pure Go — keep the honest caveat; do **not** let any wipe change imply a guarantee. A cgo/locked-pool approach would buy marginal risk reduction at a large cost to portability, build simplicity, and the no-cgo posture; verdict: **not worth it for an experimental library** — state so in the roadmap and stop.
- **Effort:** S for (1); M for the optional (3) submodule; (2) is inherent.

---

## Limit 4 — "ML-DSA, not ML-KEM"

### [CODE-4] `crypto/mlkem` IS in the targeted stdlib — an ML-KEM capability is addable in-repo *without touching the signing path*
- **Kind:** feature — **[LIFT: in-repo]** — **Limit 4**
- **Severity:** medium (opportunity, not a bug)
- **Location:** confirmed `crypto/mlkem` present in `$(go env GOROOT)/src/crypto/mlkem` on the 1.27.4 toolchain; `go doc crypto/mlkem` shows `GenerateKey768`/`NewDecapsulationKey768`/`SharedKeySize=32`, FIPS 203. Boundary to respect: `signature/signer.go` is the *only* place `crypto/mldsa` is used, and the README/SECURITY scope ML-KEM as explicitly out of the MVP (`docs/SECURITY.md:26-30`, `docs/DERIVATION.md:104`).
- **Finding:** The limit is "chainpq provides signatures, not key encapsulation." The stdlib primitive for lifting it is already available at the toolchain chainpq pins. The design boundary is clean: chainpq is a *signature* library, so an ML-KEM capability must sit **beside** the signature path, never inside `signature.Key`. ML-KEM-768's decapsulation-key seed is 64 bytes (two 32-byte values), so it needs its own derivation branch, not the 32-byte xi path.
- **Proposed fix/step:** Scope concretely as a new, isolated capability:
  1. New package `kem/` (parallel to `signature/`) wrapping `crypto/mlkem` `DecapsulationKey768`/`EncapsulationKey768` behind an opaque handle with the same redaction/`String()`/`Format` discipline as `signature.Key`; backend-unavailable → a new `ErrMLKEMUnavailable` sentinel mirroring `ErrMLDSAUnavailable`.
  2. A derivation entry for the 64-byte ML-KEM seed (either a new registry index or a documented PQHD branch producing `SHAKE256(entropy)[:64]`) — keep it in `experimental/pqhdv010` so its draft status is explicit and it reuses the audited BIP-32/BIP-85 glue.
  3. Do **not** add ML-KEM to `derivation.Scheme`'s ML-DSA registry nor to `wallet` (which is a signing handle); expose a separate `kem` handle. This preserves the "signatures only" contract of the existing surface.
  - This is a genuine MVP-scope decision for the synthesizer/spec-tracker: it is implementable in-repo today, but it changes the project's stated scope and adds a registry/vectors burden. Flag it as a feature candidate, not a fix.
- **Effort:** M (wrapper + tests) to L (with pinned derivation vectors)

---

## Limit 2 — "No native blockchain interop"

The README distinguishes Cosmos (byte-level parity + address derivation, but **no**
mnemonic-level parity and **no** on-chain activation) from the other 8 adapters
(prototype encodings, nothing on-chain). I confirmed both in code.

### [CODE-5] Mnemonic-level parity for Cosmos is the one liftable piece of Limit 2 — the code path is clear but needs the SDK's own derivation
- **Kind:** feature — **[LIFT: external-dep]** — **Limit 2**
- **Severity:** medium (opportunity)
- **Location:** `adapters/cosmos/cosmos.go:16-20,178-198` (`SignFromSeed` takes `xi`, not a mnemonic; package doc explicitly states "SAME mnemonic therefore yields DIFFERENT keys"); `docs/COMPATIBILITY.md:127-133`.
- **Finding:** The adapter bridges keys/signatures by raw bytes and derives addresses with the SDK's own `PubKey.Address()`, but parity "holds only when the same xi seed is fed to both engines." chainpq derives xi via PQHD v0.1.0 (BIP-85 over hardened BIP-32); the SDK v0.55 default derives ML-DSA account keys along the shared secp256k1 BIP-32 path. To make the *same mnemonic* produce the *same key* on both sides, chainpq would implement the SDK's derivation (not PQHD) as an explicit, clearly-labeled alternate path and assert `mnemonic → SDK key == mnemonic → chainpq-SDK-compatible key`.
- **Proposed fix/step:** Add `adapters/cosmos` function `DeriveSDKCompatibleSeed(mnemonic, passphrase, path)` that reproduces the cosmos-sdk v0.55 ML-DSA account-key derivation from the mnemonic, with a golden test proving same-mnemonic→same-1952-byte-pubkey against `mldsa65.GenPrivKeyFromSeed`. This is **external-dep**: it depends on the SDK's derivation being the thing to match and on it being stable — a spec-tracker question (what exactly the SDK derives, and whether PR #26872 changes it). Do not put this in the core; it belongs in the adapter module that already carries the SDK dependency.
- **Effort:** L

### [CODE-6] The other 8 adapters are genuinely prototype-only — nothing on-chain is liftable in-repo
- **Kind:** assessment/drift-check — **[LIFT: not-liftable in-repo]** — **Limit 2**
- **Severity:** low (informational, for the synthesizer)
- **Location:** `adapters/{ethereum,solana,substrate,near,aptos,sui,bitcoin}/*.go`; each `VerifyOperation` ends in `signature.Verify*` run entirely in Go over a prototype digest.
- **Finding:** Confirmed in code that each adapter (a) signs a chainpq-prototype digest encoding (keccak256 EIP-712-style / SHA-256 / blake2b / SHA3-256 / BIP-340-tagged — none is the chain's real signing payload), (b) verifies in Go only, and (c) targets a chain whose native key types do not include ML-DSA. There is **no in-repo work** that makes any of these chains natively accept ML-DSA — that requires a precompile/soft-fork/runtime-upgrade/host-function that lives outside this repo. The only in-repo lever is documentation realism (which is already strong) and the fuzzing hardening in CODE-1. Verdict for the synthesizer: for these 8, Limit 2 is **fundamentally not liftable in-repo**; chasing "on-chain activation" would be mis-scoped work.
- **Proposed fix/step:** None beyond CODE-1. Record the verdict so the roadmap does not schedule impossible interop work. A spec-tracker pointer: Ethereum EIP-8051 (ML-DSA-44 precompile, Draft) is the only external effort that could eventually make *one* parameter set (ML-DSA-44) partially consumable — already tracked (MEMORY: NEXT-1 tracking-only).
- **Effort:** n/a

---

## Limit 3 — "PQHD is not ERC-8499"

### [CODE-7] Code correctly implements PQHD (ML-DSA via BIP-85), not ERC-8499 (SLH-DSA via HKDF) — the gap is definitional, not fixable
- **Kind:** assessment — **[LIFT: not-liftable]** — **Limit 3**
- **Severity:** low (informational, pointer to spec-tracker)
- **Location:** `experimental/pqhdv010/derive.go:26-27` (BIP-85 = HMAC-SHA512("bip-entropy-from-k", k); output = SHAKE256(entropy)[:32]); `docs/DERIVATION.md:104-121` (PQHD vs ERC-8499 table: ERC-8499 targets SLH-DSA/hash-based via HKDF-SHA512).
- **Finding:** The two are different specifications by construction: different target scheme family (ML-DSA vs SLH-DSA) and different KDF (BIP-85/SHAKE256 vs HKDF-SHA512). The code implements PQHD faithfully and makes no ERC-8499 claim. This limit cannot be "lifted" by code — they are non-interoperable specs. The only decision is whether chainpq should *also* implement ERC-8499 (a separate feature, a spec-tracker call), which would not change the fact stated in the limit.
- **Proposed fix/step:** Hand to spec-tracker: confirm ERC-8499/ERC-8517 status and whether an ERC-8499 derivation is worth adding as a *separate* capability. No core change lifts Limit 3 itself.
- **Effort:** n/a (feature decision)

---

## General findings (not tied to a limit)

### [CODE-8] `docs/COMPATIBILITY.md` is scrambled by a union merge — Sui/Aptos and NEAR/Bitcoin sections are interleaved under the wrong headers
- **Kind:** drift (doc corruption) — **[LIFT: in-repo]** — general (undermines the doc README points to for Limit 2)
- **Severity:** medium
- **Location:** `docs/COMPATIBILITY.md`: duplicated warning lines `:9-12`; `## Sui (prototype)` at `:503` is immediately followed by `## Aptos (prototype)` at `:515`, with the Sui field table (`Intent/Sender/GasBudget/GasPrice/Epoch/PayloadHash`, `:538-545`) and Sui encoding block landing *under the Aptos header*; the NEAR section (`:715`) and Bitcoin section (`:726`) are likewise interleaved (Bitcoin's "spend-authorization Operation" table appears after the NEAR content at `:796+`).
- **Finding:** PR #18 ("repair adapter lists mangled by union merges") fixed the README/adapter lists but left COMPATIBILITY.md — the document the README explicitly cites as "what has actually been tested" (`README.md:123,137`) — still mangled. A reader following the README to verify the Sui or Aptos caveats gets content spliced under the wrong chain, with duplicated encoding blocks and a duplicated top-of-file warning (3 "accept the keys it generates" variants at `:9-12`). This directly degrades the honesty-of-caveats that is chainpq's core value proposition under Limit 2.
- **Proposed fix/step:** Reconstruct COMPATIBILITY.md cleanly: de-duplicate the lines `:7-12` warning block, and separate the Sui (`:503`), Aptos (`:515`), NEAR (`:715`), Bitcoin (`:726`) sections so each header owns exactly its own "What it does / encoding / self-check / hard limits / vulnerabilities" block. Cross-check each reconstructed section against the adapter's actual source and test goldens (the facts are correct; only the layout is scrambled).
- **Effort:** M

### [CODE-9] Cosmos adapter discards a type-assertion `ok` on a path it documents as "cannot fail"
- **Kind:** tech-debt (robustness nit) — **[LIFT: in-repo]** — general
- **Severity:** nit
- **Location:** `adapters/cosmos/cosmos.go:205` (`pk, _ := priv.PubKey().(*sdkmldsa.PubKey)`). (`adapters/cosmos-next` reads the key via `priv.PubKey().Bytes()` through the interface — no discarded type assertion, so there is nothing to guard there; this finding is cosmos-only.)
- **Finding:** If a future SDK version ever returned a different concrete type from `PrivKey.PubKey()`, `pk` would be nil. Its only consumer, `SignFromSeed`, passes it to `FromCosmosPubKey`, which already returns the generic `ErrNilPubKey` — so the discarded `ok` yields a correct-but-opaque error, not a panic (`Address` is never reached on that path). The comment argues the assertion cannot fail for a key this package built — true today — but checking `ok` turns that opaque nil-key error into a descriptive wrapped sentinel. The adapter is otherwise meticulous about wrapping every error.
- **Proposed fix/step:** Check `ok` and return a wrapped sentinel (e.g. reuse `ErrNilPubKey` or a new `ErrUnexpectedKeyType`) instead of discarding it. One-line guard; keeps cyclo budget.
- **Effort:** S

---

## Secret-handling review (top priority) — no leak found

Re-verified across all 10 modules at HEAD `7cd448d`:
- `signature.Key` / `wallet.Wallet`: private material in unexported fields only;
  `String()`/`Format` route every value verb to a redacted form (scheme or public
  fingerprint only) — `signer.go:125-134`, `wallet.go:165-175`. No exported
  accessor for mnemonic/seed/xi; no marshaler. `NewFromSeed` error carries scheme
  + length, never the seed (`signer.go:82-83`).
- `experimental/pqhdv010`: every secret buffer wiped on all paths incl. error
  unwind (`derive.go:83,121,123,136,141`; `bip32.go:61,82-86,102,121-124`;
  `path.go`). `bytes()` returns an independent array copy so the deferred
  `leaf.zero()` does not clobber the returned xi before `deriveXi` wipes it. No
  xprv/xpub, no `String()` on `extKey`.
- **Adapters (9):** `grep` for secret-bearing error/format strings and
  `json`/`Marshal`/`gob` on key types returns nothing. The only seed-touching
  errors are cosmos `"derive ... from seed: %w"` wrapping the SDK's
  `GenPrivKeyFromSeed`, whose error is a length message, not the seed bytes — not a
  leak. Adapters otherwise handle only public key / digest / signature bytes, taken
  as the caller's to protect.

The caveat under CODE-3 (wipe cannot defeat GC copies) is a documented limit, not a
leak.

---

## Verification run

All commands run from the stated module directory on `go1.27.4 darwin/arm64`.
`rtk bypass` used where condensed output would hide coverage %/govulncheck counts.

| # | Command | Dir | Result |
|---|---------|-----|--------|
| 1 | `go build ./... && go vet ./...` | root | **PASS** (BUILD+VET OK) |
| 2 | `go test ./... -cover` | root | **PASS** — 342 tests; derivation 100%, signature 100%, wallet 100%, pqhdv010 94.9%, mnemonic 93.1%; examples 0% (excluded) |
| 3 | `gocyclo -over 6 .` / `gocognit -over 8 .` (lib) | root | **PASS** — none |
| 4 | `golangci-lint run ./...` | root | **PASS** — No issues found |
| 5 | `govulncheck ./...` | root | **PASS** — No vulnerabilities found |
| 6 | `go test -tags=e2e ./e2e/` | root | **PASS** — 17 tests |
| 7 | `go build/vet; go test ./... -race -cover` | adapters/ethereum | **PASS** — 96.9% |
| 8 | `go build/vet; go test ./... -race -cover` | adapters/solana | **PASS** — 96.6% |
| 9 | `go build/vet; go test ./... -race -cover` | adapters/near | **PASS** — 96.4% |
| 10 | `go build/vet; go test ./... -race -cover` | adapters/aptos | **PASS** — 97.2% |
| 11 | `go build/vet; go test ./... -race -cover` | adapters/sui | **PASS** — 96.9% |
| 12 | `go build/vet; go test ./... -race -cover` | adapters/substrate | **PASS** — 97.6% |
| 13 | `go build/vet; go test ./... -race -cover` | adapters/bitcoin | **PASS** — 97.4% |
| 14 | `go build/vet; go test ./... -race -cover` | adapters/cosmos | **PASS** — 93.6% |
| 15 | `go build/vet; go test ./... -race -cover` | adapters/cosmos-next | **PASS** — 95.8% |
| 16 | `govulncheck ./...` | all 9 adapters | **PASS** — 0 called everywhere; cosmos & cosmos-next report 3 uncalled transitive advisories (matches COMPATIBILITY) |
| 17 | `ls $GOROOT/src/crypto` + `go doc crypto/mlkem` | toolchain | **confirmed** `crypto/mlkem` present (FIPS 203, ML-KEM-768) — basis for CODE-4 |
| 18 | `grep -rl "func Fuzz" adapters/` | adapters | **none** — basis for CODE-1 |
| 19 | `grep` warning dupes + `grep -nE '^## (Sui\|Aptos\|NEAR\|Bitcoin)'` | docs/COMPATIBILITY.md | headers at 503/515/715/726 interleaved; `:9-12` duplicated — basis for CODE-8 |
| 20 | secret-leak grep (Errorf/Marshal/json/seed/xi) | adapters | only cosmos SDK-length wrap; no key marshaler — no leak |
| 21 | `git log --oneline -12` | root | HEAD `7cd448d`; #14–#18 (near/aptos/sui/bitcoin/cosmos-addr/doc-repair) confirmed merged |
| 22 | grep prior-drift strings (`MVP supports`, `doc.go`, `201'`) | root | all resolved — prior CODE-1..CODE-4 fixed |

Toolchain: `go1.27.4 darwin/arm64`, `golangci-lint` v2, `gocyclo`, `gocognit`,
`govulncheck` — all present.
