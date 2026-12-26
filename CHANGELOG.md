# Changelog

All notable changes to chainpq are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); chainpq aims to follow
[Semantic Versioning](https://semver.org/) once it leaves the experimental
`v0.x` line.

## [Unreleased]

### Added

- **2026-12-24 deep re-audit (full next-steps harness: spec-tracker +
  code-auditor + roadmap-synthesizer; docs + fuzz-corpus test data).** The deep
  re-audit **confirms** the 2026-12-24 synthesis: no pin moved, no gate moved,
  all 11 gate-harness modules green, zero correctness / secret-leak / doc-drift
  findings, and the delivered N3 / N5 / N7 / N8 items re-verified present and
  passing. Three durable `docs/ROADMAP.md` edits land from it. **(E1)** the
  **N2** cell records the framework-pin nuance (SPEC-4): cosmos-sdk #26872 pins
  the PQHD framework at `befdce14`, a byte-identical ancestor of chainpq's
  `c98c938` (`befdce14…c98c938` is ahead-by-2 / behind-by-0, only the root
  `README.md` differs; `registry/`, `test-vectors/`, `spec/` are identical), so
  the eventual cosmos parity flip gates on **derivation-byte equality, not
  commit-string equality**. **(E2)** a new **N10** row, **delivered the
  same day**: the `adapters/stellar` fuzz corpus — the repo's thinnest
  regression floor at 2 seed files (one per target) vs 22–50 in every other
  adapter, passing the ≥1-seed gate on the minimum — now carries **11 committed
  seed files per target** (10 new boundary seeds each, covering all three
  parameter sets, off-by-one key/signature lengths, the 0 / 255 / 256 / 1024-byte
  context boundaries, and empty / binary / embedded-NUL messages). Every seed
  replays green under `go test` and a 6 s `-fuzz` run per target found no crash;
  the N10 row reads **✓ Delivered**, resolving the 2026-12-23 synthesis's
  **P3-e** (previously recorded only in this CHANGELOG). **(E3)** a §4 hard-gate note
  to delete the four deprecated `MLDSA65*` / `DeriveMLDSA65Seed` backward-compat
  aliases (`signature/signer.go`, `experimental/pqhdv010/derive.go`) at the 1.0
  API freeze. No pin bump; nothing implies real-funds readiness.
- **liboqs interop re-run (option B of the 2026-12-24 re-audit; docs).**
  `docs/LIBOQS-INTEROP.md` refreshed from a fresh from-source build of liboqs
  **0.16.0** (commit `5a1a854`) on darwin/arm64 — re-grounding the differential
  oracle that previously rested only on CI + docs (code-auditor **CODE-4**).
  Re-confirmed **PASS**: differential 39/39, ACVP sigVer 45/45, ML-DSA-44/65/87
  cross-verify both directions, FIPS 204 context separation, negatives reject,
  pk + sig encoding parity; no behavioral drift (the 37→39 differential count is
  harness enumeration, not a regression). Doc corrections: qualify "no encoding
  mismatch" to pk + sig only and note the **secret-key encoding differs** (liboqs
  expanded sk 2560 / 4032 / 4896 vs Go 32-byte seed); fix the stale caveat that
  called `-extmu` / pre-hash "separate algorithm identities in liboqs" (at 0.16.0
  they live only in the ACVP test interface, not as `OQS_SIG_alg_*` names);
  record the mldsa-native backend pin `9b0ee84f` and the exact ACVP
  (`usnistgov/ACVP-Server@v1.1.0.41`) / Wycheproof
  (`C2SP/wycheproof@032b56ab…`) vendor coordinates liboqs uses. The benchmark
  table is left unchanged — the re-run ran on a heavily loaded machine, so its
  ratios are not a clean same-machine baseline. liboqs stays a test-only oracle,
  never a runtime dependency; no pin bump.
- **D3 close (A10 per-role domain separation: schedule now vs defer to
  audit; docs; no code change).**
  `docs/AUDIT-REVIEW-2026-12-16.md` records the 2026-12-23 synthesis's
  **D3** decision item as resolved: **defer to audit**. D3 framed the
  choice as scheduling a context-constant change across every adapter —
  so single-key and multisig-partial signatures would be domain-separated
  inside the chainpq envelope rather than by the caller's sender check —
  versus keeping the documented caller-responsibility limit above §A10
  and letting the pre-audit independent review decide. The chosen outcome
  is defer, for three reasons: (1) the adapters are opt-in, EXPERIMENTAL
  prototypes and the A10 contract is already documented, (2) a new
  context constant is a vectors+pin change scoped per adapter (not a
  PQHD re-pin) and would touch every prototype's signing path plus
  fixture files in one coordinated move — work the roadmap should not
  spend before the audit confirms it is needed, and (3) no primary
  source in the 2026-12-23 synthesis showed external pressure to
  pre-empt it. The audit-review file now also carries a pre-registered,
  turnkey plan (one-byte per-role tag in the adapter `OperationContext`
  constant at the chainpq envelope layer, with per-adapter vector
  re-emission and CHANGELOG + pin bump), to make the fix a
  find-and-replace instead of a design question if the independent audit
  (hard-gate item 2) flags A10.
- **D4 close (CODE-1 fold into N1 vs new N10; docs; no code change).**
  `docs/ROADMAP.md` records the 2026-12-23 synthesis's **D4** decision
  item as resolved: **fold into N1's maintenance clause** rather than
  spin out as a visible `N10 "go mod tidy cleanliness gate"` row. One
  `go mod tidy -diff` fix is lighter than a dedicated N-row deserves,
  and N1 is already the home for PQHD supply-chain hygiene. The `go mod
  tidy -diff` gate step itself landed earlier in PR #87 (the P1-a
  "retidy adapter go.sum files + gate it" commit); this edit makes the
  N1 cell actually say so, closing the gap between what landed and what
  the roadmap table reflects. Call it out here so a maintainer can
  overrule.

  **Synthesis wrap:** with D4 landed the 2026-12-23 next-steps synthesis
  is fully reconciled with the living docs. P0-a (PQHD watch) remains
  the gating item above everything; P1-a / P1-b / P1-c / P2-a / P2-b /
  P2-c / P2-d all landed in main (PRs #87–#94). D1 (cosmos-sdk #26872
  opt-in-vs-default parity-test wording) stays open pending the PR's
  final shape. D2 (FIPS 204 errata: read now; no residual gap) closed
  in PRs #92 + #94. D3 (A10 per-role domain separation) closed in PR
  #95 with the "defer to audit" verdict and a pre-registered,
  turnkey-if-flagged plan. D4 closed here. P3-b (Sei SIP-5), P3-c
  (Cardano PQ CIPs) already surfaced on §3 Watch-only in PR #93.
  P3-d (SLIP-0010 PR split) and P3-g (A10 per-role separation)
  trigger-gated on external movement and the independent audit
  respectively; P3-a (keyring migrate CLI), P3-e (Stellar fuzz corpus
  thin seeds), P3-f (Cosmos A6 malformed-sigData residue) are "take on
  the next adjacent change" and remain unscheduled per the synthesis.

- **D2 close (FIPS 204 errata: read vs accept gap; docs; no code change).**
  `docs/COMPATIBILITY.md` records the 2026-12-23 synthesis's **D2**
  decision item as resolved. D2 framed the choice as a binary: read the
  NIST errata spreadsheet item by item now, or explicitly accept the
  residual gap on ACVP + Wycheproof coverage. The per-item classification
  landed earlier today (PR #92) closes D2 under **read now**, with the
  explicit outcome **no residual gap** — none of the 12 errata items
  touches encoding, key generation, or verification acceptance, so the
  pinned ACVP sigVer (45/45), ACVP sigGen-tr1 (90/90) and Wycheproof
  deterministic signing (133/133 valid + 12 invalid) KATs cover the FIPS
  204 surface the errata can reach. Re-open D2 only if the spreadsheet's
  "Last updated" moves past 2026-07-31 **and** a future item is classified
  as touching encoding, key-gen, or verification acceptance.

- **Ethereum ML-DSA precompile entry on §3 Watch-only (docs; no code
  change).** `docs/ROADMAP.md` §3 "Watch-only" paragraph (which previously
  only named XRPL / Tezos / Cardano / BNB / Sei) now also surfaces Ethereum
  with the four EIPs the N6 cell already tracks: **EIP-8051** at
  `0x25`/`0x26` (ML-DSA-65/87, `Requires: EIP-7932`), **EIP-7932** itself
  the gating dependency, and **EIP-8355** at `0x12`/`0x13`/`0x14` listed
  under "Declined for Inclusion" in the Hegotá meta EIP **EIP-8081** — all
  Draft re-verified 2026-12-23. Lifts P2-d from the 2026-12-23 synthesis
  (no posture change, scan-visible entry under §3). Pointer to N6 for the
  full narrative.
- **FIPS 204 errata spreadsheet item-by-item review (docs; no pin change).**
  `docs/COMPATIBILITY.md` replaces the "chainpq has read the note but has
  **not** reviewed the spreadsheet item by item" caveat with a per-item
  classification of the 12 items currently in NIST's [`fips-204-potential-updates.xlsx`](https://csrc.nist.gov/files/pubs/fips/204/final/docs/fips-204-potential-updates.xlsx)
  (as of its 2026-07-31 "Last updated" date). The spreadsheet's own preamble
  says potential corrections "DO NOT introduce new technical requirements"
  and "ARE NOT official changes"; the per-item read agrees: 11 items are
  editorial / notation / description, and the 12th (§4 + App. C, dated
  2026-07-31) updates Table 1 Repetitions to `4.36 / 5.14 / 3.91` for
  ML-DSA-44/65/87 and bumps the Table 3 minimum allowable signing-loop
  iteration limit to 821 — a signing-only statistics / loop-ceiling change in
  a rejection-sampling algorithm whose expected iteration count is ~4–5. None
  of the 12 items touches encoding, key generation, or verification
  acceptance, so chainpq's pinned ACVP sigVer (45/45), ACVP sigGen-tr1
  (90/90) and Wycheproof deterministic signing (133/133 valid + 12 invalid)
  KATs remain valid without change. Re-read when the spreadsheet's "Last
  updated" moves past 2026-07-31.

- **N2 opt-in-vs-default decision item (D1; docs).** `docs/ROADMAP.md` N2
  now carries an explicit **D1** block in its table cell that names the two
  options for `adapters/cosmos/pqhd_parity_test.go` if cosmos-sdk PR #26872
  lands as an **opt-in flag** rather than as the default for
  `--key-type ml_dsa_65`: (a) keep the single `pqhdMnemonicParityReady` guard
  as a default-only predicate and leave `t.Skip` in place for opt-in landings;
  or (b) accept a second predicate (`pqhdOptInParityReady`) so an opt-in SDK
  release flips parity under the second predicate. Replaces the earlier soft
  "may need rewording before the `t.Skip` flip (decision pending the PR's
  final shape)" sentence. No code changes.

- **NEAR `ml_dsa_verify` host-function byte-level re-verification against
  nearcore 2.15.3 (docs, no pin bump; `adapters/near`).** Confirms every
  PROVENANCE-pinned nearcore source file at tag `2.15.3` has the same SHA-256
  as at the pinned tag `2.15.1`: `runtime/near-vm-runner/src/logic/host.rs`
  (`419b1973…`), `runtime/near-vm-runner/src/logic/tests/ml_dsa_verify.rs`
  (`7e4cf170…`), `core/parameters/res/runtime_configs/87.yaml`
  (`0a77429e…`). The surrounding `core/parameters/src/cost.rs` (gas:
  `ml_dsa_verify_base = 540 Ggas`, `ml_dsa_verify_byte ~= 11 Mgas/byte`,
  unchanged) and `runtime/near-vm-runner/src/logic/{errors,logic}.rs` are
  byte-identical across 2.15.x too; only the workspace crate version bumps
  (`0.39.1 → 0.39.2 → 0.39.3`). Live NEAR mainnet runs nearcore 2.15.2 at
  protocol 89 (checked 2026-12-23). Pin stays at `nearcore-2.15.1`; the
  re-check is recorded under a new `re_verifications` entry in
  `adapters/near/testdata/nearcore-2.15.1/PROVENANCE.json`, and `docs/ROADMAP.md`
  N8 plus `docs/COMPATIBILITY.md` are updated to carry it.
- **Sui native-format byte-level re-verification against `mainnet-v1.86.1`
  (docs, no pin bump; `adapters/sui`).** Confirms every ML-DSA-65 byte-level
  constant the adapter depends on is unchanged between `mainnet-v1.85.3` and
  `mainnet-v1.86.1` (published 2026-12-16): `SignatureScheme::MLDSA65.flag() =
  0x07` and `SignatureScheme::MultiSig.flag() = 0x03`; `PublicKey` and
  `CompressedSignature` enum variant order, with ML-DSA-65 at BCS enum index
  `0x05` in both; `crates/shared-crypto/src/intent.rs` byte-identical; the
  `crates/sui-types/src/crypto.rs` diff is a docstring-only addition that
  restates the `flag || signature || public key` layout and the 5,262-byte
  envelope; the `crates/sui-types/src/multisig.rs` diff is a Secp256r1
  verify-path refactor (`parse_secp256r1_public_key`) that does not touch the
  ML-DSA-65 branch. The upstream `MAX_PROTOCOL_VERSION` moved 145 → 147, but
  Sui mainnet is not reported past protocol 145. The pin stays at
  `mainnet-v1.85.3`; the re-check is recorded under a new `re_verifications`
  entry in `adapters/sui/testdata/sui-mainnet-v1.85.3/PROVENANCE.json` and
  `docs/ROADMAP.md` N3 is updated to carry it.

- **External audit brief (docs).** `docs/AUDIT.md` gives an independent auditor
  the scope, threat model, claims to test, open observations, and commands to
  reproduce each check. No independent audit has taken place.

- **Internal security review and remediation plan (docs).**
  `docs/AUDIT-REVIEW-2026-12-16.md` records an internal, AI-assisted review
  against the audit brief (a verdict on each claim plus new findings N1–N9 and
  A1–A10), and `docs/AUDIT-REMEDIATION-2026-12-16.md` is the work order that
  resolves them. Neither is the independent audit and neither lifts EXPERIMENTAL.

- **32-bit test run (CI).** CI now also runs the `multisig` tests with
  `GOARCH=386`.

- **Keyring entries record a format and derivation version (`keyring`, O2/N8).**
  Each entry's metadata now carries `format_version` (currently `1`) and a
  `derivation` identifier (`pqhd-v0.1.0`), both bound into the AEAD. `Load`
  refuses an entry written in a newer format, and refuses one whose derivation
  this build does not implement with the new `ErrDerivationMismatch` — before
  Argon2id, since a draft-revision change would otherwise derive the wrong key
  under a valid passphrase. `keyring show` displays both fields. Entries written
  before versioning open unchanged: the fields are `omitempty`, so a legacy
  entry's metadata — and its AAD — are byte-identical to before.

### Changed

- **Dependency bump (#83).** `golang.org/x/crypto` 0.61.0 → 0.62.0 across the
  root module and the `ethereum`, `sui`, and `substrate` adapters (the keyring's
  Argon2id and XChaCha20-Poly1305, and the adapter hashes).

- **ROADMAP sourcing correction (docs-only; no code change).** Cited the Hegotá
  meta EIP (**EIP-8081**) as the primary source for EIP-8355's status in
  `docs/ROADMAP.md` (N6 and the per-chain alignment table): EIP-8081 lists
  EIP-8355 under "Declined for Inclusion," and EIP-8051 does not appear in it.

- **ROADMAP 2026-12-23 next-steps synthesis (docs-only; no code change).**
  Reconciled `docs/ROADMAP.md` with a fresh spec-tracker + code-auditor pass:
  N1 "No drift" date refreshed to 2026-12-23 (PQHD still `c98c938`, 0 tags,
  issue #7 unchanged); N2 Celestia note replaced with the 2026-12-14…22
  shipping-code update (celestia-app PRs #8918 / #8978 / #9016 / #8966–8968
  landed the v13 ML-DSA-65 consensus-key stack); N6 re-verified against the
  four Ethereum EIP pages (8051 / 8355 / 8081 / 7932), with EIP-7932 now on the
  explicit watch list as EIP-8051's gating dependency; N8 adds a nearcore 2.15.3
  refresh note (mainnet still on 2.15.2, protocol 89 unchanged); §3 "Watch-only"
  extends with Cardano CIP PRs #1341 / #1371 / #1346 and Sei SIP-5 PRs
  #5189–#5194; §3 SLIP-0010-style bullet records the 2026-12-23 re-check of
  SLIP PRs #1968 and #2117 / SLIP-0374 (both still open). The hard gate is
  unchanged.

- **ROADMAP 2026-12-24 next-steps synthesis (docs-only; no code change).**
  A fresh spec-tracker + code-auditor pass found **no drift on any pin or gate**
  one day on — PQHD still `c98c938` / 0 tags (issue #7 dormant), all four
  Ethereum EIPs Draft, both SLIP PRs open, cosmos-sdk #26872 open with no release
  past v0.55.2, still no `crypto/slhdsa` (Go 1.28 unreleased), FIPS 204 final
  unchanged, and all eleven gate-harness modules green. `docs/ROADMAP.md` is
  refreshed accordingly: N1 "No drift" date → 2026-12-24; N2's **D1 resolved
  toward option (b)** now that #26872's Go API is visible (`hd.MlDsa65` stays
  BIP44, a new `hd.MlDsa65BIP85` carries PQHD, SDK CLI default PQHD with
  `--legacy-bip44`) — the parity flip will add a `pqhdOptInParityReady` predicate
  that dispatches `sdkAccountPubKey` to `hd.MlDsa65BIP85`, since the earlier
  default-only option (a) would never flip on merge; N3 confirms `mainnet-v1.86.1`
  is now Sui's "Latest" release (protocol 147 in-release, ML-DSA-65 constants
  unchanged, pin stays `mainnet-v1.85.3`); N6 re-confirmed (all four EIPs Draft)
  and now notes **EIP-8483** (a hash-based leanXMSS consensus-key registration
  scheduled in EIP-8081, non-convergent); §3 "Watch-only" corrects the Cardano
  line — **CIP-0206 merged as PR #1300 on 2026-12-08** (a contract-level ML-DSA
  convergence signal of the Stellar/NEAR shape, kept Watch-only pending a live
  Cardano hard fork and an unconfirmed ML-DSA-65 framing), companion #1341 now
  **Confirmed**; §3 SLIP re-check date → 2026-12-24. The hard gate is unchanged.

- **Verified-toolchain markers refreshed go1.27.4 → go1.27.5 (docs).** The
  "Tested on" / "verified environment" / FIPS-modes markers in `README.md`,
  `docs/COMPATIBILITY.md`, and `docs/SECURITY.md` now read go1.27.5 — the active
  toolchain under which this pass re-ran the gates and the `GOFIPS140=v1.26.0`
  recipe (650 tests) green. Dated point-in-time records (the 2026-12-07
  `govulncheck` re-run in `docs/DEPENDENCIES.md`, the 2026-12-16 reviews in
  `docs/ASSURANCE.md`) keep the toolchain they were measured under.

- **Adapter `go.sum` retidy + new gate step.** Ran `go mod tidy` in
  `adapters/aptos`, `adapters/bitcoin`, and `adapters/solana`, which carried
  stale `golang.org/x/text v0.44.0` entries (resolved version is v0.45.0 via
  the root module's `replace`, so builds, `go mod verify`, and `govulncheck`
  were already clean; the adapters simply declare no direct `x/text`
  requirement and Dependabot's direct-requirement scope never retouched them
  after the v0.44.0 → v0.45.0 bump in PR #83). Added a `go mod tidy -diff`
  step to `scripts/gates.sh`, right after `go vet`, so every module's go.mod
  and go.sum are now checked for tidy-cleanliness in CI and by `make gates` /
  `make gates-all`. `make gates-all` passes across all eleven gate-harness
  modules.

- **N4 timing harness: K-rotation extension (flips N4 ◐ → ✓).**
  `experimental/pqhdv010/timing_test.go` (build-tag `timing`, `make
  test-timing`) now runs `timingRotations = 8` independent Welch rounds, each
  against a fresh `secretB` drawn from `mnemonic.NewMnemonic24()`. The harness
  logs every rotation's `|t|` and the maximum across the rotation; the gate
  fires on the max, not the mean. Observed `max |t| = 3.03` across 320 000
  measurements, well below the dudect leak threshold of 10. This closes N4's
  "optional extension" in `docs/ROADMAP.md` and updates `docs/ASSURANCE.md §3`
  with the rotation design and the eight-rotation result table. The ML-DSA
  primitive, the two-reject BIP-32 branches that fire below `1/2^127`, and the
  hard-gate limits of a wall-clock statistical test remain as before.

### Security

- **Adapter length checks, sender binding, nil guards, and key wiping
  (`adapters`, A5–A9).**
  - Cosmos and cosmos-next now reject a signature whose length is not
    `SignatureSize` (3309) before handing it to the SDK verifier (A6); the
    multisig path already validated per-part lengths in `AssembleMultisig`.
  - Sui gains `VerifyTransactionFrom(sender, txDataBCS, envelope)`, which binds
    the envelope's signer to an expected sender (`Address(pub) == sender`) before
    verifying; plain `VerifyTransaction` checks self-consistency only, and its
    doc now says so (A7).
  - Sui's native multisig methods (`VerifyTransaction`, `Address`, `AddressHex`,
    `AssembleSignature`) guard a nil receiver with `ErrNilMultisig` instead of
    panicking (A8).
  - Sui `ParseSignature` and the native-multisig signature reader now return
    copies, so a caller mutating the envelope afterward cannot change a parsed
    signature or public key (A9).
  - Cosmos and cosmos-next best-effort wipe the SDK `PrivKey.Key` bytes after
    signing or public-key derivation (A5).

- **Prototype operation signatures are domain-separated (`adapters`, A1–A4).**
  Every prototype `SignOperation` / `VerifyOperation` (Ethereum, Solana, Bitcoin,
  Substrate, Aptos, NEAR, and the Sui `Operation` prototype, plus their multisig
  wrappers) now binds a per-adapter FIPS 204 signing context
  `OperationContext = "chainpq/<chain>/op/v1"`. An operation signature no longer
  verifies under the empty context, as a bare digest signature, or as another
  adapter's operation. The Sui prototype additionally prefixes its BLAKE2b
  preimage with the same tag, so its digest can never coincide with a native Sui
  `TransactionDigest` (A1), and its pinned golden digest was regenerated. NEAR's
  `SignMessage` host-function path keeps the empty context the real
  `ml_dsa_verify` requires, and its doc now states that a host-function signature
  and an operation signature never cross (A2). The chain-faithful paths (Sui
  native, NEAR host function, Cosmos SDK bridge, Stellar's own context) are
  unchanged. Keys are not stable across adapters that reuse the same derived key;
  the empty-context chain-faithful signers remain raw-message signers.

- **Keyring entry files reject unknown and trailing content (`keyring`, N8).**
  Entry and metadata decoding now use `DisallowUnknownFields` and reject any
  trailing JSON value, so a planted file cannot smuggle a key this build would
  silently ignore. Malformed entries wrap `ErrCorrupt` as before.


- **Keyring file operations go through a directory handle (`keyring`, N3).**
  After validating the directory, the keyring opens it once as an `os.Root`
  and performs every read, write, link, and remove through that handle with
  `O_NOFOLLOW`. A symlink planted under an entry name or at `audit.log` is now
  refused instead of followed, whether it points outside the directory (blocked
  by `os.Root`) or at another file inside it: `os.Root` follows an in-root
  symlink even under `O_NOFOLLOW`, so the entry-read and audit-write paths
  `Lstat` the leaf through the root handle and refuse a symlink (`ErrInsecureDir`)
  before opening. `Open` refuses a keyring directory that is itself a symlink
  (`ErrInsecureDir`), and now normalizes a trailing slash first, so a symlinked
  directory cannot slip past the check as `link/`. Parent directories must still
  be owner-controlled. `File` gains `Close()` (the CLI closes with `defer`); an
  operation on an unopened or closed `File` fails with the new `ErrNotOpen`.

### Changed

- **The audit-log lock no longer blocks a completed operation (`keyring`, N6).**
  The exclusive `flock` on `audit.log` is taken non-blocking with a bounded
  retry (about one second total); a write that still cannot take the lock is
  dropped, as the best-effort audit policy already allows, instead of hanging a
  `store` or `load` that already succeeded.

- **Plain `v0.x` tags are normal GitHub releases (CI only).** `v0.1.0` and
  `v0.2.0` were published as pre-releases and are now normal releases.
  `.goreleaser.yaml` uses `prerelease: auto`, so only a tag with a suffix, such
  as `-rc.1`, becomes a pre-release. chainpq is still EXPERIMENTAL and must not
  protect real funds.

- **`keyring.Store` refuses an empty KEK** with the new `ErrEmptyKEK`; before,
  only the CLI did. Entries already sealed under an empty KEK still load through
  the library.

- **The keyring directory must belong to the user running the command.** `Open`
  returns `ErrInsecureDir` when another user owns it, even at mode `0700`. This
  also refuses root on another user's keyring, for example under `sudo` or in a
  container with a mounted volume. The text of `ErrInsecureDir` changed to cover
  both cases.

- **Keyring entry files are capped at 1 MiB.** A larger file is refused as
  `ErrCorrupt`, and `Store` refuses to write one. Only an entry with a BIP-39
  passphrase of hundreds of kilobytes is affected; such an entry no longer loads.

### Fixed

- **`keys new|show|sign|verify` refuse stray operands.** Go's flag parser stops
  at the first operand, so `keys show x --passphrase-env VAR` ignored the flag
  and printed the key of another wallet with exit 0. All four commands now exit
  2 without echoing the operand, as the `keyring` commands already did.
- **CLI exit codes and messages.** `-h` on any subcommand exits 0 instead of 2.
  An unknown `keys verify --signature-format` exits 2 instead of 1, before any
  file is read. `keys verify` and `version` no longer exit 0 when their output
  could not be written (an undelivered `INVALID` keeps exit 3). `keyring list`
  names the entry it could not read. `docs/CLI.md` states the 255-byte context
  limit for `keys verify` too.
- **`keyring delete` no longer leaves a sealed copy behind.** A `keyring add`
  killed before it removed its temporary file left `.NAME.<random>`, possibly a
  second hard link to the entry, which survived `keyring delete`. `Delete` now
  removes such files too, and the next `Store` of the same name tries to.
  On a case-insensitive filesystem, `Delete` now refuses a name that differs
  from the entry's only in case (`ErrNameMismatch`) instead of removing it.
  `docs/KEYRING.md` now says what a kill can leave.
- **`--passphrase-env` rejects an unset variable (CLI, N1).** `keys show`,
  `keys sign`, and `keyring add` now fail with a usage error when the named
  BIP-39 passphrase variable is unset, instead of silently deriving or sealing a
  wallet under the empty passphrase. A variable set to the empty string is still
  honored as an explicit empty passphrase. Neither the value nor the variable
  name appears in the error — a user who passes the passphrase itself where a
  variable name is expected must not have it echoed back.

- **`--kek-env` rejection no longer echoes the variable operand (CLI;
  secret-handling).** `readKEK` (`internal/cli/keyring_io.go`) formatted the
  supplied `--kek-env` operand into its "is not set" / "is empty" errors with
  `%q`, so an operator who pasted the KEK passphrase itself where a variable
  *name* belongs would see it reflected on stderr or into a log. The messages are
  now static ("keyring passphrase environment variable named by `--kek-env` is
  not set / is empty"), mirroring the hardened `--passphrase-env` path in
  `internal/cli/params.go` above. The KEK is the keyring's root secret — it
  decrypts every sealed mnemonic and BIP-39 passphrase — so this closes, for the
  highest-value secret, the same echo vector the `--passphrase-env` fix closed
  for the lower-value passphrase. A new `TestReadKEKEnvNameNotEchoed` asserts the
  operand never appears in the error.

- **Usage errors no longer echo stray positional arguments (CLI, N2).**
  `keyring add`, `show`, `list`, and `delete` report the count of unexpected
  positionals instead of printing the tokens, so a mnemonic pasted as positional
  words is not written to stderr. `delete` no longer echoes the unvalidated name
  in its `--yes` refusal.

- **A copied entry file no longer opens as another wallet (`keyring`).** Copying
  `a.json` over `b.json` made `Load("b")` return wallet `a`. `Load`, `Get`, and
  `List` now return the new `ErrNameMismatch`. An entry file renamed by hand is
  refused too; rename it back to open it.

- **`keyring.Load` checks the wallet it derives.** If its fingerprint differs
  from the stored one, for example after a derivation change, `Load` destroys the
  wallet and returns the new `ErrFingerprintMismatch` instead of a different key.

- **Mnemonic validation wipes the decoded entropy (`mnemonic`).** The entropy
  buffer and the word indices are now cleared best-effort, and generation clears
  its indices too.

- **`multisig` builds and parses safely on 32-bit targets.** The package did not
  compile where `int` has 32 bits, and its parsers would have panicked there on a
  huge member count, signer count, or length. No 64-bit behavior changes.

- **Docs.** `docs/SECURITY.md` now lists mnemonic validation among the
  secret-dependent code paths. `docs/KEYRING.md` now covers the
  `memory_budget_exceeded` audit class and the redaction of invalid names.

### Documentation

- **Review findings closed out and remaining caveats documented (N4, N5, N7,
  A3, A10).** `docs/SECURITY.md` now states exactly what best-effort wiping
  covers — the heap byte-slices chainpq allocates — and names two limits it does
  not: transient scalar stack copies (N5, also commented on `bip32.go`'s
  `combine`/`deriveHardened`) and the BIP-39 word-index wipe, which adds no
  protection on its own (N4). `mnemonic.ToSeed`'s doc now spells out that
  whitespace is not canonicalized while `Validate` accepts any (N7). A
  one-key-per-chain-and-purpose rule is stated in `docs/SECURITY.md` and
  `adapters/README.md`, explaining why the raw-message signers (Stellar, NEAR
  host function, Cosmos SDK) must not share a key (A3; covers the A10
  informational note). `docs/AUDIT.md`, `docs/AUDIT-REVIEW-2026-12-16.md`,
  `docs/ROADMAP.md`, and `docs/ASSURANCE.md` record the review and map each
  finding to the commit that resolved it; a `keyring migrate` command is noted
  as a roadmap candidate.

## [0.2.0] - 2026-12-16

**The `adapters/<chain>` modules are source-only in this release.** The tag
publishes the root library and the `chainpq` CLI. Each adapter still resolves the
core through a local `replace`, so none can be fetched with `go get` on its own;
see "Consuming the adapter" in [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md).

### Added

- **Sui's own verifier accepts chainpq signatures (`adapters/sui`; tests only,
  N3).** An opt-in test (`-tags suicli`) signs the pinned transactions with
  chainpq and has the official Sui CLI verify them offline. CLI 1.86.0 accepted
  the single-key envelope and the weighted multisig, and rejected tampered,
  mismatched, and below-threshold ones. Nothing was submitted to a network.

- **A Soroban contract accepts chainpq signatures (`interop/soroban`; tests only,
  N5).** An opt-in test (`-tags soroban`, needs Rust) runs signatures from
  `adapters/stellar` through a minimal contract in the local Soroban VM. The
  contract accepted the valid ones for ML-DSA-44, 65, and 87 and rejected the
  invalid ones with the host's `Crypto/InvalidInput`. Nothing was submitted to a
  network.

- **A NEAR contract accepts chainpq signatures (`interop/nearvm`; tests only,
  N8).** An opt-in test (`-tags nearvm`, needs Rust) runs signatures from
  `adapters/near` through a minimal contract in nearcore 2.15.1's VM, under
  protocols 87 and 89. The `ml_dsa_verify` host function accepted the valid ones,
  returned 0 for the invalid ones, and aborted on wrong lengths. Nothing was
  submitted to a network.

- **Scheduled contract checks (CI).** A new `Contract checks` workflow runs the
  Stellar and NEAR contract tests every week, on demand, and on pull requests
  that touch them.

- **Stellar adapter (`adapters/stellar`, new module).** A verify-in-Go model of
  the CAP-0087 Soroban host functions `verify_sig_ml_dsa_{44,65,87}`, which are
  live on Stellar mainnet since protocol 30. `Sign` and `VerifySig` take the full
  message and an optional 0–255-byte context; every host rejection wraps
  `ErrInvalidInput`. Tested against the 45 NIST ACVP cases the Soroban host
  itself runs, pinned from the `rs-soroban-env` revision in `stellar-core
  v30.0.0`. No contract was executed on a network.

- **NEAR `ml_dsa_verify` host-function model (`adapters/near`, N8).**
  `SignMessage` and `MLDSAVerify` model, in Go, the function NEAR contracts can
  call to verify ML-DSA-65 since protocol 87: full message, empty context.
  `MLDSAVerify` separates an invalid signature (`false`, nil error) from a host
  abort on a wrong length (`ErrHostAbort`). Checked against the test vector and
  outcomes in nearcore 2.15.1's own host tests. No contract was executed and gas
  is not modeled.

- **NIST ACVP ML-DSA sigGen known-answer vectors (`signature`; tests only,
  N7).** The 90 deterministic, seed-format cases of NIST's
  `ML-DSA-sigGen-FIPS204-tr1` set (45 signed from a message, 45 from an external
  mu) are pinned in `signature/testdata/acvp/ml-dsa-siggen-tr1.json`.
  `TestACVPSigGen` reproduces every public key and signature byte-for-byte for
  ML-DSA-44/65/87. It replaces the skipped `TestSigGenKATBlocked`.

- **README status badges and Codecov coverage upload (CI/docs; no code
  change).** The README now carries CI, Codecov, pkg.go.dev, Go version,
  release, MIT-license, and `experimental` badges. (The Go Report Card badge
  was dropped before release because the goreportcard.com service is being
  retired and now serves a "retired" badge.) A new `coverage`
  job in `.github/workflows/ci.yml` runs `scripts/coverage.sh`, which emits one
  coverage profile per module (root plus every `adapters/<chain>`) from real
  unit tests (`-covermode=atomic`), and uploads them to Codecov
  (`codecov/codecov-action`, non-blocking: `fail_ci_if_error: false`). A
  `codecov.yml` sets an 80% project floor and ignores the non-library
  `cmd/`, `examples/`, `e2e/`, `interop/`, and test-data paths, so the reported
  figure is the library's real coverage — the same packages `scripts/gates.sh`
  already gates at ≥90%. No derivation, wallet, keyring, signature, or adapter
  behavior changes.

- **Cosmos mnemonic-parity pre-stage harness (test-only).** A new
  `adapters/cosmos/pqhd_parity_test.go` prepares the mnemonic-level parity
  cross-check for cosmos-sdk PR #26872 (which derives ML-DSA-65 account keys on
  chainpq's exact PQHD / BIP-85 path). Today it asserts — from the pinned
  `testdata/pqhd-v0.1.0/201.json` vector — that chainpq's PQHD derivation is
  deterministic and yields a 1952-byte ML-DSA-65 key, and that chainpq and the
  shipped SDK v0.55.2 default (`hd.MlDsa65`) derive **different** keys from the
  same mnemonic (the honest current state). The true `bytes.Equal` parity
  assertion is `t.Skip`-gated behind a one-line `var` flip, to be enabled once a
  cosmos-sdk release ships #26872. cosmos-sdk pin unchanged (v0.55.2).
- **Sui CLI vectors (test-only).** `adapters/sui` now pins bytes emitted by the
  official Sui CLI 1.85.3: a signed transaction and a 3-member weighted multisig.
  The adapter's signing digest, `0x07` envelope, multisig address and `0x03` blob
  match them byte for byte (`TestSuiCLISingleKeyVector`,
  `TestSuiCLIMultisigVector`). This shows what Sui's tooling emits, not that a Sui
  verifier accepted it: the CLI's offline verifier reports ML-DSA-65 as
  unsupported, and nothing was submitted to a network.

### Changed

- **Dependency bumps (#66).** `golang.org/x/crypto` 0.60.0 → 0.61.0 (the keyring's
  Argon2id and XChaCha20-Poly1305, and the hashes in the Ethereum, Sui, and
  Substrate adapters), `golang.org/x/text` 0.44.0 → 0.45.0 (NFKD normalization),
  and the indirect `golang.org/x/sys` 0.50.0 → 0.51.0. The Cosmos modules also
  pick up `golang.org/x/net` 0.63.0 → 0.64.0 (indirect).

- **Spec-tracking doc corrections (docs-only; no code change).** Reconciled the
  docs with upstream state verified 2026-12-12:
  - **EIP-8051 scope corrected.** The live EIP-8051 ("Precompile for ML-DSA
    signature verification", Draft) targets **ML-DSA-65 + ML-DSA-87** at
    provisional precompiles `0x25`/`0x26` in the **compressed FIPS 204 `pkEncode`**
    encoding chainpq already emits, and **explicitly excludes ML-DSA-44** — not
    the "ML-DSA-44-only, expanded-key" scope the docs previously described.
    Updated `ROADMAP.md` (N6, §3 alignment table) and `COMPATIBILITY.md`
    (Ethereum section). Noted that EIP-8052 is a separate scheme (Falcon-512).
    Follow-up (PR review): the adapter-facing docs that still described EIP-8051
    as an ML-DSA-44 "divergent" proposal are reconciled with this scope — the
    Ethereum adapter README, the root and `adapters/` adapter tables, and the
    `derivation/scheme.go` `MLDSA44` doc comment now state that EIP-8051 covers
    ML-DSA-65/87 (chainpq's ML-DSA-65 key format matches, Draft/not deployed)
    and that ML-DSA-44 is covered by EIP-8355's all-three-sets precompiles.
  - **SLIP-0010 ML-DSA direction marked contested.** `SLIP10-DERIVATIONS.md`
    (and the `ROADMAP.md` derivation-families note) now record the two competing
    open proposals (`satoshilabs/slips` PR #1968 vs PR #2117) and that
    maintainers lean toward a SLIP-0027-style direction, with the concrete
    re-pin trigger if a chain re-bases onto #2117-style keygen. chainpq's NEAR /
    Sui keys are unchanged (anchored to NEP-649 Final and fastcrypto). Follow-up
    (PR review): PR #2117 is cited by its PR number — its title says *SLIP-0374*
    but the draft file it adds is `slip-0174.md` / self-identifies as SLIP-0174,
    so the bare number does not locate it; and the Sui anchor is now written as
    "fastcrypto (commit `a58b2984`, as pinned by Sui `mainnet-v1.85.3`)" rather
    than conflating the fastcrypto revision with the Sui release tag.
  - **PQHD tracking made precise.** `ROADMAP.md` N1 now names the open upstream
    item as issue #7 (question 2, Backlog, no maintainer response), and the
    "no drift as of" date is refreshed to 2026-12-12 (pin `c98c938`, 0 tags,
    unchanged).
  - **SHRINCS separated from SLH-DSA**, and the eleventh module
    (`interop/liboqs`, a test-only cgo oracle gated by its own CI job) is noted
    as sitting outside `make gates-all`. FIPS 204 errata-check date refreshed to
    2026-12-12 (status unchanged). No derivation, wallet, keyring, signature, or
    adapter behavior changes.

### Deprecated

- **The four misleadingly-"65"-named back-compat symbols are now
  `// Deprecated:` (behavior unchanged; removal deferred to the post-hard-gate
  1.0 API freeze).** `experimental/pqhdv010.DeriveMLDSA65Seed` (it already honors
  `params.Scheme`, so the "65" is a scheme-confusion footgun) → use `DeriveSeed`;
  `signature.MLDSA65Key` → `signature.Key`; `signature.NewMLDSA65FromSeed(xi)` →
  `signature.NewFromSeed(derivation.MLDSA65, xi)`; `signature.VerifyMLDSA65(...)`
  → `signature.Verify(derivation.MLDSA65, ...)`. Every in-repo caller — the root
  module (incl. `experimental/nearnep649`, `experimental/suiv1853`, `wallet`,
  `e2e`, tests) **and all nine `adapters/<chain>` modules** — is migrated to the
  generic scheme-aware API, so the symbols retain no internal callers and the
  lint gate (`staticcheck SA1019`) stays clean across every module. The wrappers
  remain exported and working for external consumers until the 1.0 removal. Pure
  rename; no public signatures or behavior change. Because the migration left the
  shipped wrappers with no in-repo callers, each now carries a direct
  same-package regression test (`signature/backcompat_internal_test.go`,
  `experimental/pqhdv010/backcompat_internal_test.go`) asserting it stays
  byte-identical to the generic path — restoring `signature` to 100% coverage —
  and the stale godoc/comment labels that still named the deprecated symbols
  were corrected to the generic API. (Five such labels were missed in the first
  pass and swept up afterward: `adapters/cosmos/cosmos.go` ×2,
  `adapters/bitcoin/bitcoin.go`, `adapters/cosmos/cosmos_test.go`, and
  `wallet/wallet_test.go`; the only remaining in-tree Go *callers* of the
  deprecated symbols are their dedicated same-package back-compat tests.)

### Fixed

- **`chainpq keys sign`, `keys show`, and `keys new` no longer exit 0 when their
  output was not written.** With a closed pipe or a full disk, text-mode
  `keys sign` could lose the signature silently, and `keys show` (text and
  `--json`) the public view. Both now exit `1` with a diagnostic on stderr, as
  the `keyring` commands already did. `keys new` already failed when the mnemonic
  itself could not be written; it now also fails when the text output after it
  could not.
- **`chainpq version` is correct for `go install` builds.** It reported a
  hardcoded `v0.1.0-alpha` unless GoReleaser built the binary. It now falls back
  to the module version recorded by the Go toolchain, or `dev` if there is none.
- **The PR-title check runs again (CI only).** GitHub blocks
  `pull_request_target` on public repositories by default, so every run failed at
  startup. The workflow now uses `pull_request`.
- **Roadmap and compatibility corrections (docs-only), checked 2026-12-15.**
  - **N7 is not blocked.** NIST's `ML-DSA-sigGen-FIPS204-tr1` set carries the
    32-byte seed in every case; the docs said all sigGen cases were
    expanded-key-only. The vectors are now pinned (see Added).
  - **EIP-8355's ML-DSA-65/87 encoding is specified** (standard FIPS 204, with
    vectors for all three sets). What defers the Ethereum adapter is Draft status,
    and EIP-8355 was declined for the Hegotá fork. The keccak256 message step
    belongs to EIP-7932, not to the EIP-8051 precompile.
  - **NEAR contracts can verify ML-DSA-65** through the `ml_dsa_verify` host
    function, which the docs did not mention.
  - The Sui CLI's "ML-DSA-65 unsupported" offline verdict is specific to 1.85.3,
    and the SLIP-0010 maintainers' position is described less strongly.
  - `DEPENDENCIES.md` versions, three statements in `adapters/README.md`, and
    deprecated API names in `COMPATIBILITY.md` are brought up to date.
- **Docs no longer understate what has shipped.** `docs/ROADMAP.md` and
  `CLAUDE.md` still called the project "v0.1.0-alpha (not yet tagged)" after
  `v0.1.0` was published; the README still said the Sui adapter emits no native
  envelope and that Sui derivation was not implemented.
- **A release no longer publishes untested commits (CI only).** A `v*` tag now
  runs the full CI workflow before GoReleaser, whose version is pinned. The
  release body is this file's section for the tag, instead of a commit list that
  dropped some changes and listed dependency noise; a tag with no section fails.
- **The release footer names the actual tag (CI only).**

## [0.1.0] - 2026-12-09

### Added

- **GoReleaser binary releases (CI/tooling; no code change).** A new
  `.goreleaser.yaml` and `.github/workflows/release.yml` build the `chainpq` CLI
  (`cmd/chainpq`) for linux, darwin, windows, and freebsd on amd64/arm64 and
  publish the archives, a `checksums.txt`, and generated notes to a GitHub
  Release whenever a `v*` tag is pushed. Builds are reproducible (`-trimpath`,
  commit-stamped mtime) and inject the tag into `internal/cli.Version` via
  `-ldflags`, so `chainpq version` reports the released tag. Alpha/beta/rc tags
  are flagged as GitHub pre-releases, and every release repeats the EXPERIMENTAL
  "do not use for real funds" warning.

### Changed

- **Documentation reorganized and unified (docs-only; no code change).**
  `docs/ROADMAP.md` is restructured into a scannable **Status → prioritized
  "what is next" table → done (alpha scope) → per-chain convergence → hard
  gate** shape, and is now the single source for status, planning, and the
  convergence picture (the README and `docs/COMPATIBILITY.md` point to it rather
  than duplicating it). `docs/NEAR-PARITY.md` and `docs/SUI-PARITY.md` are merged
  into one `docs/SLIP10-DERIVATIONS.md` (they share the `internal/slip10mldsa`
  core). The root `CLEAN-CODE-AUDIT.md` and `docs/BIP32-REVIEW.md` are merged
  into `docs/ASSURANCE.md` (pre-audit internal reviews), clearing the root of
  that clutter. A new `docs/README.md` indexes the whole doc set. The README's
  verbatim CLI round-trip and keyring crypto-recipe (which duplicated
  `docs/CLI.md` / `docs/KEYRING.md`) are condensed to pointers. All cross-links
  (README, `CLAUDE.md`, `CHANGELOG.md`, and the docs) are updated to the new
  layout. No derivation, wallet, keyring, signature, or adapter behavior
  changes.

### Added

- **Visible guard for the blocked ACVP sigGen KAT (N7).** A new
  `signature.TestSigGenKATBlocked` documents, in code, why chainpq pins the NIST
  ACVP ML-DSA *sigVer* vectors but not the *sigGen* vectors: the blocker is key
  import, not determinism — ACVP sigGen cases carry the private key only as the
  ~4032-byte expanded secret key, while `crypto/mldsa` (and thus
  `signature.NewFromSeed`) imports a key only from its 32-byte generation seed.
  The test locks the chainpq wrapper contract (a 32-byte seed imports; an
  expanded-sk-sized buffer is rejected by `NewFromSeed` as
  `chainpq.ErrInvalidSeedLength`) and then skips with the reason. These are
  wrapper-contract checks, not a backend-capability probe — `NewFromSeed`
  enforces the 32-byte length before reaching `crypto/mldsa`, so unblocking still
  needs seed-carrying vectors or a separate backend check. No production code
  changes.
- **Statistical timing measurement of the PQHD derivation path (N4 pre-audit
  hardening).** A new dudect-style leakage-detection harness,
  `experimental/pqhdv010/timing_test.go` (build-tagged `timing`, excluded from
  the default test/coverage/race runs like the e2e and liboqs harnesses; run via
  `make test-timing`). It times `DeriveMLDSA65Seed` over two distinct fixed
  secrets, interleaved, and applies Welch's two-sample t-test to
  percentile-cropped samples. Two fixed secrets receive identical
  microarchitectural treatment (a fixed-vs-random design is deliberately avoided
  because it confounds a repetition/cache advantage with a real leak), so a
  residual `|t|` reflects genuine content dependence. Measured `|t| ≈ 0.1–1.2`,
  far below the `|t| > 10` leak threshold: no secret-content-dependent timing is
  detectable in the derivation path. `docs/ASSURANCE.md` gains a §3 recording the
  method and result, and `docs/SECURITY.md`'s side-channel posture is updated
  from review-only to review-plus-timing-measured. Honest scope: the ML-DSA
  primitive (stdlib `crypto/mldsa`) is out of scope, the sub-`1/2^127` BIP-32
  reject branches stay review-covered, and no resistance to a physical
  side-channel attacker is claimed.
- **Sui native-format mode for `adapters/sui` (N3).** The Sui adapter now emits
  Sui's **real** native ML-DSA-65 byte formats, pinned to the Sui release
  **`mainnet-v1.85.3`** (protocol 145) with SHA-256 provenance under
  `adapters/sui/testdata/sui-mainnet-v1.85.3/`. New in `native.go`:
  `TransactionDigest` (the real `Blake2b-256(intent[0,0,0] ‖ txDataBCS)`
  per-signature hash over the **caller-supplied, already-BCS-serialized**
  `TransactionData` — chainpq implements no `TransactionData` encoder),
  `SignTransaction` / `VerifyTransaction` and `SerializeSignature` /
  `ParseSignature` over the native single-key envelope `0x07 ‖ sig ‖ pub`
  (5262 bytes), and `Address` / `AddressHex` (`Blake2b-256(0x07 ‖ pubkey)`,
  cross-checked against the Sui-CLI keystore addresses). New in
  `native_multisig.go`: Sui's **upgraded weighted multisig** (flag `0x03`) —
  `MultisigMember`, `NewMultisigPublicKey`, the BCS `MultiSigPublicKey`
  (`Vec<(PublicKey, u8 weight)>` + `u16` threshold), the `0x03 ‖ BCS(MultiSig)`
  wire signature with a `u16` bitmap, the multisig address
  `Blake2b-256(0x03 ‖ threshold_le ‖ Σ(0x07 ‖ pk ‖ weight))`, and ≤10 members,
  plus `SignTransactionMember` / `AssembleSignature` / `VerifyTransaction`.
  Signing is hedged (never deterministic), matching Sui. Verification still runs
  **entirely in Go**; the adapter submits nothing to a live Sui network. The
  original `Operation` / `Digest` prototype is retained as an illustration. The
  adapter's `go.mod` is unchanged (the native address is recomputed in-tree
  rather than importing `experimental/suiv1853`, keeping `mnemonic` /
  `golang.org/x/text` out of the adapter module).
- **Sui mnemonic-level key derivation (`experimental/suiv1853`).** A new,
  version-named derivation capability for **Sui's native ML-DSA-65 keys**,
  pinned to the Sui release **`mainnet-v1.85.3`** (commit
  `f396059cfb6f6515a7c11bba22166d1fe233f28b`) and the MystenLabs/fastcrypto
  revision that release pins (`a58b2984d6ac827b40c48fc0f2478a46569b5b17`). It
  derives from a BIP-39 mnemonic along Sui's hardened path
  `m/94'/784'/account'/change'/index'` (SLIP-0010 HMAC-SHA512, HMAC key string
  `"ML-DSA-65 seed"`; the 32-byte `I_L` is the FIPS 204 ML-DSA KeyGen seed) and
  computes the Sui address `Blake2b-256(0x07 ‖ pubkey)` (`Address`,
  `AddressHex`). `ValidatePath` mirrors Sui's own check (five hardened levels,
  purpose `94'`, coin type `784'`). Following chainpq's no-secret-serialization
  rule, there is **no `suiprivkey` encoder**; the vector test decodes the
  upstream `suiprivkey` itself and compares its payload to the derived seed.
  The package sits **beside** PQHD and NEAR and alters neither. Golden vectors
  under `experimental/suiv1853/testdata/sui-mainnet-v1.85.3/`: Sui's own CLI
  keystore vectors (three mnemonic → `suiprivkey` → address rows from
  `crates/sui-keys/tests/tests.rs`, plus default-path, sibling-account, and
  rejected-path checks) are reproduced exactly. Fuzzing with a persisted corpus
  (`FuzzParsePath`, `FuzzDeriveSeed`). This is **derivation and address
  computation only — not a transaction builder, not on-chain activation, and no
  real-funds readiness** — and stays **EXPERIMENTAL** under chainpq's hard gate.
  Documented in `docs/SLIP10-DERIVATIONS.md` (cross-linked from `docs/DERIVATION.md`).
- **Shared SLIP-0010 ML-DSA-65 core (`internal/slip10mldsa`).** The SLIP-0010
  HMAC-SHA512 hardened-only walk, path type/parser, and the seed→`xi` helper
  that NEAR and Sui both use were factored out of `experimental/nearnep649`
  into one internal package, so the two derivations share a single
  implementation of the tree walk rather than duplicating it. `nearnep649`'s
  public API (`Path`, `ParsePath`, `DeriveSeed`, `NEARAccountPath`, …) and its
  vectors are unchanged — it now delegates to the shared core, and its existing
  NEP-649 golden vectors still pass as the proof the move changed nothing. The
  core is standard-library only (crypto/hmac, crypto/sha512) and carries its own
  pin of the 12 fastcrypto SLIP-0010 vectors
  (`internal/slip10mldsa/testdata/`, chain code + public-key SHA-256 per row).
- **liboqs interoperability record + interop harness (`docs/LIBOQS-INTEROP.md`,
  `.claude/`).** Differential-tested chainpq's ML-DSA backend (Go stdlib
  `crypto/mldsa`) against the Open Quantum Safe **liboqs 0.16.0** C library as an
  out-of-process test oracle (never a runtime dependency). All **37/37** cross
  checks pass for ML-DSA-44/65/87 — each library verifies the other's signatures
  in both directions, FIPS 204 context domain separation holds, negative cases
  are rejected identically, and both agree with the pinned NIST ACVP sigVer
  oracle on all **45** vectors. Signatures are compared by cross-verification,
  not byte equality (ML-DSA is hedged on both sides; liboqs exposes no
  deterministic toggle). A same-machine benchmark (darwin/arm64) records liboqs
  ~3–5× faster on keygen/sign and ~1.1–2.9× on verify, with all chainpq
  latencies sub-millisecond — the gap is not a reason to adopt liboqs, which
  would violate the no-non-stdlib-crypto-at-runtime rule. Recommendations: keep
  liboqs as a test-only verify oracle, vendor pinned/checksummed Wycheproof +
  ACVP vectors as an extra negative-test corpus, and treat ML-KEM, stateful-hash
  sigs, and runtime linkage as out of scope. The oracle is wired into CI as the
  **`interop-liboqs`** job, which builds a pinned minimal ML-DSA liboqs and runs
  a new **`interop/liboqs`** module (a separate nested module whose cgo tests sit
  behind the `liboqs` build tag) with `go test -tags=liboqs -race`. Because it is
  its own module behind a build tag, the root module's `go build`/`go test`,
  coverage gates, and `govulncheck` never reach it and the shipped library stays
  pure-Go, stdlib-only — liboqs is a build-time test dependency of that one
  module, never a runtime dependency. The reusable `liboqs-interop-analysis`
  harness (agents in `.claude/agents/`, skills in `.claude/skills/`) automates the
  build, bridge, and benchmark in a transient scratch dir. Documented in
  `docs/LIBOQS-INTEROP.md`.
- **NEAR mnemonic-level key derivation (`experimental/nearnep649`).** A
  new, version-named derivation capability that implements **NEP-649** (now
  Final) — the wallet standard NEAR adopted for ML-DSA-65 key derivation from a
  BIP-39 mnemonic (SLIP-0010 HMAC-SHA512, HMAC key string `"ML-DSA-65 seed"`, hardened-only path
  `m/44'/397'/account'`; the 32-byte `I_L` is the FIPS 204 ML-DSA KeyGen seed).
  It also renders NEAR's **NEP-645** key representation: `ml-dsa-65:` + base58
  for the full 1952-byte key, and `ml-dsa-65-hash:` + base58(SHA3-256(
  `"near:ml-dsa-65-pubkey-hash:v1"` ‖ pubkey)) for the on-chain handle. The
  package is **standard-library only** (crypto/hmac, crypto/sha512, crypto/sha3,
  a local non-cryptographic base58 encoder) and reuses chainpq's `mnemonic` and
  `signature` packages; no new third-party dependency, and the root `go.mod` is
  unchanged. It sits **beside** PQHD (`experimental/pqhdv010`) and never alters
  it — the two are distinct schemes, so the **same mnemonic yields different
  keys** on the two paths (`TestDiffersFromPQHD`). Golden vectors under
  `experimental/nearnep649/testdata/nep-649/`: the official NEP-649 /
  SLIP-0010 ML-DSA-65 vectors (from `near/near-slip10`, mirroring the NEP-649
  vectors, keyGen-ACVP-checked) are reproduced exactly (`xi`, chain code, and
  the 1952-byte public key for all 12 rows), plus an end-to-end
  mnemonic → account vector for the standard `"abandon … about"` mnemonic. The
  official vectors are raw-seed; no published NEAR-*wallet* mnemonic →
  ML-DSA-65 vector exists yet, so the end-to-end case is a chainpq regression
  vector built from independently verifiable parts (cross-checks recorded in
  `PROVENANCE.json`), not a wallet cross-check. A mnemonic's whitespace is
  canonicalized before the seed is derived, so non-canonical spacing does not
  silently diverge. Fuzzing with a persisted corpus (`FuzzDeriveSeed`,
  `FuzzParsePath`). New sentinel `chainpq.ErrInvalidPublicKey`. This is
  **derivation parity only — not on-chain activation and no real-funds
  readiness** — and stays **EXPERIMENTAL** under chainpq's hard gate even though
  the upstream NEP-649/NEP-645 are Final. Documented in `docs/SLIP10-DERIVATIONS.md`
  (cross-linked from `docs/DERIVATION.md` and `docs/COMPATIBILITY.md`).
- **NIST ACVP ML-DSA sigVer known-answer vectors (`signature`).** Pinned a
  subset of the official NIST `ACVP-Server` ML-DSA-sigVer-FIPS204 vectors
  (external/pure/externalMu=false groups; secret keys stripped) at
  `signature/testdata/acvp/ml-dsa-sigver.json`, plus a test
  (`signature/acvp_sigver_test.go`) that runs `signature.Verify` against all 45
  cases (15 × ML-DSA-44/65/87, contexts up to 255 B) and asserts the NIST
  expected result for each. This is a FIPS 204 oracle independent of the Go
  stdlib's own `crypto/mldsa` suite — a backend regression that still
  round-trips chainpq's own sign/verify would be caught here. Idea from a review
  of noble-post-quantum. Provenance (source commit + full-file SHA-256) is
  recorded in the vector file's `_source` block and `docs/COMPATIBILITY.md`.
  The oracle is sigVer-only because NIST ACVP sigGen cases carry only the
  expanded private key and the Go `crypto/mldsa` backend imports the 32-byte
  seed only. chainpq signs hedged (randomized) by choice, so its own signatures
  are not byte-reproducible, while keygen and cross-verify interop hold
  (validated against noble-post-quantum, which matches the NIST deterministic
  KAT). See `docs/SECURITY.md` and `docs/COMPATIBILITY.md`.

- **`keyring` package and `chainpq keyring` subcommands.** A
  password-encrypted on-disk store for chainpq wallet backups, sitting
  beside the existing stateless `chainpq keys` flow. Each entry seals
  the 24-word BIP-39 mnemonic and the optional BIP-39 passphrase under
  a user-chosen key-encryption key (KEK):
  - Cryptographic recipe: Argon2id (KEK → key) → XChaCha20-Poly1305,
    with a per-entry random salt and nonce from `crypto/rand` and the
    entry metadata bound in as additional data. No primitive is
    hand-rolled: both come from `golang.org/x/crypto`, which joins the
    root module as a direct requirement (with `golang.org/x/sys`
    indirect). An earlier unreleased iteration used PBKDF2-HMAC-SHA512
    → AES-256-GCM from the standard library; it never shipped. The
    Security section below records the change and its parameters.
  - On-disk layout: one `<name>.json` file per entry at mode `0600`
    inside a `0700` directory. Default location is
    `$XDG_DATA_HOME/chainpq/keyring/` on Linux/BSD and
    `~/Library/Application Support/chainpq/keyring/` on macOS;
    overridable with `--keyring-dir`.
  - API (`keyring.File`): `Open`, `Store`, `Load`, `Get`, `List`,
    `Delete`, plus a public `Metadata` with its own `MarshalJSON` /
    `UnmarshalJSON` (`"scheme": "ML-DSA-65"` on disk, parsed back to a
    `derivation.Scheme`). Sentinels: `ErrNotFound`, `ErrExists`,
    `ErrBadPassphrase`, `ErrCorrupt`, `ErrNameInvalid`. No error ever
    embeds secret material; a wrong KEK and a tampered ciphertext are
    indistinguishable at the API boundary.
  - CLI subcommands under `chainpq keyring`: `add`, `list`, `show`,
    `sign`, `delete`. The KEK is read from stdin (one line) by default
    or from `--kek-env VAR`, never as a command-line argument.
    `delete` requires `--yes` so a hurried shell completion cannot
    wipe an entry by accident.
  - Quality: new package meets the project gates (per-package
    coverage ≥ 90%, cyclomatic ≤ 6, cognitive ≤ 8), with fuzz
    (`FuzzLoadEntry`, `FuzzName`) and benchmarks
    (`BenchmarkStore`, `BenchmarkLoad`).
  - Docs: new [`docs/KEYRING.md`](docs/KEYRING.md) covers the threat
    model, the cryptographic recipe, the on-disk format, and the
    full subcommand reference; [`docs/CLI.md`](docs/CLI.md) and
    [`README.md`](README.md) updated to reflect the two-group layout.

- **Aptos multisig test hardening (`adapters/aptos/`).** Mirrors the
  threshold-boundary enhancement already applied to Cosmos (PR #35
  CodeRabbit comment) onto the Aptos adapter.
  - `FuzzAssembleMultisigRejectsGarbage` now builds both a 2-of-3 AND a
    1-of-3 from the same members. The 2-of-3 continues to assert
    threshold-only invariants (no panic, no non-nil `Signature` alongside an
    error, no lone signer under a 2-of-3 policy). The 1-of-3 is new: a part
    that successfully assembles DOES meet the threshold, so
    `VerifyOperationMultisig` reaches the per-member ML-DSA-65 verification
    path, and its verdict is compared against the single-key verifier
    `aptos.VerifyOperation` over the same `(pub, op, sig)`. The seed corpus
    now carries a valid member-0 signature over `baseOp`, so the oracle has
    a true==true case alongside the common false==false. A silently skipped
    or weakened signature check — invisible to the threshold guard alone —
    fails this oracle.
  - `FuzzDigestFieldSensitivity` (new) extends `FuzzDigestInvariants`'s
    Sender[0]-only bit-flip check to the full 97-byte BCS-style preimage
    serialize() produces: every byte position maps back onto the Operation
    field it carries, so any field whose bits silently dropped out of the
    digest would surface here as a colliding pair. 4.6M execs/8s locally,
    no findings.
  - `TestMultisigAddressDomainSeparation` (new) pins the invariant that
    `MultisigAddress` actually uses the chainpq-specific
    `"chainpq/aptos/multisig"` domain prefix: the address must not equal
    bare `SHA3-256(mpk.Bytes())`. If the prefix were ever dropped the
    prototype address could collide with a hash someone else happens to
    take over the same bytes — this test fails in that case.

  All gates pass on `adapters/aptos`: gofmt, go vet, golangci-lint,
  gocyclo ≤6, gocognit ≤8, `go test -race`, ≥90% coverage, govulncheck
  clean.

- **`chainpq` CLI (stateless) — `cmd/chainpq`.** New reference command-line
  tool for generating, inspecting, signing, and verifying PQHD v0.1.0 + ML-DSA
  wallets without a keyring. Four subcommands under `chainpq keys`:
  - `new` — generates a fresh 24-word BIP-39 mnemonic, derives the wallet it
    implies under the chosen scope (`--scheme`, `--coin-type`, `--account`,
    `--index`), and prints the mnemonic plus the wallet's public view
    (scheme, PQHD path, fingerprint, hex public key). The mnemonic can be
    written to a mode-0600 file via `--mnemonic-out PATH` (refuses to
    overwrite an existing file) instead of stdout; when printed to stdout it
    is bracketed by a loud warning banner.
  - `show` — restores a wallet from a mnemonic (stdin by default, or
    `--mnemonic-file`) and prints only the public view. Never echoes the
    mnemonic.
  - `sign` — restores a wallet, signs a message (file or stdin), and prints
    the FIPS-204 signature in hex (default) or base64. When both the mnemonic
    and the message come from stdin, the first line is the mnemonic and the
    remainder is the message.
  - `verify` — verifies a signature against a hex-encoded public key, a
    hex-or-base64 signature file, and a message, under `--scheme` and
    optional `--context`. Exits `0` on a valid signature, `3` on a
    cryptographic mismatch, `1`/`2` on runtime or usage errors.

  **Secret handling.** The CLI deliberately never accepts a mnemonic or
  passphrase as a command-line argument — process arguments are visible to
  other local users via `/proc` or `ps`. Mnemonics come from stdin or a file;
  passphrases come from an environment variable named by `--passphrase-env`.
  Error messages never embed secret material. All output and dispatch logic
  lives in `internal/cli/` with `Run(args, stdin, stdout, stderr) int`
  injectable for tests; `cmd/chainpq/main.go` is a three-line entry point.

  **Quality gates.** 42 unit tests cover the subcommand surface, exit-code
  taxonomy, JSON envelopes, hex and base64 round-trips, the entropy-failure
  seam on `keys new`, mnemonic / message split across stdin, passphrase-env
  derivation divergence, and error paths. `internal/cli` reported **90.2%**
  statement coverage when it was added (it has risen since), passes `-race`, `gocyclo -over 6`, `gocognit -over 8`,
  `go vet`, `golangci-lint`, and `govulncheck`. `cmd/chainpq` is a thin shim
  excluded from the per-package coverage threshold the same way `examples/*`
  is; the `Makefile` `cover` target and `scripts/gates.sh` were updated to
  reflect that.

- **COMPATIBILITY.md — threshold multisig subsections for Sui, Aptos, NEAR,
  Solana.** The Cosmos section already documented its native-SDK multisig
  wiring; the four verify-in-Go prototype adapters (Sui, Aptos, NEAR, Solana)
  had shipped their multisig over the core `multisig/` primitive but
  `docs/COMPATIBILITY.md` only mentioned the single-key path for each.
  Added a `### Threshold multisig prototype` subsection to each of those four
  sections, spelling out: the chain-agnostic core primitive it uses, the API
  surface (`NewMultisig` / `SignOperationMember` / `AssembleMultisig` /
  `VerifyOperationMultisig[Parts]` plus the per-chain address helper), the
  no-aggregation consequence (k full signatures + n public keys; 2-of-3 =
  12474 bytes; Solana's 1-of-1 already overflows the ~1232-byte packet and
  `MinTransactionsForMultisig(3, 2) = 11`), each chain's address-hash
  derivation (`SHA-256` for Solana/NEAR, `BLAKE2b-256` for Sui, `SHA3-256`
  for Aptos), the chainpq-specific domain tag that keeps the prototype id
  from colliding with a real chain address, and the explicit verify-in-Go /
  no-on-chain-activation caveat. No code change.
- **Nightly fuzz workflow with corpus caching
  (`.github/workflows/fuzz.yml`).** A new scheduled GitHub Actions workflow
  runs each of chainpq's Go native fuzz targets (46 when the workflow was
  added) for a bounded `FUZZTIME`
  (`30s` by default; configurable via `workflow_dispatch`). One job per
  module (root + nine adapter submodules) discovers Fuzz* targets
  dynamically with `go test -list`, fuzzes each with `go test -fuzz`, and
  persists per-module corpus growth via `actions/cache` keyed on the module
  path. On any new crash the job fails and uploads the full `testdata/fuzz/`
  tree as an artifact (14-day retention) so a maintainer can review the
  discovered input and commit it to the git-tracked corpus. The existing
  per-PR CI (`.github/workflows/ci.yml`) remains unchanged — fuzz runs stay
  off the hot path.
- **`make gates-all` target.** Mirrors CI by running `scripts/gates.sh` from
  the root AND from every `adapters/*` submodule (each with its own
  `go.mod`, so a plain `./...` from the root never walks into them). The
  target fails fast on the first module that misses a gate, which makes it
  the single local command for "did my change still pass gates everywhere
  CI runs them".
- **Resilience, fuzz, and mutation-driven test hardening across every module
  (tests only).** Added Go native fuzz targets and edge-case / idempotency suites
  throughout the root module and all nine `adapters/*`: byte-parser round-trip
  and panic-freedom fuzzing (`Bytes∘Parse == input` for every accepted blob, with
  corpus seeds truncated at each field boundary), digest / address determinism
  and field-sensitivity (domain separation), sign→verify plus one-bit-tamper
  rejection, k-of-n threshold and assemble-order-independence properties, and the
  BIP-39 11-bit pack/unpack round-trip for all 2048 indices. Guided by mutation
  testing (`gremlins`): at the time of this change `multisig` and `mnemonic`
  reached **100%** statement coverage and **100%** mutation efficacy
  (`mnemonic` statement coverage has since settled below that as error-path
  seams were added; `make cover` is the current figure), `derivation` stays 100% / 100%, and
  `experimental/pqhdv010` rises to **95%** efficacy; every adapter keeps its
  ≥94.6% coverage with new invariant assertions rather than line padding. No
  non-test source changed other than the multisig DoS fix above.

- **Solana adapter: ML-DSA-65 k-of-n multisig over the core primitive**
  (`adapters/solana`, new `multisig.go`). Layers the chain-agnostic
  `github.com/Pantani/chainpq/multisig` primitive onto the Solana
  verifier-program prototype: `NewMultisig(threshold, memberPubKeys)` builds the
  member set, `SignOperationMember` signs `Digest(op)`, `AssembleMultisig`
  collects the parts, and `VerifyOperationMultisig` / `VerifyOperationMultisigParts`
  simulate the k-of-n check an on-chain verifier program would run — **entirely
  in Go**, proving nothing about a live Solana cluster, like the single-key path.
  `MultisigAuthority` derives a 32-byte **prototype** authority id with SHA-256
  under a chainpq-specific domain prefix — deliberately NOT a real Solana
  account, PDA, or ed25519 key. Solana is the one chain where the no-aggregation
  size cost is fatal to a single transaction: even a 1-of-1 multisig (1952 + 3309
  = 5261 bytes) overflows the hard ~1232-byte packet (`MaxTransactionBytes`), so
  `MultisigFitsInSingleTransaction` is false for every real member/signer count,
  and `MinTransactionsForMultisig` makes the staging cost concrete (a 2-of-3's
  12474 bytes need 11 packets) — the artifacts must be staged into on-chain
  buffer accounts across many transactions. No new third-party dependency; the
  `adapters/solana` `go.mod` is unchanged. Gate: `adapters/solana` coverage
  98.2% (all multisig funcs 100%), race-clean, 0 lint issues, govulncheck clean.
- **NEAR adapter: ML-DSA-65 k-of-n multisig over the core primitive**
  (`adapters/near`, new `multisig.go`). Layers the chain-agnostic
  `github.com/Pantani/chainpq/multisig` primitive onto the NEAR
  verifier-contract prototype: `NewMultisig(threshold, memberPubKeys)` builds the
  member set, `SignOperationMember` signs `Digest(op)`, `AssembleMultisig`
  collects the parts, and `VerifyOperationMultisig` / `VerifyOperationMultisigParts`
  simulate the k-of-n check a WASM verifier contract would run — **entirely in
  Go**, proving nothing about a live NEAR network, like the single-key path.
  `MultisigAccountIDHash` derives a 32-byte **prototype** identifier with SHA-256
  (NEAR's hash) under a chainpq-specific domain prefix — deliberately NOT a NEAR
  account id or access key, in the same hashed-id form the adapter already uses
  for signer/receiver ids. `EstimateMultisigActionBytes` illustrates the
  no-aggregation size cost (a 2-of-3 is 3×1952 + 2×3309 = 12474 bytes), and
  `MultisigFitsInMaxTxnSize(members, signers, maxTxnBytes)` takes the limit as a
  parameter because NEAR's `max_transaction_size` is a runtime-config value read
  from chain, not pinned. Mirrors the Sui/Aptos multisig adapters (SHA-256 in
  place of their chain hash). No new third-party dependency; the `adapters/near`
  `go.mod` is unchanged. Gate: `adapters/near` coverage 98.1%, race-clean, 0 lint
  issues, govulncheck clean.
- **Aptos adapter: ML-DSA-65 k-of-n multisig over the core primitive**
  (`adapters/aptos`, new `multisig.go`). Layers the chain-agnostic
  `github.com/Pantani/chainpq/multisig` primitive onto the Aptos verifier-module
  prototype: `NewMultisig(threshold, memberPubKeys)` builds the member set,
  `SignOperationMember` signs `Digest(op)`, `AssembleMultisig` collects the
  parts, and `VerifyOperationMultisig` / `VerifyOperationMultisigParts` simulate
  the k-of-n check a Move module would run — **entirely in Go**, proving nothing
  about a live Aptos network, like the single-key path. `MultisigAddress`
  derives a 32-byte **prototype** identifier with SHA3-256 under a
  chainpq-specific domain prefix (deliberately NOT Aptos's real multisig
  authentication-key scheme), and `EstimateMultisigTxnBytes` /
  `MultisigFitsInMaxTxnSize` illustrate the no-aggregation size cost (a 2-of-3 is
  3×1952 + 2×3309 = 12474 bytes). Mirrors the Sui multisig adapter (SHA3-256 in
  place of BLAKE2b-256). No new third-party dependency; the `adapters/aptos`
  `go.mod` is unchanged. Gate: `adapters/aptos` coverage 98.3%, race-clean, 0
  lint issues, govulncheck clean.
- **Sui adapter: ML-DSA-65 k-of-n multisig over the core primitive**
  (`adapters/sui`, new `multisig.go`). Layers the chain-agnostic
  `github.com/Pantani/chainpq/multisig` primitive onto the Sui verifier-module
  prototype so several ML-DSA-65 members jointly authorize one `Operation`:
  `NewMultisig(threshold, memberPubKeys)` builds the member set,
  `SignOperationMember` produces each member's signature over `Digest(op)`,
  `AssembleMultisig` collects them, and `VerifyOperationMultisig` /
  `VerifyOperationMultisigParts` simulate the k-of-n check a Move module would
  run — **entirely in Go**, proving nothing about a live Sui network, exactly
  like the single-key path. `MultisigAddress` derives a 32-byte **prototype**
  identifier under a chainpq-specific domain tag (deliberately NOT Sui's real
  weighted-multisig address scheme), and `EstimateMultisigTxnBytes` /
  `MultisigFitsInMaxTxnSize` illustrate the no-aggregation size cost (a 2-of-3 is
  3×1952 + 2×3309 = 12474 bytes). No new third-party dependency; the
  `adapters/sui` `go.mod` is unchanged. First adapter to adopt the shared
  multisig primitive. Gate: `adapters/sui` coverage 98.4%, race-clean, 0 lint
  issues, govulncheck clean.
- **Chain-agnostic k-of-n ML-DSA multisig primitive** (new core package
  `multisig/`). `New(threshold, members)` composes independent chainpq ML-DSA
  members (any of ML-DSA-44/65/87, possibly mixed) into a `PubKey`; `Assemble`
  gathers the members' signatures over a shared message into a `Signature`; and
  `Verify` / `VerifyParts` run k-of-n verification via the `signature` package —
  every present member signature must verify **and** the signer count must reach
  the threshold. `New` validates the member set (non-empty, threshold in
  `[1, n]`, distinct members, public-key length matching each scheme) and
  preserves member order, which fixes the deterministic, order-sensitive
  canonical encoding (`PubKey.Bytes` / `ParsePubKey`, `Signature.Bytes` /
  `ParseSignature`, round-tripping) that an adapter folds into its own
  chain-specific digest. `ErrThresholdNotMet` is distinct from
  `chainpq.ErrVerification` so callers can tell "too few signers" from "a bad
  signature". **Honest scope:** ML-DSA (FIPS 204) has no native signature
  aggregation, so a multisig is a collection of independent per-member
  signatures (the `Signature` grows linearly with the signer count), not a
  single aggregate; the package verifies **entirely in Go** and makes no
  on-chain claim. It is the reusable building block for the chains with no native
  ML-DSA multisig to lean on (Sui, Aptos, NEAR, Solana, …); the Cosmos adapter
  does **not** use it (it wires members into the SDK's own native multisig). Also
  adds `signature.Sizes(scheme)` returning the FIPS public-key/signature byte
  lengths (read from `crypto/mldsa`, not hand-copied) for member validation.
  Gate: `multisig` coverage 92.9%, `signature` 100%; root `go.mod`/`go.sum`
  unchanged. See `docs/ROADMAP.md` (Multisig / aggregation).
- **Cosmos adapter: ML-DSA-65 threshold multisig wiring** (`adapters/cosmos`,
  new `multisig.go`). `NewMultisigPubKey(threshold, memberPubs)` composes chainpq
  ML-DSA-65 members into the Cosmos SDK's native
  `cosmos.crypto.multisig.LegacyAminoPubKey`; `MultisigAccountAddress` /
  `MultisigBech32Address` derive the multisig account address via the SDK's own
  `LegacyAminoPubKey.Address()` (`AddressHash` over the legacy-amino bytes =
  `SHA256(amino-bytes)[:20]` — the same truncated-SHA256 family as the single-key
  path but over a different preimage, sensitive to both the member set and its
  order, and **distinct** from the single-key `SHA256(pub)[:20]` over the raw
  pubkey); `AssembleMultisig`
  gathers member signatures (named by public key, supplied in any order) into a
  `MultiSignatureData`; and `VerifyMultisig` / `VerifyMultisigParts` run k-of-n
  verification through the SDK's `VerifyMultisignature` (empty FIPS 204 context
  per member, matching `mldsa65.PubKey.VerifySignature`). The pinned cosmos-sdk
  v0.55.2 already registers `*mldsa65.PubKey` in its amino/proto codecs and
  handles it in the ante-handler gas consumer, so this is **pure wiring over the
  SDK's own code — no SDK change**. Input is validated before the SDK's panicking
  constructor (empty set, out-of-range threshold, duplicate members,
  wrong-length keys). **Honest scope:** ML-DSA (FIPS 204) has no signature
  aggregation, so a multisig is a k-of-n collection of independent 3309-byte
  signatures (the blob grows linearly with the number of signers), not a single
  aggregate; and, as with the single-key address work, no live Cosmos chain
  activates ML-DSA-65 accounts, so this is composition/format parity, not
  on-chain activation. Gate: `adapters/cosmos` package coverage 96.0%,
  race-clean, 0 lint issues; `go.mod` gains two indirect deps pulled in by the
  multisig codec path. See `docs/ROADMAP.md` (Multisig / aggregation).
- **Project governance, repository metadata, and PR-convention CI.** Added an
  MIT `LICENSE` (the README previously referenced license terms that did not
  exist), `.github/CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` (Contributor Covenant
  2.1), `CODEOWNERS`, a pull-request template, and structured issue forms
  (bug report / feature request) with a config that routes vulnerabilities to
  private reporting. Added two PR-gating workflows — **Semantic PR title**
  (`amannn/action-semantic-pull-request`, enforcing Conventional-Commit PR
  titles) and **Changelog Enforcer** (`dangoslen/changelog-enforcer`, requiring
  a `CHANGELOG.md` entry unless the `skip-changelog` label is applied) — plus a
  Dependabot config covering all ten Go modules and the GitHub Actions
  versions. No library code, dependency, or `go.mod` changed.
- **Cosmos adapter: ML-DSA-65 account-address derivation + multi-version
  parity** (`adapters/cosmos`, new `adapters/cosmos-next`). `AccountAddress(pub)`
  and `Bech32Address(pub, hrp)` derive a Cosmos account address from a 1952-byte
  ML-DSA-65 public key using the SDK's **own** `mldsa65.PubKey.Address()` — the
  exact formula, read off the pinned v0.55.2 source, is `SHA256(pubkey)[:20]`
  (CometBFT `tmhash.SumTruncated`, the ed25519-style legacy scheme — **not** the
  ADR-028 `address.Hash` double-hash, which `mldsa65.PubKey.Address` does not
  use). Bech32 uses the SDK's own `types.Bech32ifyAddressBytes` (any HRP; only
  the empty prefix is rejected, via `ErrEmptyHRP`). A golden address for xi case
  0 is pinned and cross-checked against an independent stdlib `SHA256(pub)[:20]`.
  A second module `adapters/cosmos-next` pins cosmos-sdk **v0.55.1** (the only
  other released SDK exposing `crypto/keys/mldsa65`) and re-runs the keygen /
  both-direction cross-verify / tamper / empty-context / address-golden suite; a
  build-info test asserts the linked SDK really is v0.55.1. **Honest scope:**
  v0.55.1 and v0.55.2 ship a byte-identical mldsa65 over the identical
  cometbft→circl backend, so cosmos-next proves API/release stability, not a
  second independent cipher; and no live Cosmos chain activates ML-DSA-65
  accounts, so this is derivation parity, not on-chain activation. Both modules'
  gates pass (coverage 93.6% / 95.8%, 0 lint issues, govulncheck clean: 0 called,
  same 3 uncalled transitive IDs); root `go.mod`/`go.sum` unchanged. New CI step
  `Gates — adapters/cosmos-next`. See `docs/COMPATIBILITY.md`.
- **Sui Move-verifier-module prototype adapter** (`adapters/sui`). A new isolated
  Go module signs and verifies ML-DSA-65 (FIPS 204) over a BLAKE2b-256,
  intent-prefixed digest built from a minimal `Operation` whose fields mirror a
  subset of a Sui `TransactionData` (`Intent`, `Sender`, `GasBudget`, `GasPrice`,
  `Epoch`, `PayloadHash`), integers little-endian to mirror BCS, simulating what a
  Move verifier module would check. The 3-byte `Intent` prefix is Sui's real
  format ({0,0,0} = TransactionData/V0/Sui); BLAKE2b-256 is Sui's native
  transaction-digest hash, taken from `golang.org/x/crypto/blake2b` and kept out
  of the core `go.mod` as the Ethereum adapter keeps keccak256 out. `EstimateTxnBytes`
  / `FitsInMaxTxnSize` show the 5261-byte pubkey+sig **fits** Sui's 128 KiB
  `max_tx_size_bytes` default (like Aptos, unlike Solana) yet is ~82× ed25519's
  64-byte signature. **Brutally honest scope:** Sui accounts use
  ed25519/secp256k1/secp256r1, not ML-DSA; ML-DSA verification would only be
  possible inside a Move module, never in native tx authentication; there is no
  native on-chain ML-DSA verification on Sui; the intent prefix is real but the
  payload after it is a prototype encoding (pinned golden vector), **not** Sui's
  real BCS `TransactionData` (`PayloadHash` stands in for the programmable-
  transaction kind); `Sender` is opaque (no address derivation parity);
  verification is Go-only and implies no consensus compatibility. Full gate passes
  (coverage 96.9%, 0 lint issues, govulncheck clean); core `go.mod`/`go.sum`
  unchanged. See `docs/COMPATIBILITY.md`.
- **Aptos Move-verifier-module prototype adapter** (`adapters/aptos`). A new
  isolated Go module signs and verifies ML-DSA-65 (FIPS 204) over a SHA3-256,
  domain-separated digest built from a minimal `Operation` whose fields mirror a
  subset of an Aptos `RawTransaction` (`ChainID`, `Sender`, `SequenceNum`,
  `PayloadHash`, `MaxGasAmount`, `GasUnitPrice`, `ExpirationTimestampSecs`),
  integers little-endian to mirror BCS, simulating what a Move verifier module
  would check. `crypto/sha3` is in the Go standard library (since Go 1.24), so
  the module adds **no** third-party dependency and the core `go.mod` is
  unchanged. `EstimateTxnBytes` / `FitsInMaxTxnSize` illustrate that the
  5261-byte pubkey+signature **fits** Aptos's 64 KiB `max_transaction_size_in_bytes`
  default (unlike Solana's ~1232 B cap) yet is ~82× ed25519's 64-byte signature.
  **Brutally honest scope:** Aptos accounts use ed25519/multi-ed25519/secp256k1,
  not ML-DSA; ML-DSA verification would only be possible inside a Move module,
  never in native tx authentication; there is no native on-chain ML-DSA
  verification on Aptos; the digest is a chainpq prototype encoding (pinned to a
  golden vector), **not** Aptos's real `APTOS::RawTransaction` signing message
  (chainpq uses its own domain string and an outer hash, and `PayloadHash` stands
  in for a real `TransactionPayload`); `Sender` is opaque (no auth-key derivation
  parity); verification is Go-only and implies no consensus compatibility. Full
  gate passes (coverage 97.2%, 0 lint issues, govulncheck clean); core
  `go.mod`/`go.sum` unchanged. See `docs/COMPATIBILITY.md`.
- **NEAR verifier-contract prototype adapter** (`adapters/near`). A new isolated
  Go module signs and verifies ML-DSA-65 (FIPS 204) over a SHA-256,
  domain-separated digest built from a minimal NEAR `Operation` (`NetworkID`,
  `SignerIDHash`, opaque `PublicKey`, `Nonce`, `ReceiverIDHash`, `BlockHash`,
  `ActionsHash`), with the nonce little-endian per Borsh. Variable-length account
  and network ids are carried as their SHA-256 hashes (`HashAccountID`,
  `HashNetworkID`) to keep the signed preimage fixed-size. SHA-256 comes from the
  Go standard library (`crypto/sha256`) — **no** NEAR SDK and **no** third-party
  dependency, so the core `go.mod` is unchanged. `EstimateActionBytes`
  illustrates the pubkey+sig footprint (ML-DSA-65 5261 B vs NEAR's 64-byte
  ed25519 signature — a byte count, not gas). Mirrors the Solana adapter's
  scheme guard: `SignOperation` requires `key.Scheme() == derivation.MLDSA65`
  after the nil check and returns a wrapped `chainpq.ErrUnsupportedScheme`
  otherwise, with a table-driven test over ML-DSA-44/87. **Brutally honest
  scope:** NEAR access keys are ed25519/secp256k1, so ML-DSA is not a native key
  type; ML-DSA verification is possible only inside a WASM contract (none
  deployed); the digest is a prototype encoding, **not** the SHA-256 of a real
  Borsh-serialized NEAR `Transaction`; account ids are opaque hashes with no
  address/derivation parity; verification is Go-only and implies no consensus
  compatibility. Full gate passes (coverage 96.4%, 0 lint issues, govulncheck
  clean); core `go.mod`/`go.sum` unchanged. See `docs/COMPATIBILITY.md`.

- **Bitcoin purely-illustrative prototype adapter** (`adapters/bitcoin`). A new
  isolated Go module signs and verifies ML-DSA-65 (FIPS 204) over a
  domain-separated 32-byte digest built from a minimal spend-authorization
  `Operation` (`NetworkMagic`, `PrevTxID`, `PrevVout`, `ScriptHash`, `Amount`,
  `Sequence`, `LockTime`) with integers little-endian. The digest reuses the real
  **BIP-340 tagged-hash construction** (`sha256(sha256(tag)||sha256(tag)||m)`)
  under a chainpq tag `chainpq/bitcoin/op`, computed with the standard library's
  `crypto/sha256` only — **no** Bitcoin library and **no** third-party
  dependency, so the core `go.mod` is unchanged. `SignOperation` requires
  `key.Scheme() == derivation.MLDSA65` (mirroring the Solana/Ethereum guard, as
  `MLDSA65Key` aliases the multi-scheme `Key`). `EstimateWitnessBytes` illustrates
  the pubkey+sig footprint (ML-DSA-65 5261 B vs a 64-byte BIP-340 Schnorr
  signature — a byte count, not a weight). **Brutally honest scope:** Bitcoin
  Script has **no** ML-DSA opcode and **no** way to verify ML-DSA on any network;
  on-chain verification would need a new soft-fork opcode (a hypothetical
  `OP_CHECKMLDSA`) or a nonexistent covenant; the output **cannot be spent**
  anywhere; the digest is a prototype (**not** a real BIP-143/BIP-341 sighash);
  fields are opaque (no address/derivation parity); verification is Go-only and
  implies no consensus compatibility. Full gate passes (coverage 97.4%, 0 lint
  issues, govulncheck clean); core `go.mod`/`go.sum` unchanged. See
  `docs/COMPATIBILITY.md`.
- **Substrate / Polkadot signed-extrinsic prototype adapter** (`adapters/
  substrate`). A new isolated Go module signs and verifies ML-DSA-65 (FIPS 204)
  over a SCALE-ordered signed payload (`GenesisHash`, `SpecVersion`,
  `TransactionVersion`, opaque `Signer`, `Nonce`, `Tip`, `MortalityEra`,
  `BlockHash`, `CallHash`) with integers little-endian, replicating
  `sp_runtime`'s rule of signing `blake2_256(payload)` when the payload exceeds
  256 bytes. blake2-256 (Substrate's native hash) comes from
  `golang.org/x/crypto/blake2b`, kept out of the core `go.mod` as the Ethereum
  adapter keeps keccak256 out. `EstimateExtrinsicBytes` illustrates the
  pubkey+sig footprint (ML-DSA-65 5261 B vs sr25519 96 B — a byte count, not a
  weight). **Brutally honest scope:** `MultiSignature` has no ML-DSA variant, so
  nothing is injectable without a runtime/type change; there is no native
  on-chain ML-DSA verification on Polkadot/Kusama; the payload carries a fixed
  `CallHash` (not a real extrinsic); `Signer` is opaque (no derivation/SS58
  parity); verification is Go-only and implies no consensus compatibility. Full
  gate passes (coverage 97.6%, 0 lint issues, govulncheck clean); core
  `go.mod`/`go.sum` unchanged. See `docs/COMPATIBILITY.md`.
- **Solana verifier-program prototype adapter (`adapters/solana`).** A new,
  isolated Go submodule that signs and verifies an ML-DSA-65 (FIPS 204)
  signature over a SHA-256, domain-separated digest built from a minimal
  `Operation` (`GenesisHash`, `Program`, `Signer`, `Nonce`, `MessageHash`),
  simulating what an on-chain verifier program would check. It depends only on
  the standard library (`crypto/sha256`) and chainpq's `signature` package — no
  Solana SDK, no third-party dependency — so the core `go.mod` is unchanged.
  `EstimateInstructionBytes` / `FitsInSingleTransaction` illustrate that the
  5261-byte pubkey+signature does not fit Solana's ~1232-byte transaction limit
  and must be staged into accounts. Like the Ethereum adapter it is a **Go-only
  prototype**, not a protocol change: standard ed25519 accounts do not accept
  ML-DSA and no on-chain ML-DSA verification exists on Solana. The digest is a
  chainpq prototype encoding (pinned to a golden vector), not a standard and not
  Solana's off-chain message format. CI runs the full gate suite on the module;
  see [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) for the full caveats.
- **Registry-pin regression test for all three ML-DSA schemes.** Adding
  ML-DSA-44 (200) and ML-DSA-87 (202) left their registry metadata asserted
  nowhere — only ML-DSA-65 (201) had a pin. New `testdata/pqhd-v0.1.0/
  registry-200.json` and `registry-202.json` mirror the pinned entries, and
  `derivation.TestRegistryPin` is now table-driven over 200/201/202, asserting
  index / name / family / OID (NIST CSOR `…3.4.3.17/.18/.19`) / security
  category (2/3/5) / status / `output_bytes` / app against both the on-disk
  files and the `derivation.Scheme` constants. Editing any pinned field, or
  drifting a `Scheme` constant off its registry index, now fails CI — extending
  DERIVATION.md's "STOP and re-pin" rule to every active scheme.
- **`xi`-seed invariant test.** The `signature` package now states its accepted
  seed length as a local `xiLen = 32` (the PQHD registry `output_bytes`) rather
  than borrowing `mldsa.PrivateKeySize`, with `TestXiLenMatchesBackend`
  asserting the two stay numerically equal. A backend seed-size change would now
  fail CI instead of silently redefining chainpq's public seed contract.
- **ML-DSA-44 (scheme 200) and ML-DSA-87 (scheme 202).** chainpq now derives,
  signs, and verifies with all three active PQHD ML-DSA parameter sets, not just
  ML-DSA-65. `derivation.MLDSA44`/`MLDSA87` join `MLDSA65` and are accepted by
  `Params.Validate`. No new dependency: the 32-byte `xi` seed and the
  `crypto/mldsa` API are identical across parameter sets; only the param-set
  selection and the resulting key/signature sizes change (ML-DSA-44: 1312-byte
  key, 2420-byte signature; ML-DSA-87: 2592 / 4627).
- **Scheme-parameterized `signature` API.** New `signature.NewFromSeed(scheme,
  xi)`, `signature.Verify(scheme, …)`, the scheme-tagged `Key` type, and
  `(*Key).Scheme()`. The ML-DSA-65 helpers (`NewMLDSA65FromSeed`,
  `VerifyMLDSA65`, and `MLDSA65Key`, now an alias for `Key`) are retained as
  thin wrappers, so existing callers and the adapters are unchanged.
- **Scheme-aware derivation and wallet.** `pqhdv010.DeriveSeed` is the
  scheme-generic derivation entry point (`DeriveMLDSA65Seed` is retained and
  delegates to it); `wallet.Create`/`Restore` build a key for the scheme named
  in their `Params`, and `(*Wallet).Scheme()` reports it.
- **Hand-rolled BIP-32 assurance (fuzzers + focused review).** The in-tree
  CKDpriv in `experimental/pqhdv010/bip32.go` (which replaced
  `btcutil/hdkeychain`) now has two white-box fuzzers with a persisted corpus —
  `FuzzDeriveNode` (full `newMaster → deriveHardened → combine` walk) and
  `FuzzCombine` (the `parse256(Il) + k_par mod n` scalar add) — asserting it
  never panics, never emits an invalid/zero/out-of-range child, and is
  deterministic. A focused correctness and secret-handling review is recorded in
  [docs/ASSURANCE.md](docs/ASSURANCE.md) and linked from DEPENDENCIES.md.
- **`(*Wallet).Verify`.** The wallet now has a verify counterpart to `Sign`:
  `w.Verify(message, sig, opts)` checks a signature against the wallet's own
  public key for its scheme, returning `chainpq.ErrWalletDestroyed` on a
  destroyed wallet and `chainpq.ErrVerification` on a bad signature. Callers no
  longer need to reach into `signature.Verify`/`VerifyMLDSA65` and track the
  public key separately; the README and `sign-message` example use it.
- **Vector coverage for all three schemes.** The PQHD vector oracle now runs
  over `200.json`/`201.json`/`202.json` (9 cases each), asserting both `xi`
  byte-parity and the full keygen oracle (`sha256(public key)` against the
  pinned `public_key_sha256`), and the file headers are pinned to the scheme
  constants. Sign/verify round-trips and the FIPS-encoded sizes are asserted per
  scheme in the `signature` and `wallet` tests.
- **Registry pin-regression test.** `derivation` now reads
  `testdata/pqhd-v0.1.0/registry-201.json` and asserts the pinned ML-DSA-65
  metadata (index / name / family / OID / security category / status /
  output_bytes / app) against the `derivation.MLDSA65` constant, turning
  DERIVATION.md's "STOP and re-pin" rule into an executable gate: editing any
  pinned registry field now fails the suite.
- **Persisted derivation fuzz corpus.** `FuzzDeriveMLDSA65Seed` now ships a
  committed seed corpus under
  `experimental/pqhdv010/testdata/fuzz/FuzzDeriveMLDSA65Seed/`, so the three
  fuzzers (`mnemonic`, `signature`, `pqhdv010`) are symmetric and the
  "extended fuzzing with persisted corpus" claim is literal for the most
  security-sensitive fuzzer.

### Changed

- **Cosmos adapter verification is now error-only, matching the core
  `signature.Verify` convention.** `cosmos.VerifyWithCosmos` and
  `cosmos-next.Verify` returned `(bool, error)` with the verdict carried in the
  `bool` and a `nil` error for a well-formed-but-invalid signature. Every other
  verifier in chainpq (`signature.Verify`, `VerifyMLDSA65`, `VerifyMultisig`,
  the adapter `multisig.Verify` wrappers) is error-only — `nil` means valid — so
  an integrator reusing the dominant `if err == nil { accept }` idiom would have
  accepted an invalid signature. Both functions now return a single `error`:
  `nil` when the signature is valid, a wrapped `ErrInvalidPubKey` for a
  wrong-length key, and the new `ErrVerification` sentinel when a well-formed key
  rejects the signature. Regression tests assert a correct-length wrong signature
  yields `ErrVerification` (never `nil`). This is a breaking API change, confined
  to the two experimental Cosmos adapter modules, and removes a
  verification-bypass footgun.

- **Platform position stated and enforced: the keyring is Linux, macOS, and
  BSD only; the module builds everywhere.** The root module did not compile
  for Windows (`keyring` called `syscall.Flock` unconditionally), and no
  document named a supported platform. The lock now lives in
  `keyring/platform_unix.go`; on every other operating system
  `keyring/platform_other.go` compiles and `keyring.Open` returns the new
  `keyring.ErrUnsupportedPlatform`, because the `0700`/`0600` guarantees and
  the `flock`-serialized audit log rest on Unix semantics. `README.md` and
  `docs/KEYRING.md` state the position. The library packages are pure Go and
  build on every `GOOS`.


- **ROADMAP / SECURITY multisig narrative reframed to match shipped reality.**
  `docs/ROADMAP.md` placed the multisig story under *Near-term (candidates)*
  with text that only acknowledged Cosmos and dismissed other chains as
  "contract-level there"; in fact a chain-agnostic `multisig/` primitive and
  **five** adapter bridges have shipped — Cosmos natively over
  `LegacyAminoPubKey`, and verify-in-Go prototypes on Sui, Aptos, NEAR, and
  Solana over the core primitive. The *Alpha scope (done)* section now carries
  a dedicated Threshold-multisig bullet enumerating all five bridges, their
  address-hash choices (SHA3-256 for Aptos, SHA-256 for Sui/NEAR/Solana), the
  no-aggregation consequence (linear-size k-of-n *collection* of signatures),
  and the explicit caveat that the four verify-in-Go bridges are integration
  prototypes with no on-chain activation. The *Near-term* bullet is tightened
  to what remains forward-looking: true signature aggregation is out of scope,
  and real (non-Cosmos) on-chain multisig would be a contract-level affair
  blocked on both the hard gate and each chain's own PQ plans.
  `docs/SECURITY.md` *Out of scope* list adds Aptos to the previously
  "Sui / NEAR / Solana" enumeration, matching the shipped set. No code change.
- **PR #36 review response — FIPS toolchain floor, banner `GOFIPS140` value,
  and README native-key status corrected.** CodeRabbit flagged that `doc.go`,
  `docs/ROADMAP.md`, and `docs/COMPATIBILITY.md` listed Go 1.26.12 among the
  officially certified toolchains, but chainpq requires Go 1.27+ (`go.mod` is
  pinned to `go 1.27` and `crypto/mldsa` is new in Go 1.27), so Go 1.26.12
  cannot build chainpq even though its 1.26.0 FIPS module is validated — the
  three docs now floor the certified toolchain list at **Go 1.27.5 / 1.28+**
  and spell out the `crypto/mldsa` reason. The `examples/create-wallet` and
  `examples/sign-message` banners now specify `GOFIPS140=v1.26.0` rather than
  a bare `GOFIPS140`, matching the validated-module selector. The README
  "Limits" bullet no longer claims that none of the Go-only prototype chains
  accepts ML-DSA natively: it now notes NEAR's mainnet NEP-645 and Sui's
  devnet/testnet flag-`0x07` native ML-DSA-65 while keeping the "each
  adapter still verifies in Go, not on-chain" caveat intact. The e2e banner
  assertion in `e2e/e2e_test.go` was updated to the new FIPS-primitive text
  (the old "Keys are unaudited and not FIPS-certified" sentence was removed
  in the PR 1 banner uplift, so CI was red on the stale substring). No
  behavior change.
- **`adapters/cosmos` multisig test now actually exercises the two-`%w`
  wrapper in `VerifyMultisig`.** A first attempt added an `errors.Unwrap`
  assertion to `TestVerifyMultisigPartsSurfacesAssemblyError`, but that test's
  non-member input is rejected one step earlier (at the `memberIndex` check,
  wrapped with a single `%w`), so the assertion passed trivially on the
  sentinel itself and never reached the two-`%w` branch at all. Replaced with
  `TestVerifyMultisigWrapsSDKCause`, which assembles valid member signatures
  over one message and verifies against a different message: that drives the
  SDK's `LegacyAminoPubKey.VerifyMultisignature` to reject the parts, which
  is the branch that hits `fmt.Errorf("%w: %w", ErrMultisigVerification,
  sdkErr)`. The test uses the `Unwrap() []error` form (Go 1.20+ multi-wrap)
  to confirm BOTH the sentinel and the SDK cause are in the wrapped slice —
  a real guard against a future accidental regression to `%v`.
  `TestVerifyMultisigPartsSurfacesAssemblyError` was restored to its focused
  "assembly error passthrough" claim. No wire-format or API change.
- **`docs/COMPATIBILITY.md` toolchain-table Required floor matches `go.mod`.**
  The Required column previously read "1.27.4+", which did not match
  `go.mod`'s `go 1.27`. Required is now "1.27 (per `go.mod`)"; `go1.27.4`
  remains the Phase 6 verified environment column.
- **`docs/COMPATIBILITY.md` caveats corrected for upstream native ML-DSA (Sui,
  NEAR) and BIP-360 (Bitcoin).** The Sui and NEAR sections asserted ML-DSA was
  "not a native key type" and verifiable only inside a Move module / WASM
  contract; that is now out of date. Sui added **native ML-DSA-65** account
  authentication (flag `0x07`) on devnet and testnet (mainnet targeted Q1 2027,
  not live), and NEAR shipped **native ML-DSA-65 access keys** on mainnet
  (v2.13 / NEP-645) — both the parameter set chainpq emits. The sections now say
  so while keeping every adapter caveat that is still true (each adapter verifies
  off-chain in Go, submits no real transaction, and has no derivation/address
  parity). The Bitcoin section names **BIP-360 ("QuBit")** as the live
  post-quantum effort and records that it does **not** add an ML-DSA verification
  opcode, so "cannot be spent on any network" stands. `docs/ROADMAP.md`'s
  per-chain scheme-alignment table is reconciled to match: NEAR moves into the
  ML-DSA-65 **convergent** row (it was filed under "Falcon under consideration"),
  giving **three** convergence points — Cosmos, NEAR, Sui. Verified against public
  reporting 2026-12-07; confirm against the chains' primary release notes before
  relying on protocol-version specifics.
- **`docs/COMPATIBILITY.md` + `docs/DEPENDENCIES.md` document the Cosmos
  threshold-multisig surface.** The merged multisig wiring
  (`adapters/cosmos/multisig.go`) was tested and in the CHANGELOG/ROADMAP but
  absent from the compatibility doc the README cites as "what is actually
  tested." The Cosmos section now covers the API (`NewMultisigPubKey`,
  `AssembleMultisig`, `VerifyMultisig(Parts)`, `MultisigAccountAddress`), the
  no-aggregation/linear-size reality of k-of-n ML-DSA-65, and — importantly —
  that the multisig address is derived from a **different preimage** than the
  single-key one (same truncated-SHA256 family, no RIPEMD160):
  `LegacyAminoPubKey.Address()` = `SHA256(legacy-amino bytes)[:20]`, versus the
  single-key `SHA256(pubkey)[:20]` over the raw ML-DSA-65 public key.
  `DEPENDENCIES.md` notes the `crypto/keys/multisig` usage (same module, no new
  third-party dependency).
- **`docs/COMPATIBILITY.md` Bitcoin section cites BIP-360 Security
  Considerations.** The BIP-360 paragraph now explicitly notes that the
  proposal's own Security Considerations section states it **does not
  introduce a post-quantum signature scheme**, and that the companion
  migration-timeline proposal `BIP-361` is itself Draft. The existing
  "no ML-DSA verification opcode" fact is kept; nothing else about the
  Bitcoin adapter changes.
- **`docs/DEPENDENCIES.md` surfaces the three Cosmos `govulncheck` advisory
  IDs.** The Cosmos/Cosmos-next paragraph previously said "the 3 entries
  each" without listing them, so a supply-chain reviewer had to cross
  `docs/COMPATIBILITY.md`. The three entries (`GO-2025-3442` cometbft
  blocksync DoS; `GO-2023-1881` and `GO-2023-1821` `x/crisis` ConstantFee
  / chain-halt; all **not called** by either adapter) are now re-tabulated
  in-place so the dependency doc is self-contained.
- **`adapters/cosmos/multisig.go` wraps the inner SDK error with `%w` in
  addition to the sentinel.** Two `fmt.Errorf("%w: … %v", sentinel, …, err)`
  sites — `AddSignatureFromPubKey` and the `VerifyMultisignature` path —
  dropped the inner SDK error from `errors.Is` / `errors.As` reachability.
  Go 1.20+ supports multiple `%w` verbs, so both sites now use `%w` for
  both errors (sentinel + inner SDK error), preserving the existing wrapping
  behaviour while letting downstream callers introspect the SDK's own error.
  No wire-format or API change; the sentinel chosen for `errors.Is` is
  unchanged. The SDK errors wrapped here are structural (member mismatch,
  signature-count mismatch) and carry no secret material.
- **Native-ML-DSA uplift propagated to adapter Go docs, root `doc.go`, and
  example banners.** `docs/COMPATIBILITY.md` and `docs/ROADMAP.md` were
  already corrected for NEAR mainnet (NEP-645 Final, nearcore 2.13) and Sui
  devnet/testnet (mainnet targeted Q1 2027), but the adapter Go doc comments
  in `adapters/near/near.go`, `adapters/sui/sui.go`, and both chains'
  `multisig.go` package docs still said there was "no native on-chain ML-DSA
  verification" there, which is no longer accurate. `doc.go` and the
  `examples/create-wallet` / `examples/sign-message` banners still said
  chainpq is "neither FIPS-certified nor audited" without noting that the
  ML-DSA primitive runs inside the CMVP-validated Go Cryptographic Module
  (FIPS 140-3 cert #5581) under `GOFIPS140` on an officially certified
  toolchain. All of those are now reconciled with the already-corrected
  prose in `COMPATIBILITY.md`, `ROADMAP.md`, and `SECURITY.md`. No behaviour
  change; each adapter still verifies off-chain in Go and makes no on-chain
  claim.
- **`docs/SECURITY.md` out-of-scope list brought in line with the shipped
  multisig surface.** The "ML-KEM / key establishment, SLH-DSA, multisig,
  and aggregation" bullet listed multisig as out of scope, but k-of-n
  threshold multisig has been wired on Cosmos (native SDK scheme) and on
  Sui / NEAR / Solana (chainpq core `multisig/` primitive) for a while. The
  bullet now only lists what is genuinely out of scope (ML-KEM, SLH-DSA, and
  native signature aggregation) and references `COMPATIBILITY.md` for the
  multisig surface. ML-DSA (FIPS 204) has no native signature aggregation,
  so true aggregation remains out of scope.
- **`docs/COMPATIBILITY.md` Go-version rationale corrected.** The toolchain
  row claimed `crypto/mldsa` "has been in the stdlib since Go 1.26";
  `crypto/mldsa` is actually a new package in the **Go 1.27** release
  notes. The 1.27.4 floor is now described as the first patch after that
  addition, bringing the Go 1.27.4 toolchain's FIPS 140-3 module v1.26.0.
- **Cosmos "two SDK versions" narrative reframed to "two independent Go
  module graphs".** `docs/ROADMAP.md`, `docs/DEPENDENCIES.md`,
  `docs/COMPATIBILITY.md`, `README.md`, and `.github/workflows/ci.yml` still
  described `adapters/cosmos-next` as pinning `cosmos-sdk v0.55.1` to prove
  multi-version parity, but both Cosmos adapter modules currently pin the same
  release (`v0.55.2`, the latest exposing `crypto/keys/mldsa65`). The second
  module instead exercises **API / release stability through a second,
  independent Go module graph**; when a newer SDK release adds
  `crypto/keys/mldsa65`, `adapters/cosmos` will move first while
  `adapters/cosmos-next` holds the previous release, re-establishing the
  cross-SDK-version matrix. Wording updated everywhere the stale claim
  appeared; no code change.
- **FIPS framing corrected to match the now-CMVP-validated Go module.** The flat
  "not FIPS-certified" wording in `README.md`, `docs/ROADMAP.md`, and
  `docs/SECURITY.md` was overbroad: the Go Cryptographic Module behind
  `crypto/mldsa` is CMVP-validated (FIPS 140-3 certificate #5581, covering ML-DSA
  and ML-KEM) and selectable with `GOFIPS140=v1.26.0` on an officially certified
  toolchain (Go 1.26.12 / 1.27.5 / 1.28+; an earlier 1.27.x selects it as
  *in-process*, not certified). The docs now state that the primitive runs
  inside the validated module under that selector and toolchain floor, while
  chainpq's own derivation, wallet, and secret handling remain neither
  FIPS-validated nor independently audited. `docs/COMPATIBILITY.md` gains a
  FIPS-mode build recipe (primitive only; adapters not FIPS-built).
- **Clean-code audit cleanups (internal, no behavior change).**
  `examples/sign-message` now returns errors up to `main` instead of calling
  `log.Fatal` in a helper; `wallet.Create` returns its construction error with
  the same `chainpq:`-namespaced context as `Restore`/`newWallet` (no doubled
  prefix); and the three identical best-effort secret-wipe helpers in `wallet`,
  `mnemonic`, and `experimental/pqhdv010` are consolidated into a new
  module-private `internal/wipe` package (`wipe.Bytes`) with its own test. Adds
  `docs/ASSURANCE.md` recording the audit, findings, and resolutions.

- **Docs accuracy.** `docs/COMPATIBILITY.md` now cites all three
  `registry-200/201/202.json` files (not just `registry-201.json`) as evidence
  that 200/201/202 are `active`, and notes the pin is covered by a regression
  test. `README.md` now states `crypto/mldsa` has been in the stdlib since Go
  1.26 (chainpq's 1.27+ floor is a conservative minimum), matching
  `docs/COMPATIBILITY.md`.
- **Ethereum on-chain caveat refined for EIP-8051.** `docs/COMPATIBILITY.md` now
  distinguishes "no precompile is deployed" from "a **Draft** precompile
  (EIP-8051) is proposed but targets **ML-DSA-44 only**", and is explicit that
  only the *parameter set* aligns with chainpq's new ML-DSA-44 (scheme 200): the
  precompile's expanded-key encoding, fixed-size unframed message, and absence of
  a context input differ from chainpq's FIPS-encoded key and FIPS-framed
  arbitrary-length messages, so keys/messages would need conversion first (and
  ML-DSA-65/87 are out of scope entirely). Adds a pointer to ERC-8517 as the
  validator-key companion of ERC-8499.

- **`signature` key `String()`/`Format` output.** The redacted rendering is now
  `chainpq.Key(<scheme>, <redacted>)` (e.g. `chainpq.Key(ML-DSA-65,
  <redacted>)`) instead of `chainpq.MLDSA65Key(<redacted>)`, so the handle names
  its scheme. It remains fully redacted and leaks no key material.
- **Supply-chain cleanup: removed the `btcd` BIP-32 dependency.** The PQHD path
  is hardened at every level, so the leaf secp256k1 key is derived in-tree
  (`experimental/pqhdv010/bip32.go`) over the standard-library `crypto/hmac` +
  `crypto/sha512`, delegating only the scalar addition modulo the group order to
  the reviewed `decred/dcrd/dcrec/secp256k1/v4` (`ModNScalar`). No curve point
  math is performed and none is hand-rolled. `btcsuite/btcd` and
  `btcsuite/btcd/btcutil` (`hdkeychain`, `chaincfg`) are gone. Derivation output
  is byte-for-byte identical to the previous implementation — verified against
  the pinned PQHD v0.1.0 vectors and every per-layer intermediate.

### Fixed

- **Roadmap next-steps reconciliation (2026-12-08 next-steps harness).** A
  docs-only reconciliation of `docs/ROADMAP.md` with upstream state as of
  2026-12-08 — no code changes, no vector changes, no PQHD pin move. The
  updates: the **Stellar** row moves from blocked to actionable now that
  **CAP-0087** advanced to *Implemented* (assigned to protocol 30) and defines
  Soroban host functions covering ML-DSA-44/65/87 (keeping the
  activation-vs-implementation validator-vote caveat); the **PQHD draft
  tracking** bullet records the 2026-12-08 no-drift re-verification (still
  pinned at `c98c938`, zero release tags) and restates the re-pin rule as one
  coordinated PR; the **BIP-85 alignment** bullet notes that cosmos-sdk
  PR #26872 now derives ML-DSA-65 on chainpq's exact PQHD path as the SDK
  default (still unmerged/unreleased), staging the mnemonic-level parity caveat
  flip for when it ships; and the **ML-KEM** bullet records that `crypto/mlkem`
  (FIPS 203) is now in the standard library, so the backend is no longer a
  blocker — ML-KEM stays out of scope as a product decision. The hard gate is
  unchanged.
- **Docs factual-correction pass (2026-12-08 next-steps harness).** A single
  bundle of seven doc-only corrections reconciling chainpq's documentation
  with upstream reality as of 2026-12-08 — no code changes, no vector
  changes. The corrections are:
  - **`README.md` Go 1.27 wording.** The requirements table said
    "`crypto/mldsa` in the stdlib since Go 1.26; chainpq's 1.27+ floor is a
    conservative minimum", contradicting `doc.go` and `docs/COMPATIBILITY.md`
    (and Go's own release notes, which list `crypto/mldsa` as a new package in
    Go 1.27). The line is now "new in Go 1.27 … Go 1.26 and earlier cannot
    build chainpq."
  - **Sui mainnet enablement wording.** The ROADMAP, COMPATIBILITY, and README
    Sui rows previously said "mainnet targeted Q1 2027." A late-2026 Sui
    mainnet release ships the mldsa65 account-authentication enablement
    building on the earlier devnet/testnet enablements (protocols 139 / ~143);
    on-chain *activation* is a separate step gated on validator adoption of
    the enabling protocol version. Docs now use the hedged wording "a
    late-2026 Sui release ships mainnet enablement; on-chain activation is a
    separate step gated on validator adoption — confirm the live release and
    protocol version against Sui's own release notes before relying on it"
    rather than claiming a specific calendar quarter or declaring the feature
    live.
  - **Aptos AIP number.** The Aptos Improvement Proposal adopting
    SLH-DSA-SHA2-128s is **AIP-137**
    (`aip-137-post-quantum-aptos-accounts-via-slh-dsa-sha2-128s.md` in
    `aptos-foundation/AIPs`; there is no `aip-136.md` — the sequence skips from
    135 to 137). An earlier pass had mistakenly changed this to "AIP-136" after
    the bare path `aips/aip-137.md` returned 404 (the repo names files with long
    slugs, so the bare path never existed); reverted to **AIP-137** across
    `docs/ROADMAP.md` and `docs/COMPATIBILITY.md`, matching what the adapter docs
    already stated. Verified against the live `aptos-foundation/AIPs` directory
    listing (2026-12-08).
  - **NEAR mnemonic-level derivation parity.** `docs/COMPATIBILITY.md`'s NEAR
    section only said "chainpq derives xi via PQHD v0.1.0; NEAR key derivation
    is a different scheme." NEAR's own mnemonic → ML-DSA-65 derivation
    (NEP-649, merged late 2026) is **SLIP-10 HMAC-SHA512** under
    `m/44'/397'/…` with the key string `"ML-DSA-65 seed"` — a different scheme
    from PQHD's BIP-85 / SHAKE256 path, so the same BIP-39 mnemonic yields
    DIFFERENT keys in chainpq vs. a NEAR wallet. Bytes still cross-verify at
    the shared `xi` / public-key level (FIPS 204 agreement), but
    mnemonic-level interoperability is **not** implied. The "No derivation or
    address parity" caveat now states this explicitly; a parallel caveat for
    the Cosmos SDK path has long been documented.
  - **Ethereum EIP-8355 added alongside EIP-8051/8164.** The "Ethereum
    post-quantum (tracking only)" framing in ROADMAP and the EIP-8051
    paragraph in COMPATIBILITY previously treated Ethereum's post-quantum
    story as ML-DSA-44-only. The newer **EIP-8355** ("Post-Quantum Signature
    Precompiles", Draft 2026-07-30) proposes precompiles for all three ML-DSA
    parameter sets at `0x12`/`0x13`/`0x14`, which would in principle cover
    chainpq's ML-DSA-65 as well. The ROADMAP table and the Ethereum section
    now reference EIP-8355 with the caveat that its upstream test vectors
    have been merged and reverted once (key encoding not yet stable); the
    standing decision not to re-point `adapters/ethereum` until an EIP
    reaches Review/Last Call with a stable encoding is unchanged.
  - **`GOFIPS140=v1.0.0` clean-failure note.** `docs/COMPATIBILITY.md`'s FIPS
    section covered the certified vs in-process distinction for the v1.26.0
    module but did not say what happens under `v1.0.0`. The Go v1.0.0
    cryptographic module (cert #4874, the one that pre-dates v1.26.0) does
    not include ML-DSA, so selecting it makes `crypto/mldsa` unavailable at
    runtime and chainpq returns `ErrMLDSAUnavailable` — a clean-failure mode,
    not a silent fallback. The floor FIPS selector for chainpq's ML-DSA path
    remains `v1.26.0`.
  - **Independent reproduction of the pinned PQHD v0.1.0 vectors.**
    `docs/DERIVATION.md` now cites PQHD issue #7 (2026-12-04): a from-spec,
    independent implementation reports reproducing all 162 cases across the
    18 vector files at the pinned commit `c98c938` byte-exact. This is
    external evidence that the pinned vectors are faithfully derivable from
    the spec by a second code path; it is **not** a substitute for the
    independent third-party security audit the hard gate still requires
    before any real-funds use.

  **Scope caveat (ERC-8517).** `docs/COMPATIBILITY.md` previously described
  ERC-8517 as the "validator consensus keys companion" of ERC-8499. The
  precise scope and ERC-8499 relationship of ERC-8517 was not re-verified in
  this pass, so the stronger characterization has been replaced with the
  weaker "an adjacent ERC-8517 is also out of scope here" — a future PR can
  restore the precise relationship once the primary spec has been read.

- **`chainpq keys new --json` encode-failure diagnostic now goes to stderr,
  not stdout.** `writeJSONOrFail` printed its own error to stdout, which
  (a) is the single CLI call site that violated the stderr-for-diagnostics
  convention and (b) corrupted the stdout stream for anyone piping the
  JSON output into a consumer (for example `chainpq keys new --json | jq`).
  The function now takes an explicit `stderr io.Writer`, and the two
  callers (`emitNewFileMode`, `emitNewStdoutMode`) pass it through from
  `runKeysNew`. Behaviour is unchanged on the happy path; the fix matters
  only in the otherwise-unreachable encode-failure branch the existing
  tests already exercise via a `failWriter`-style seam.

- **Keyring CLI write errors now surface as `ExitFail`.** `writeMetadata`,
  `writeMetadataTable`, and `writeSignText` all return and propagate
  their I/O errors; `emitMetadata`, `emitMetadataList`, and
  `signAndEmit` map them to `ExitFail`. Before, a closed stdout (for
  example, a `| head -1` pipeline on `keyring list`) let the command
  return `0` with incomplete output or a missing signature line.
- **Doc fixes from the same review.** `docs/CLI.md` now notes that
  `keys new --mnemonic-out` is the one place the stateless flow
  touches disk (an explicit plaintext backup, not a keyring entry).
  `docs/KEYRING.md` describes the KEK handling faithfully (library
  does not wipe the caller's buffer; `--kek-env` leaves the value in
  the process environment), explicitly states which flag orders are
  supported, replaces the invented `keyring.MustDefaultDir` in the
  programmatic example with `keyring.DefaultDir` + error check, and
  the example now checks the `Store` error before `Load`. The
  `keyring/doc.go` package comment is reworded to match the code:
  callers own and must wipe their own KEK buffer; the library wipes
  the DEK and the sealed plaintext.

- **`docs/COMPATIBILITY.md` adapter sections de-interleaved.** Union-merge damage
  from the concurrent adapter PRs had interleaved the Sui/Aptos and NEAR/Bitcoin
  sections under the wrong headers and triplicated the intro warning block; PR
  #18 repaired the README/ROADMAP lists but not this file. Each adapter section
  is now a single, complete block (facts unchanged, layout reconstructed against
  the adapter sources).
- **Cosmos adapter checks the ML-DSA-65 public-key type assertion.**
  `cosmosPubKeyOf` no longer discards the `ok` result of
  `priv.PubKey().(*mldsa65.PubKey)`; a failed assertion now returns a wrapped
  `ErrUnexpectedPubKeyType` instead of a silent nil, and `SignFromSeed`
  propagates it.
- **`docs/DEPENDENCIES.md` now documents all ten modules.** The file described a
  three-module repository (root, Cosmos, Ethereum) and its per-module and
  `govulncheck` tables omitted `cosmos-next`, `bitcoin`, `near`, `aptos`, `sui`,
  `substrate`, and `solana`. It now enumerates all ten modules with per-module
  dependency/license rows — `golang.org/x/crypto` (BLAKE2b) as a direct
  dependency of `sui` and `substrate`, `cosmos-sdk` v0.55.2 in both Cosmos adapters,
  and "core module only, no third-party dependency" for `bitcoin`/`near`/
  `aptos`/`solana` — and a ten-row `govulncheck` table (all **0** called;
  `cosmos` and `cosmos-next` each 3 not-called), re-measured 2026-12-07.
- **`docs/ROADMAP.md`:** the hardening bullet now says `govulncheck` runs across
  "all ten modules" (was "all three modules"), and a new *Per-chain PQ scheme
  alignment* note records that every adapter emits ML-DSA-65 while chains diverge
  by scheme — only Cosmos and Sui converge — so the prototype adapters are not
  read as convergence bets.

- **Doc typo:** `adapters/aptos/aptos.go` godoc said "Keccac-256"; corrected to
  "Keccak-256".

- **Substrate adapter rejects non-ML-DSA-65 keys in `SignOperation`.**
  `signature.MLDSA65Key` is a type alias for the scheme-tagged `signature.Key`,
  so a key built for ML-DSA-44 or ML-DSA-87 was assignable to
  `substrate.SignOperation` and would sign with the wrong parameter set, yielding
  a signature the adapter's own `VerifyOperation` then rejects on length.
  `SignOperation` now requires `key.Scheme() == derivation.MLDSA65` after the nil
  check and returns a wrapped `chainpq.ErrUnsupportedScheme` otherwise, with a
  table-driven test over ML-DSA-44/87. The Substrate adapter predated the guard
  added to its siblings and was the last of the seven Go-only prototype adapters
  without it; all seven now reject the wrong scheme. No new dependency; the
  `adapters/substrate` `go.mod` is unchanged.
- **Ethereum adapter rejects non-ML-DSA-65 keys in `SignOperation`.**
  `signature.MLDSA65Key` is a type alias for the scheme-tagged `signature.Key`,
  so a key built for ML-DSA-44 or ML-DSA-87 was assignable to
  `ethereum.SignOperation` and would sign with the wrong parameter set, yielding
  a signature the adapter's own `VerifyOperation` then rejects on length.
  `SignOperation` now requires `key.Scheme() == derivation.MLDSA65` after the nil
  check and returns a wrapped `chainpq.ErrUnsupportedScheme` otherwise, with a
  table-driven test over ML-DSA-44/87. Mirrors the guard already in the Solana
  adapter. No new dependency; the root `go.mod` is unchanged.

### Security

- **`keyring.Store` can no longer replace an entry when two writers race for
  one name.** `writeEntry` checked for an existing entry with `os.Stat` and
  then published with `os.Rename`, which silently replaces its target: two
  concurrent `Store` calls for the same name both returned success and one
  sealed mnemonic was lost (reproduced in-process on every attempt; two
  `keyring add` commands at once take the same path). The entry is now
  published with a hard link, which the filesystem refuses atomically when
  the name is taken, so exactly one caller succeeds and every other gets
  `ErrExists`. The keyring directory must be on a filesystem that supports
  hard links. Covered by `TestStoreConcurrentSameName`,
  `TestWriteEntryLinkExists`, and `TestWriteEntryLinkFails`.

- **`keyring.Open` refuses a permissive pre-existing directory instead of
  changing its mode (behavior change).** `Open` used to `chmod` any existing
  directory that granted group or other access down to owner-only — so
  `chainpq keyring list --keyring-dir ~/Documents` changed the mode of
  `~/Documents`. It now returns the new `keyring.ErrInsecureDir`, naming the
  directory and its mode, and leaves the directory untouched; fix it with
  `chmod 700` and retry. Directories the keyring creates itself are `0700` as
  before. `TestOpenRefusesPermissiveDir` asserts both the refusal and that
  the mode is unchanged.

- **`chainpq keys new` no longer exits 0 when the mnemonic was not
  delivered.** In text mode the freshly generated mnemonic was written to
  stdout with the error discarded, so a failed write (closed pipe, full disk
  behind a redirect) exited 0 with the only copy of the phrase lost. With
  `--mnemonic-out`, the file was neither synced nor its `Close` error
  checked, so a filesystem that reports write errors at close could leave an
  empty or truncated "backup" behind a success message. Both paths now fail
  with a non-zero exit and a diagnostic on stderr; the file path syncs,
  checks `Close`, and removes the partial file on failure. Covered by
  `TestKeysNew_StdoutWriteFailureFails`,
  `TestKeysNew_MnemonicFileWriteFailureFails`, and `TestWriteSyncClose`.

- **A corrupt decrypted keyring payload no longer surfaces the JSON parse
  error.** `Load` wrapped the `encoding/json` error for the decrypted
  payload, and that error can quote a fragment of the plaintext it failed
  on. It now returns `ErrCorrupt` with a fixed `payload` suffix.


- **A `wallet.Wallet` or `signature.Key` formatted by value no longer prints
  secret material.** The redacting `Format` and `String` methods have pointer
  receivers, so a dereferenced copy (`fmt.Sprintf("%v", *w)`) was formatted by
  reflection. A `Wallet` value printed the retained 32-byte `xi` for `%v`,
  `%+v`, `%d`, `%x`, and `%s`; a `Key` value printed the whole backend private
  key (over 100 KB, seed included) for `%s` and `%q`, the verbs `fmt` does not
  support for a pointer and answers by following it. The only guard was the
  no-copy marker, which `go vet -copylocks` reports but `go build`, `go run`,
  and `go test` accept. Both types now keep the secret reachable only through
  a closure (`Wallet.wipeXi`, `Key.sk`), which `fmt` prints as an address
  under every verb; no secret is copied and no exported API changes.
  Regression tests `TestValueFormatDoesNotLeakXi` and
  `TestValueFormatDoesNotLeakKey` format a value of each type with eight verbs
  and reject the decimal, hex, Go-syntax, and raw-byte renderings of `xi` and
  any backend-key dump. The no-copy comments in `wallet` and `signature` no
  longer say the check is enforced "at build time", and `docs/SECURITY.md`
  states the caveat. No derivation, vector, or pin change; keys are
  unaffected.

- **`chainpq keys sign` no longer silently truncates an over-cap stdin
  message.** When both the mnemonic and the message come from stdin,
  `loadMnemonicAndMessageFromStdin` used `io.ReadAll(io.LimitReader(stdin,
  maxMessageLen+1))` but — unlike the sibling `readMessage`, whose fix is
  already recorded above — never checked `len(msg) > maxMessageLen`. A
  >10 MiB message piped on stdin would be silently signed as its prefix.
  Fixed by factoring a shared helper `readLimitedMessageFromReader(src)`
  in `internal/cli/io.go` that does both the bounded read *and* the
  length check in one place, so the cap cannot drift between callers.
  Both `readMessage` (file/stdin path) and `loadMnemonicAndMessageFromStdin`
  now go through it. Negative controls
  `TestLoadMnemonicAndMessageFromStdinOversized` and
  `TestLoadMnemonicAndMessageFromStdinAtExactLimit` lock in the
  rejection boundary alongside the existing `TestReadMessageOversized` /
  `TestReadMessageAtExactLimit`.

- **`keyring`: Argon2id + XChaCha20-Poly1305 + audit log.** Before
  the first release the on-disk keyring format was tightened. The
  shipped recipe is now the memory-hard Argon2id KDF plus the
  XChaCha20-Poly1305 AEAD; every operation also appends one audit
  line.
  - **KDF: Argon2id.** The KEK → DEK stretch uses
    `golang.org/x/crypto/argon2` at the OWASP 2023 defaults
    (`time = 3`, `memory = 64 MiB`, `threads = 4`, `keyLen = 32`).
    Argon2id is memory-hard: an attacker's GPU or ASIC must
    allocate the same 64 MiB per guess, which a password-only
    HMAC-KDF lacks. All three parameters are stored per-entry so a
    future Store can raise them without breaking existing files;
    the loader rejects values outside `time ∈ [1, 10]`,
    `memory ∈ [8 MiB, 1 GiB]`, `threads ∈ [1, 32]`.
  - **AEAD: XChaCha20-Poly1305.** The seal uses
    `golang.org/x/crypto/chacha20poly1305`. XChaCha20's 192-bit
    nonce is large enough that every seal draws a fresh one from
    `crypto/rand` without a counter and the (key, nonce) collision
    probability stays negligible over any realistic number of
    unlocks. The AEAD binds the canonical JSON of the entry's
    public Metadata as additional data, so tampering with any
    visible field (name, scheme, coin type, account, index,
    fingerprint, created_at) on disk fails the tag check rather
    than decrypting the sealed mnemonic under swapped derivation
    parameters.
  - **Audit log.** Every operation (Store, Load, Delete) appends
    one JSON line to `<keyring-dir>/audit.log` at mode `0600`,
    append-only, fsynced per line, serialized through an exclusive
    `flock`. Fields: `ts` (RFC3339Nano UTC), `op`
    (`store|load|delete`), `name`, `err` (sentinel class only). No
    KEK, mnemonic, passphrase, salt, nonce, ciphertext, or derived
    key appears anywhere in the log. An audit write failure never
    fails the main operation. Disable per-invocation with the
    CLI's `--no-audit` flag, or at library construction time with
    `keyring.OpenWithOptions(dir, keyring.Options{NoAudit: true})`.
  - **Public API.** `keyring.Open(dir)`, `keyring.OpenWithOptions(dir, opts)`,
    `(*File).Store/Load/Get/List/Delete`,
    `keyring.Options{NoAudit, MaxArgon2MemKiB}`,
    `keyring.AuditFileName`,
    `keyring.ErrMemoryBudgetExceeded`. The entry file carries no
    format version field; chainpq is pre-release and a future
    format change will introduce one with a migration path.
  - **Caller-configurable Argon2id memory budget.**
    `Options.MaxArgon2MemKiB` bounds the memory a single Load is
    allowed to allocate. When an entry on disk declares a
    `memory_kib` above this value, Load returns
    `ErrMemoryBudgetExceeded` **before** invoking `argon2.IDKey`
    and before the AEAD runs — a tampered file or a future Store
    that raised its memory setting cannot push an unplanned
    allocation onto a constrained host. The default (zero value)
    is 64 MiB (the shipped Store memory setting), so today's
    entries load without extra config; larger costs need
    explicit opt-in. Non-zero values must sit in
    `[8 MiB, 256 MiB]` (the format bounds); the 256-MiB format
    ceiling applies independently of the budget. New audit
    class: `memory_budget_exceeded`.
  - **Dependency.** `golang.org/x/crypto` (BSD-3-Clause) joins the
    root module for `argon2` + `chacha20poly1305`. No other
    `x/crypto` subpackage is imported; `x/sys` enters the graph as
    an indirect transitive of `x/crypto`. See
    [`docs/DEPENDENCIES.md`](docs/DEPENDENCIES.md).

- **`keyring` hardening follow-up (PR #43 CodeRabbit, round 2).**
  Addresses four follow-up findings on top of the main round-1 bundle
  below.
  - **TOCTOU race in `keyring.Open`.** Between `os.Stat` reporting a
    missing directory and `os.MkdirAll` creating it, another process
    could have pre-created the directory with permissive mode
    (`MkdirAll` accepts an existing directory without re-chmoding
    it). Open now always finishes by stat-ing `dir` and tightening
    group/other bits — regardless of whether the directory was
    pre-existing or just created — so the 0700 invariant holds even
    through that window.
  - **Published-but-not-durable signal.** When `Store`'s post-rename
    `fsync` of the directory fails, the entry file is already visible
    under its final name (Load will find it) but may not survive a
    power loss. The error now wraps a new sentinel,
    `keyring.ErrPublishedNotDurable`, so callers that care can tell
    the state apart from a true publication failure with `errors.Is`.
    `TestWriteEntrySyncDirFails` now asserts both the sentinel and
    that `Get` finds the entry.
  - **Permission-trick tests cover CAP_DAC_OVERRIDE.** The old
    `skipIfRoot` only matched euid 0. Replaced with
    `skipIfPermsIneffective`, which chmods a probe directory, runs
    the forbidden operation itself, restores the mode, and skips if
    the probe succeeded — so a non-root process with
    `CAP_DAC_OVERRIDE` (common in some CI container configs) is
    caught just like root.
  - **Signature-line write error now has its own test.** The round-1
    `TestWriteSignTextWriteError` tripped on the very first
    `writeMetadata` row, so the second `Fprintf` (the signature line)
    was still untested. Added `failAfterNWriter` plus
    `TestWriteSignTextSignatureLineError` to exercise exactly that
    branch.

- **`keyring` hardening (PR #43 CodeRabbit).** Addresses seven major
  and ten minor findings from the first review pass of the on-disk
  keyring. These are breaking on-disk changes bundled into the same
  pre-release entry format — users cannot yet have entries in the
  field since the package has not shipped.
  - **AEAD binds the entry's public metadata.** Both `seal` and `open`
    now take an `aad` byte slice; `keyring.Store` and `keyring.Load`
    derive it deterministically from the stored `Metadata`
    (name, scheme, coin type, account, index, fingerprint,
    created_at). Before the fix, an attacker who could edit the file
    on disk could flip `metadata.index` from `0` to `1`, and `Load`
    would decrypt cleanly and return a wallet derived under the
    swapped parameters while still reporting the original
    fingerprint; the signature it then produced belonged to a
    different wallet than the operator believed they were using. The
    swapped metadata now fails the AEAD tag check and surfaces as
    `ErrBadPassphrase`, same as a wrong KEK or tampered ciphertext.
  - **KDF parameters bounded at load time.** `validateBlob` rejects
    any Argon2id parameter outside `time ∈ [1, 10]`,
    `memory ∈ [8 MiB, 1 GiB]`, `threads ∈ [1, 32]`. Before, a
    one-byte edit setting the memory parameter to `4294967295`
    would make `Load` and `keyring sign` allocate gigabytes or
    spin for minutes — even with a wrong KEK — before the AEAD got
    a chance to reject it. The bounds keep legitimate upgrade
    headroom while cutting off DoS-by-file-edit.
  - **Atomic writes are now actually durable.** `writeEntry` now
    fsyncs the tempfile before rename and the containing directory
    after rename. Before, a power loss between rename and the kernel
    flushing the directory entry could leave the wallet backup
    missing even though `Store` had reported success.
  - **Existing-directory permissions are checked.** `keyring.Open`
    now `Stat`s an existing directory, rejects it if it is not a
    directory, and tightens its mode to `0700` if it leaked any
    group/other bits (anything beyond `0700`). Before, `MkdirAll`
    accepted a `0777` pre-existing directory without changing it, so
    the documented "0700 directory + 0600 files" invariant could be
    silently violated. The CLI side `--kek-env VAR` now rejects
    unset or empty variables rather than falling back to an
    empty-password KEK, and `readMessage` rejects inputs strictly
    larger than `maxMessageLen` rather than silently signing a
    truncated prefix.

- **Bounded the `multisig` byte parsers against a memory-amplification DoS.**
  `multisig.ParsePubKey` and `multisig.ParseSignature` read a 4-byte member /
  signer `count` from an untrusted blob and passed it straight to
  `make([]T, 0, count)` **before** any record bytes were read or validated. A
  tiny (~9-byte) blob declaring `count = 0xFFFFFFFF` therefore drove a
  multi-gigabyte pre-allocation (→ OOM) even though the parse ultimately returned
  `ErrMalformed` on the first short read. `readMembers` / `readSigners` now reject
  a `count` that cannot fit in the remaining bytes (each record is at least
  `minMemberRecord` / `minSignerRecord` = 8 bytes) *before* allocating, so the
  pre-allocation is bounded by the input length. No wire-format or API change —
  the same `ErrMalformed` is returned, only sooner and without the large
  allocation. Found during the security audit; a regression test pins both the
  rejection and a bounded-allocation guard, and deep-truncation cases cover the
  inner short-read branches the bound now guards.

- **Hardened best-effort secret wiping against dead-store elimination.** The
  centralized `internal/wipe.Bytes` helper — now used by `wallet`, the
  derivation packages, and the BIP-39 `mnemonic` encoder — sits behind a
  `//go:noinline` boundary with a trailing `runtime.KeepAlive(b)`, which
  discourages the compiler from eliminating the zeroing stores as dead. Neither
  directive is a language-level guarantee that the stores are retained, and the
  GC may still copy buffers and immutable `string` inputs cannot be wiped, so the
  caveat in `docs/SECURITY.md` stays "best-effort".
- **Documented the derivation path's side-channel posture.** `docs/SECURITY.md`
  gains a *Side-channel posture* section (constant-time `ModNScalar` arithmetic;
  the known secret-dependent paths — BIP-39 word-list indexing and the BIP-32
  overflow/zero reject branches, the latter confined to a <1/2^127 error path —
  are enumerated rather than denied; review-established, not timing-measured — a
  pre-audit hardening item), cross-referenced from `docs/ASSURANCE.md`.

- **`govulncheck` root module: 26 → 0.** All 26 non-reachable advisories lived
  in a single stale transitive module, `golang.org/x/crypto@v0.0.0-20200622213623`
  (June 2020), that `btcd/btcutil` dragged into the graph. Removing btcd drops it
  entirely; at the time of this change the root module's `go.mod` had no
  indirect requirements and root `go.sum` recorded only the two direct modules
  (since superseded: the keyring adds `golang.org/x/crypto` as a direct
  requirement and `golang.org/x/sys` as its one indirect). The Cosmos
  adapter's 3 non-reachable advisories are unchanged (confined to the
  `cosmos-sdk` graph). See [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md).

### Hardening

- **Persisted fuzz corpus for every target, and a gate that enforces it.**
  All 51 `Fuzz*` targets across the root module and the nine adapter modules
  now have a committed seed corpus under `testdata/fuzz/<Target>/`
  (previously 8 of 51, so the "fuzzing with persisted corpus" gate held for
  the core packages only). The 43 new corpora hold the in-code `f.Add` seeds
  plus inputs found by a bounded fuzz run (15s per target); no crash was
  found. New `scripts/check-fuzz-corpus.sh` fails when a `Fuzz*` function has
  no non-empty, well-formed corpus directory; it runs inside
  `scripts/gates.sh` (so in CI for every module) and as `make fuzz-corpus`. A
  new `.coderabbit.yaml` excludes `**/testdata/fuzz/**` from automated
  review: the files are generated inputs, and they pushed this change past
  the reviewer's files-per-review limit.

- **CI supply chain and local/CI parity.** `gocyclo` v0.6.0, `gocognit`
  v1.2.1, `govulncheck` v1.9.0, and `golangci-lint` v2.15.0 are pinned in the
  Makefile, which CI now installs from (`make tools tools-lint`) instead of
  `@latest`. Every GitHub Action is referenced by full commit SHA with its
  release as a trailing comment. The CI gate run, the nightly fuzz matrix,
  and the Dependabot module list are derived from `adapters/*/go.mod`, so a
  new adapter is gated, fuzzed, and updated without editing them.
  `scripts/gates.sh` now runs the `e2e`-tagged tests for the root module
  (`make test-e2e`), matching CI. CI also cross-builds the root module for
  Windows and FreeBSD and runs the tests under `GODEBUG=fips140=on` and
  `GOFIPS140=v1.26.0`, so the stated platform and FIPS positions are tested.

- **Pin records are complete and enforced.**
  `testdata/pqhd-v0.1.0/PROVENANCE.json` now records a SHA-256 for every
  pinned file (`200.json`, `201.json`, `202.json`, `registry-200.json`,
  `registry-201.json`, `registry-202.json`), drops the stale "not
  MVP-required" wording for the ML-DSA-44 and ML-DSA-87 vectors, and
  generalizes `path_template`; the NEP-649 record does the same for its
  in-repo vector files. `TestPinnedFileDigests` in `experimental/pqhdv010` and
  `experimental/nearnep649` fails on a one-byte change, an unlisted file, or a
  listed-but-missing file; `TestPinnedFileDigestsDetectTampering` proves each
  failure on a scratch copy, and `TestRegistryExtractsCarryPinnedCommit` ties
  the registry extracts to `pinned_commit`. This is a record completion, **not
  a re-pin**: no vector byte, no derivation code, and no `pinned_commit`
  changed. The three upstream PQHD vector files were re-fetched at the pinned
  commit and are byte-identical. The NEP-649 record now also states that its
  upstream source commit is the head of an open, unmerged pull request.

- **Wider NEP-649 mnemonic-level evidence.** `account_mldsa65_rows.json` adds
  six golden rows (24-word mnemonics, a non-empty passphrase, two passphrases
  that need NFKD normalization, account 1) using only published BIP-39 test
  mnemonics. Every field, including the ML-DSA-65 public key and both NEAR
  strings, was reproduced by a standalone script sharing no code with chainpq
  (standard-library PBKDF2/HMAC plus a separate ML-DSA implementation);
  signatures were not independently reproduced. These are chainpq-built
  regression vectors, not vectors published by a NEAR wallet.
  `TestNEP649KeyThroughAdapter` in `adapters/near` derives a key with
  `nearnep649.DeriveKey`, signs and verifies an operation through the adapter,
  and checks the NEAR public-key string and access-key hash against the golden
  vector. The import is test-only (the adapter's non-test code still imports
  nothing from `experimental/*`); `adapters/near/go.mod` gains
  `golang.org/x/text` as an indirect requirement for it, `go.sum` unchanged.

- **ML-DSA signing known-answer vectors, and a corrected finding.** The docs
  said the Go `crypto/mldsa` backend had no deterministic signing path. That
  was wrong: it offers hedged `Sign`, `SignDeterministic`, and external-mu
  signing; the earlier check only passed a constant reader to `Sign`, which
  ignores it. chainpq still signs hedged by choice and exports no deterministic
  signing. Signing is now checked in CI against a pinned subset of third-party
  seed-keyed ML-DSA signing vectors at
  `signature/testdata/wycheproof/ml-dsa-sign-seed.json`
  (`signature/wycheproof_sign_internal_test.go`): 145 cases across
  ML-DSA-44/65/87 (38 / 54 / 53). For each, the key is built from the vector's
  seed, the public key is compared, the backend's deterministic signature must
  be byte-identical (133 valid cases, 42 of them through external-mu), and it
  is verified through `signature.Verify`; the 12 invalid cases (over-long
  context, wrong seed length) must be rejected. Cases with an explicit `rnd`
  are excluded because the backend cannot inject it. Provenance (source commit,
  per-file SHA-256, license, exclusions) is in the vector file's `_source`
  block and `docs/COMPATIBILITY.md`; `docs/SECURITY.md` is corrected.


- **`go vet -copylocks` now catches a `Wallet` or `Key` being copied by
  value.** Both types already carry pointer-receiver `Format` and
  `String` methods that redact their secret fields, but a bare
  `fmt.Printf("%+v", *w)` dereference bypasses `Format` and
  reflection-dumps the retained `xi` (Wallet) or the `*mldsa.PrivateKey`
  handle (Key). Added an unexported `noCopy` marker to each package
  (`wallet/nocopy.go`, `signature/nocopy.go`) and `_ noCopy` fields on
  `Wallet` and `Key`; the type satisfies `sync.Locker` via no-op
  `Lock`/`Unlock`, which is what `-copylocks` looks for. This is
  defense-in-depth: it does not change any existing API surface, and
  nothing in-tree previously copied either type by value (verified: all
  nine adapter submodules + the root + e2e still build and pass).

### Documentation

- **FIPS 140 modes documented (`docs/SECURITY.md`).** Supported: the default
  build, `GODEBUG=fips140=on`, and `GOFIPS140=v1.26.0`. Not supported:
  `GODEBUG=fips140=only`, which rejects BIP-39's PBKDF2 salt for passphrases
  under 8 bytes (so derivation would depend on passphrase length) and the
  keyring's Argon2id and XChaCha20-Poly1305. The `ErrMLDSAUnavailable`
  comments now name the module that lacks ML-DSA (`v1.0.0`) instead of "the
  FIPS 140-3 Go module".

- **`docs/KEYRING.md`: KEK sources are not byte-equivalent.** A KEK from
  stdin is whitespace-trimmed and one from `--kek-env` is used verbatim, so
  a passphrase with surrounding whitespace unlocks only through the source
  that sealed it. CLI line-reader errors now name the input they were
  reading (a keyring-passphrase failure was reported as a mnemonic failure).

- **`[Unreleased]` made self-consistent.** The keyring Added entry described
  an intermediate PBKDF2 + AES-GCM recipe that never shipped; it now states
  the shipped Argon2id + XChaCha20-Poly1305 recipe. Point-in-time figures
  (fuzz-target count, per-package coverage, "no indirect requirements") are
  marked as such, and the `[v0.1.0-alpha]` heading is marked not yet tagged.

- **Docs refreshed where upstream events overtook them.** Sui ML-DSA-65 is
  live on mainnet since 2026-12-09 (protocol version 145) while
  `adapters/sui` stays a verify-in-Go prototype with no native envelope or
  address; the Sui digest is BLAKE2b-256 everywhere (the adapter README and
  `docs/ROADMAP.md` said SHA-256); EIP-8355 is titled "Precompiles for ML-DSA
  Verification", its ML-DSA-65/87 verify vectors merged upstream on
  2026-11-07 and the revert is an open, unmerged pull request; Stellar
  protocol 30 is active on the public network. `docs/ROADMAP.md` gains a
  "Derivation families" section, lists `experimental/nearnep649` in the alpha
  scope, makes a Sui native-format mode the lead format-bridge candidate,
  and marks v0.1.0-alpha as not yet tagged. The "same mnemonic, different
  keys" caveats are qualified to the PQHD path, and the root sentinel
  comments cover the NEP-649 package.

- **Threat-model notes.** `docs/SECURITY.md` records the second derivation
  path's secret surface, that `Destroy` cannot reach private-key copies the
  standard library makes, and the 2026-11-30 statement on a claimed quantum
  quasi-polynomial attack on certain module-lattice problems (current ML-DSA
  parameter sets not broken per the statement; ML-DSA-87 / index 202
  available; algorithm diversity blocked on a stdlib SLH-DSA backend).
  `docs/DERIVATION.md` notes PQHD's BIP-85 application number is
  self-assigned and not listed in BIP-85; `docs/COMPATIBILITY.md` records the
  2026-12-09 FIPS 204 errata check (planning note read, spreadsheet not
  reviewed).


- **Root `README.md` expansion — surface the full feature set up front
  (PR #44, CodeRabbit round 1 follow-ups).** CodeRabbit flagged six
  README-level follow-ups on top of the initial expansion; all six are
  addressed here.
  - **Classify `cosmos-next` as a bridge, not a prototype.** The
    *Features at a glance* and *API overview* rows used to call out "one
    real Cosmos bridge, plus eight verify-in-Go prototypes" including
    `cosmos-next` in the prototype list. `cosmos-next` is the
    version-pinned sibling of `cosmos`, uses the same SDK bridge, and
    `adapters/README.md` rows it as such. Both rows now read "two
    Cosmos ML-DSA-65 bridges (`cosmos`, `cosmos-next`) plus seven
    verify-in-Go prototypes".
  - **Document KEK whitespace handling.** The *Secret-handling model*
    bullet now notes that a KEK read from stdin is trimmed of
    surrounding whitespace while one read from `--kek-env` keeps every
    byte in the variable's value, so a KEK sealed with leading or
    trailing whitespace via env cannot be re-entered from stdin.
  - **Qualify the error-message guarantee.** The old wording ("No
    command ever embeds a mnemonic, …, or private key in an error
    message or log.") was too broad: a positional mnemonic word passed
    on the command line to `keyring add NAME` is already in `/proc` /
    `ps` and the parser echoes extra positionals in its usage-error
    diagnostic. The bullet now narrows the guarantee to inputs read
    from stdin, `--mnemonic-file`, `--kek-env`, or `--passphrase-env`,
    and tells the operator to keep secrets off the command line.
  - **Escape the pipe in the `keys sign` row.** The description
    "`--format hex|base64`" put the second pipe inside a two-column
    GitHub table, which silently dropped the `base64` and `--context`
    tail. Rewritten as "`--format hex` or `base64`, `--context` …".
  - **Exclude `keys verify` from the shared flags list.** The
    sentence under the `keys` table used to say "Shared derivation
    flags: …; all commands take `--json`." `keys verify` does not take
    any of `--coin-type`, `--account`, `--index`, `--passphrase-env`,
    or `--json`. The paragraph now scopes the shared list to
    `new`, `show`, `sign`, and separately enumerates the flags that
    `verify` actually accepts.
  - **Include the BIP-39 passphrase in the export inputs.** The
    *does not do* section said the mnemonic plus the four derivation
    flags "**are** the export format"; a non-empty BIP-39 passphrase
    makes those four flags alone restore a different wallet. The bullet
    now lists five inputs (mnemonic, optional BIP-39 passphrase, the
    four flags) and notes that a lost non-empty passphrase cannot be
    recovered from the mnemonic alone.
  No code change. Every classification, flag name, and behavior claim
  was verified against the live `internal/cli/*.go` sources (notably
  `keys_verify.go`, `keyring_io.go`, and the positional-arg error path
  in `resolveName`).
- **Root `README.md` expansion — surface the full feature set up front.**
  The initial README used to mention the CLI, the keyring, and the
  adapters only in a single *API overview* row and a *Further reading*
  bullet, so a first-time reader had to click into `docs/CLI.md`,
  `docs/KEYRING.md`, and `adapters/README.md` to find out chainpq ships
  a CLI, a password-encrypted on-disk keyring, and nine chain-isolated
  adapter submodules. The README now opens with a *Features at a glance*
  bullet list (mnemonic, derivation, three ML-DSA parameter sets,
  wallet, keyring, CLI, nine adapters, quality gates), separates
  library- and CLI-install lines, keeps the library *Quick start*
  intact, and adds a full *CLI* section (shared secret-handling model,
  per-subcommand tables for `keys` and `keyring`, cryptographic recipe,
  end-to-end round-trip, and what the CLI deliberately does not do)
  plus an *Adapters at a glance* table mirroring `adapters/README.md`
  and a `multisig` row in the *API overview*. The *Limits* list gains
  an explicit "Keyring is not a hardware wallet" bullet, and *Further
  reading* now points at `docs/CLI.md`, `docs/KEYRING.md`, and
  `docs/ROADMAP.md` alongside the existing derivation / compatibility /
  security entries. No code change; every symbol, path, flag, and exit
  code in the new sections was verified against `docs/CLI.md`,
  `docs/KEYRING.md`, `adapters/README.md`, and the live packages to
  catch any invented or renamed names.
- **Per-adapter READMEs + index (`adapters/README.md` and
  `adapters/<chain>/README.md`).** Before this change, a browser clicking
  into `adapters/cosmos/` (or any other adapter) saw only `go.mod` — every
  adapter's package-level godoc was thorough but only visible to a reader
  who opened a `.go` file. Each adapter now ships a short, consistent
  README with four sections: a one-line *status badge* (real bridge,
  verify-in-Go prototype, or illustrative), a *PQ-convergence* row vs
  chainpq's ML-DSA-65, the exported API surface by name, and a *does NOT*
  list of hard limits. The index `adapters/README.md` carries an
  at-a-glance status table across all nine adapters plus the shared
  non-negotiables and cross-references to `docs/COMPATIBILITY.md`,
  `docs/ROADMAP.md`, and `docs/SECURITY.md`. The root `README.md` *API
  overview* gains a row linking to the adapters index; *Further reading*
  gains a matching bullet. No code change; function names in each
  README verified against the live source to catch any invented or
  renamed symbols.

### Initial / foundational capabilities

> **EXPERIMENTAL — DO NOT USE FOR REAL FUNDS.**
>
> - The derivation targets the **PQHD v0.1.0 draft**, pinned at
>   `github.com/pqdh/pqhd` commit
>   `c98c9389875e280a6726edb57a62b8b58859bd18` (no release tags exist upstream;
>   the commit hash is the only pin). The draft is **non-final** and keys are
>   **not stable** across draft revisions until PQHD v1.0.
> - chainpq has had **no independent security audit**.
> - chainpq is **not FIPS-certified**. Using the standard-library `crypto/mldsa`
>   backend does not make the surrounding system validated or audited.
> - **Not for real funds, production keys, or anything of value.** See
>   [docs/SECURITY.md](docs/SECURITY.md) and [docs/ROADMAP.md](docs/ROADMAP.md).

### Added

- **BIP-39 mnemonic** (`mnemonic`): 24-word generation from `crypto/rand`,
  NFKD validation (wordlist + checksum), and PBKDF2-HMAC-SHA512 seed derivation;
  parity with the pinned Trezor BIP-39 English vectors.
- **PQHD v0.1.0 derivation** (`experimental/pqhdv010`): the draft hardened path
  `m/83696968'/505153'/<coin_type>'/201'/<account>'/<index>'`, BIP-85 entropy,
  and `SHAKE256(entropy)[0:32]` to a 32-byte `xi`; byte-for-byte parity with the
  pinned PQHD v0.1.0 vectors (scheme 201, ML-DSA-65).
- **ML-DSA-65 signatures** (`signature`): FIPS 204 sign/verify over
  `crypto/mldsa` (Go 1.27+) behind a small, stable API; no primitive is
  hand-rolled.
- **High-level wallet** (`wallet`): `Create` / `Restore` / `Sign` /
  `Fingerprint` / `Destroy`, deterministic restoration, public-key-only
  fingerprint, and best-effort secret wiping.
- **Blockchain adapters** (prototype, isolated submodules): Cosmos SDK v0.55
  ML-DSA-65 compatibility adapter and an Ethereum smart-account prototype
  adapter.
- **Hardening (this release):** per-package benchmarks (generation, derivation,
  signing, verification, wallet lifecycle); extended fuzzing with persisted
  corpus; `govulncheck` across all three modules; verified dependency/license
  inventory ([docs/DEPENDENCIES.md](docs/DEPENDENCIES.md)); a responsible-
  disclosure process ([docs/SECURITY.md](docs/SECURITY.md)); a roadmap
  ([docs/ROADMAP.md](docs/ROADMAP.md)); and a Linux + macOS CI workflow.
- Coverage enforcement now **fails** the build for any library package below
  90%, while excluding the `examples/*` main packages (0% by design, exercised
  through the e2e layer).

### Security / known limitations

- Deterministic derivation: anyone with the mnemonic, passphrase, and params
  reproduces the keys. No secret (mnemonic, passphrase, seed, `xi`, private key)
  appears in any log, error, `String()`, or serialization.
- Memory wiping is best-effort only; Go's GC may copy backing arrays, and Go
  strings cannot be wiped.
- ML-DSA-65 uses a 1952-byte public key and 3309-byte signature, affecting
  transaction size, gas, blocks, and networking in any integration.
- `govulncheck`: 0 reachable vulnerabilities in all three modules; 26 advisories
  sit in unused transitive btcd modules (root) and 3 in the Cosmos adapter's
  graph, none called. See [docs/DEPENDENCIES.md](docs/DEPENDENCIES.md).

[Unreleased]: https://github.com/Pantani/chainpq/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/Pantani/chainpq/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Pantani/chainpq/releases/tag/v0.1.0
