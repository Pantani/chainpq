# spec-tracker candidates

External-signal pass for the chainpq next-steps harness. Scope: the specs and
upstream efforts chainpq depends on — PQHD v0.1.0 draft, the PQHD registry,
FIPS 203/204/205, the Cosmos SDK PQ/BIP-85 effort, and Ethereum PQ work. Facts
first (with primary sources), then what chainpq could do. Nothing here implies
real-funds readiness; the independent-audit gate stands above every candidate.

Researched 2026-12-06 against primary sources (upstream repos, the live
registry, EIP/ERC pages, pkg.go.dev). The repo pin was set 2026-12-05.

---

### [SPEC-1] PQHD upstream pin is still current — no drift, no tags
- **Area:** PQHD
- **Signal:** `github.com/pqdh/pqhd` HEAD of `main` is still
  `c98c9389875e280a6726edb57a62b8b58859bd18` — the exact pinned commit. It is
  the top commit on `main` (merge of PR #6, dated Oct 12, 2026); nothing has
  landed since. The Tags page confirms "There aren't any releases here" — the
  commit hash remains the only possible pin.
- **Candidate for chainpq:** No re-pin action. Keep the "PQHD draft tracking"
  roadmap item open as pure monitoring. Confirm in CHANGELOG/DERIVATION that the
  pin was re-verified current on 2026-12-06 (optional dated note). Do **not**
  touch the KDF, vectors, or EXPERIMENTAL marker.
- **Type:** tracking
- **Blocking/depends-on:** any future action blocked until upstream actually
  advances or tags a release; re-pin would then be a coordinated move
  (code + vectors + `PROVENANCE.json` pin + CHANGELOG), never a bare bump.
- **Confidence:** verified
- **Sources:** [github.com/pqdh/pqhd/commits/main], [github.com/pqdh/pqhd/tags],
  [testdata/pqhd-v0.1.0/PROVENANCE.json]

---

### [SPEC-2] Cosmos SDK PR #26872 adopts chainpq's EXACT PQHD path as the default
- **Area:** Cosmos/BIP-85
- **Signal:** cosmos-sdk PR #26872, "feat(crypto/hd)!: derive ML-DSA-65 account
  keys with PQHD (BIP85) by default," is **open** (change-requests outstanding;
  author requested re-review 2026-12-03, CI reported green). It makes the
  PQHD BIP-85 scheme the **default** derivation for CLI-created ML-DSA-65 keys,
  on the path `m/83696968'/505153'/coin_type'/201'/account'/index'` (all
  hardened) — **byte-identical to chainpq's path and scheme index 201**. BIP-85
  entropy via HMAC-SHA512, SHAKE256 expansion, first 32 bytes seed ML-DSA-65
  KeyGen; requires a 24-word BIP-39 mnemonic. It adds a `hd.AccountKeyDerivations`
  helper for wallet restore, and a `--legacy-bip44` flag for the old shared
  secp256k1 path. The PR states "no consensus, wire-format, address or signature
  changes."
- **Candidate for chainpq:** This is the convergence chainpq's roadmap bets on.
  (a) Track #26872 to merge and to the SDK release that carries it; (b) once
  merged, add an interop test that derives from a shared mnemonic in BOTH
  chainpq and the new SDK default and asserts identical xi / public key —
  i.e. promote the currently-false "derivation parity = NO" to a real,
  mnemonic-level parity test against the PQHD-default SDK; (c) keep the existing
  raw-bytes signature/format adapter for pre-#26872 (`--legacy-bip44`) SDKs.
- **Type:** feature (interop test) + tracking
- **Blocking/depends-on:** blocked until #26872 merges and ships in a tagged
  cosmos-sdk release; derivation parity claim in `docs/COMPATIBILITY.md` is
  pinned to v0.55.2's *old* default and must not be changed until a
  PQHD-default SDK is actually testable.
- **Confidence:** verified (path + default change + state); likely (exact helper
  name `hd.AccountKeyDerivations` and final merged form, since the PR is open)
- **Sources:** [github.com/cosmos/cosmos-sdk/pull/26872]
- **Pointer to code-auditor:** chainpq's BIP-85 step and the SDK's must agree
  byte-for-byte (key string `"bip-entropy-from-k"`, SHAKE256 `L=32`); if the
  auditor flags any detail of `experimental/pqhdv010`, cross-check it against
  the #26872 implementation before claiming parity.

---

### [SPEC-3] Registry marks ML-DSA-44 (200) and ML-DSA-87 (202) as ACTIVE — addable schemes
- **Area:** PQHD / FIPS
- **Signal:** At the pinned commit, `registry/registry.json` lists index **200
  ML-DSA-44 status "active"** (output_bytes 32, category 2) and **202 ML-DSA-87
  status "active"** (output_bytes 32, category 5), alongside 201. The live
  registry agrees (200/201/202 all active). chainpq already ships the official
  vectors for both (`testdata/pqhd-v0.1.0/200.json`, `202.json`). Go stdlib
  `crypto/mldsa` exposes `MLDSA44()` and `MLDSA87()` (same `NewPrivateKey(params,
  seed)` API, 32-byte seed) — no new dependency.
- **Candidate for chainpq:** Add ML-DSA-44 and ML-DSA-87 derivation + signing
  behind the existing `signature` wrapper and the `Scheme` registry (indices
  200/202), each gated on its own already-pinned vectors. Same KDF (output 32
  bytes for all three), so only the scheme constant and the `crypto/mldsa`
  parameter-set selection change. Keep EXPERIMENTAL.
- **Type:** feature
- **Blocking/depends-on:** none technical (vectors pinned, stdlib supports all
  three param sets). Vectors expose `public_key_sha256` only and no signature
  vectors — same gap as 201, so sign/verify is round-trip-tested, not
  vector-compared.
- **Confidence:** verified
- **Sources:** [raw.githubusercontent.com/pqdh/pqhd/c98c938…/registry/registry.json],
  [pqhd.projecteleven.com], [pkg.go.dev/crypto/mldsa],
  [testdata/pqhd-v0.1.0/PROVENANCE.json]

---

### [SPEC-4] Docs call 200/202 "reserved"; the registry says "active" — correction
- **Area:** PQHD
- **Signal:** `docs/DERIVATION.md` says "The PQHD registry **reserves** sibling
  signature indices (200 ML-DSA-44, 202 ML-DSA-87)"; `docs/ROADMAP.md` similarly
  calls them "reserved." The pinned `registry.json` marks both **"active"** (see
  SPEC-3). "Reserved" in this registry is a distinct status used for FN-DSA
  (400/401), so the word is factually wrong for 200/202.
- **Candidate for chainpq:** Correct the wording to "the registry marks
  200/201/202 all **active**, but only 201 is derivable in this build" (or
  similar) in DERIVATION.md, ROADMAP.md, and the README's scheme note. Pure doc
  accuracy; no code or KDF change.
- **Type:** fix
- **Blocking/depends-on:** none; independent of SPEC-3 but naturally pairs with it.
- **Confidence:** verified
- **Sources:** [docs/DERIVATION.md L107], [docs/ROADMAP.md L57-60],
  [raw.githubusercontent.com/pqdh/pqhd/c98c938…/registry/registry.json]

---

### [SPEC-5] SLH-DSA (300–311) is active in the registry but absent from Go stdlib
- **Area:** PQHD / FIPS
- **Signal:** The pinned registry lists twelve SLH-DSA parameter sets (indices
  300–311, SHA2 and SHAKE families) all status "active" (FIPS 205, final since
  Aug 2024). **But** Go's standard library has no SLH-DSA package (searched
  pkg.go.dev / Go issue tracker; only third-party implementations such as
  `cloudflare/circl` and `github.com/yunmoon/gmsm/slhdsa` exist, 2024–2025).
  chainpq's stated principle is to use only the stdlib primitive and never
  hand-roll crypto.
- **Candidate for chainpq:** Keep SLH-DSA on the roadmap as a *candidate*, but
  record the hard blocker explicitly: adding it today would require a non-stdlib
  primitive, which conflicts with the "no hand-rolled / stdlib backend only"
  rule. Action is a tracking item — watch for a Go stdlib `crypto/slhdsa`
  proposal — not an implementation task.
- **Type:** tracking (feature blocked)
- **Blocking/depends-on:** blocked on a Go stdlib SLH-DSA package (none proposed
  as of this pass); until then any SLH-DSA support means adopting an external
  primitive and a policy decision, not just a wrapper.
- **Confidence:** verified (registry active; stdlib absence)
- **Sources:** [raw.githubusercontent.com/pqdh/pqhd/c98c938…/registry/registry.json],
  [golang-dev thread groups.google.com/g/golang-dev/c/-hmSqJm03V0],
  [NIST FIPS 205]

---

### [SPEC-6] ML-KEM (100–102) is active and now in Go stdlib (`crypto/mlkem`)
- **Area:** FIPS
- **Signal:** The pinned registry lists ML-KEM-512/768/1024 (100–102) as
  "active." Go stdlib now ships `crypto/mlkem` (present in go1.27.4; ML-KEM-768
  and ML-KEM-1024, FIPS 203; `Encapsulator()` added go1.26). So KEM is now
  feasible on the same toolchain chainpq already requires.
- **Candidate for chainpq:** No MVP action — chainpq is a **signature** library
  and KEM is explicitly out of scope. Record that the *feasibility* blocker is
  gone (stdlib KEM exists), so if a future need for key-establishment arises it
  would be a separate capability behind its own API, never a change to the
  signing path. Keep it a parked tracking note, not a feature.
- **Type:** tracking
- **Blocking/depends-on:** out of scope by design; do not implement under the
  signature library.
- **Confidence:** verified
- **Sources:** [pkg.go.dev/crypto/mlkem],
  [raw.githubusercontent.com/pqdh/pqhd/c98c938…/registry/registry.json]

---

### [SPEC-7] EIP-8051 proposes an on-chain ML-DSA precompile — but only ML-DSA-44, not 65
- **Area:** Ethereum/ERC
- **Signal:** EIP-8051 "Precompile for ML-DSA signature verification" (Status
  **Draft**, Standards Track / Core, created 2025-10-15) defines `VERIFY_MLDSA`
  (addr 0x12, FIPS-204 / SHAKE256) and `VERIFY_MLDSA_ETH` (addr 0x13, a
  Keccak-PRNG EVM variant that deviates from FIPS-204), gas 4500 each. Scope is
  **only NIST level II = ML-DSA-44** (k=4, l=4); levels III/V (ML-DSA-65/87) are
  explicitly out of scope. An EF brief (Feb 2026) frames a precompile as
  plausible for a late-2026 fork if prioritized.
- **Candidate for chainpq:** Update the Ethereum-adapter caveats: on-chain
  ML-DSA verification is now a *draft proposal* (EIP-8051), not merely absent —
  but it would verify **ML-DSA-44**, so it would **not** verify chainpq's
  **ML-DSA-65** keys. This links on-chain Ethereum interop to SPEC-3 (a chainpq
  ML-DSA-44 scheme-200 path would be the EIP-8051-aligned choice). Tracking +
  a doc refinement; no protocol claim.
- **Type:** tracking (+ doc refinement for `docs/COMPATIBILITY.md` Ethereum section)
- **Blocking/depends-on:** EIP-8051 is Draft and unshipped; any on-chain claim
  stays prohibited until a precompile is live on mainnet.
- **Confidence:** verified (EIP status/scope); the gas/fork-timing figures are
  likely/rough per the EF brief.
- **Sources:** [eips.ethereum.org/EIPS/eip-8051],
  [pq.ethereum.org/blog/pq-precompiles-eip-8051-8052/]

---

### [SPEC-8] EIP-8164 — ML-DSA-44 native key delegation via EIP-7702
- **Area:** Ethereum/ERC
- **Signal:** EIP-8164 (created Feb 2026) proposes ML-DSA-44 native key
  delegation through a new `0xef0101` designator extending the EIP-7702
  delegation prefix space, with a 50,000-gas intrinsic verification cost. It is
  one of several active account-abstraction / EOA-migration efforts (also:
  Kohaku opt-in PQ for ERC-4337 accounts; ZK-hidden-pubkey EOA upgrade on
  ethresear.ch).
- **Candidate for chainpq:** Tracking only. It confirms the account-abstraction
  path chainpq's Ethereum prototype gestures at is moving, but again around
  **ML-DSA-44**, reinforcing SPEC-3/SPEC-7. No chainpq action beyond keeping the
  adapter's "prototype, not a ratified ERC" framing and citing EIP-8164/EIP-7702
  as the real direction of travel.
- **Type:** tracking
- **Blocking/depends-on:** draft; nothing to implement.
- **Confidence:** likely (found via EF/search summary and the eips.ethereum.org
  listing; not deep-read line by line)
- **Sources:** [eips.ethereum.org/EIPS/eip-8164], [eips.ethereum.org/EIPS/eip-8051]

---

### [SPEC-9] ERC-8499 confirmed distinct (SLH-DSA/HKDF); ERC-8517 is its validator-key sibling
- **Area:** Ethereum/ERC
- **Signal:** ERC-8499 "Hash-Based Key Derivation from BIP-39" derives **SLH-DSA**
  (FIPS 205) account-key seeds via **PBKDF2-HMAC-SHA512 → HKDF-SHA512**, with
  **no BIP-32 and no elliptic-curve ops** — confirming chainpq's docs that PQHD
  (ML-DSA, BIP-85 over hardened BIP-32) and ERC-8499 are separate and
  non-interoperable. The page notes ERC-8499 covers account keys only and that
  **validator consensus keys are handled by ERC-8517**.
- **Candidate for chainpq:** No change to the PQHD≠ERC-8499 section (it is
  accurate). Optionally add a one-line pointer that ERC-8517 is the
  validator-key companion, so the "separate scheme" framing stays current.
  Pure tracking/doc.
- **Type:** tracking
- **Blocking/depends-on:** none; informational.
- **Confidence:** verified (ERC-8499 scope/derivation); likely (ERC-8517 as the
  named companion — seen in the ERC-8499 page summary, not separately fetched)
- **Sources:** [ercs.ethereum.org/ERCS/erc-8499], [docs/DERIVATION.md L110-123]

---

### [SPEC-10] FN-DSA (400/401) reserved pending FIPS 206 — future-only
- **Area:** PQHD / FIPS
- **Signal:** The pinned registry lists FN-DSA-512/1024 (400/401) status
  **"reserved"**, with output_bytes/inputs "not yet defined" because the FN-DSA
  (FALCON) standard is still a draft (FIPS 206 not final).
- **Candidate for chainpq:** None now. Record FN-DSA as a genuinely *reserved*
  (not derivable) family so it is not confused with the active ML-DSA siblings
  (contrast SPEC-4). Revisit only after FIPS 206 finalizes and the registry
  defines its parameters.
- **Type:** tracking
- **Blocking/depends-on:** blocked on FIPS 206 finalization + registry param
  definition + a Go primitive.
- **Confidence:** verified
- **Sources:** [raw.githubusercontent.com/pqdh/pqhd/c98c938…/registry/registry.json],
  [pqhd.projecteleven.com]

---

### [SPEC-11] `crypto/mldsa` availability note — stdlib since Go 1.26, not 1.27
- **Area:** FIPS
- **Signal:** pkg.go.dev states `crypto/mldsa` "is available if using v1.26.0 or
  later" (and returns an error under FIPS 140-3 module v1.0.0). chainpq's README
  and COMPATIBILITY.md state ML-DSA "lives in the standard library `crypto/mldsa`
  from Go 1.27." chainpq's own *minimum* is 1.27.4 for the tested toolchain, but
  the "from Go 1.27" attribution for the package's first availability is off by
  one minor version.
- **Candidate for chainpq:** Minor doc precision — either keep 1.27 as chainpq's
  tested/required floor but note the package first appeared in 1.26, or soften
  "from Go 1.27" to "requires Go 1.27+ (package available since 1.26)". Low
  priority; does not affect the build (chainpq requires 1.27.4 regardless).
- **Type:** fix
- **Blocking/depends-on:** none.
- **Confidence:** verified
- **Sources:** [pkg.go.dev/crypto/mldsa], [README.md Requirements],
  [docs/COMPATIBILITY.md L14-16]

---

## Open questions

- **#26872 final form.** The PR is open with outstanding change-requests. The
  exported helper name (`hd.AccountKeyDerivations`), the flag spelling
  (`--legacy-bip44`), and whether the PQHD-by-default decision survives review
  are not final. The *path and scheme-201 adoption* are verified from the PR;
  the API surface is not. Which tagged cosmos-sdk release will first carry it is
  unknown.
- **PQHD test vectors for non-201 schemes.** chainpq pins 200/202 ML-DSA vectors,
  but I did not confirm whether the upstream `test-vectors/` directory at
  `c98c938` contains vectors for the SLH-DSA (300–311) or ML-KEM (100–102)
  schemes. If it does not, those families have no official parity target even
  before the stdlib-primitive question (SPEC-5).
- **EIP-8051 / EIP-8164 line-level details.** Read via the eips.ethereum.org
  summaries and the pq.ethereum.org blog, not a full normative read. Gas
  figures, exact addresses, and fork targeting are draft and may move.
- **ERC-8517.** Named as the validator-key companion to ERC-8499 in the 8499
  page summary; not separately fetched/verified. Its status is unknown here.
- **ERC-8499 formal status.** The `ercs.ethereum.org` page exposed no
  Draft/Review/Final status field, so the ERC's lifecycle stage could not be
  confirmed.
- **FIPS 206 (FN-DSA/FALCON).** No finalization date confirmed; treated as
  still-draft per the registry's own note.
