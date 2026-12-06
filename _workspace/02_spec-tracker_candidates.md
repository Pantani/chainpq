# spec-tracker candidates

External-signal pass for the chainpq next-steps harness. Scope: the specs and
upstream efforts chainpq depends on — PQHD v0.1.0 draft, the PQHD registry,
FIPS 203/204/205/206, the Cosmos SDK PQ/BIP-85 effort, and Ethereum PQ work.
Facts first (with primary sources), then what chainpq could do. Nothing here
implies real-funds readiness; the independent-audit gate stands above every
candidate.

Re-verified 2026-12-06 against primary sources (upstream repos, the live
registry, EIP/ERC pages, pkg.go.dev). The repo pin was set 2026-12-05. This is
an **update** of the prior pass: several candidates are now **RESOLVED** by work
already merged (ML-DSA-44/87 schemes, "active" doc wording, EIP-8051 caveat in
COMPATIBILITY.md); they are kept below marked resolved so the synthesizer does
not re-propose them. The still-open signals are refreshed.

---

### [SPEC-1] PQHD upstream pin is still current — no drift, no tags
- **Area:** PQHD
- **Signal:** `github.com/pqdh/pqhd` HEAD of `main` is still
  `c98c9389875e280a6726edb57a62b8b58859bd18` (top commit, merge of PR #6, dated
  Oct 12, 2026) — the exact pinned commit. Re-fetched 2026-12-06: nothing has
  landed since; no tags/releases exist, so the commit hash remains the only
  possible pin.
- **Candidate for chainpq:** No re-pin action. Keep "PQHD draft tracking" open as
  pure monitoring. Optionally record a dated "pin re-verified current 2026-12-06"
  note in CHANGELOG/DERIVATION. Do **not** touch the KDF, vectors, or
  EXPERIMENTAL marker.
- **Type:** tracking
- **Blocking/depends-on:** any action blocked until upstream advances or tags a
  release; re-pin would then be a coordinated move (code + vectors +
  `PROVENANCE.json` pin + CHANGELOG), never a bare bump.
- **Confidence:** verified
- **Sources:** [github.com/pqdh/pqhd/commits/main], [github.com/pqdh/pqhd/tags],
  [testdata/pqhd-v0.1.0/PROVENANCE.json]

---

### [SPEC-2] Cosmos SDK PR #26872 adopts chainpq's EXACT PQHD path as the default — still OPEN
- **Area:** Cosmos/BIP-85
- **Signal:** cosmos-sdk PR #26872, "feat(crypto/hd)!: derive ML-DSA-65 account
  keys with PQHD (BIP85) by default," is **still open and blocked** (re-fetched
  2026-12-06): change-requests from dianab-cl (Nov 13) and aljo242 (Nov 17)
  remain blocking; zmanian asked for re-review Dec 3; latest event is a Dec 4
  cross-reference. No milestone/target release named. It makes the PQHD BIP-85
  scheme the **default** derivation for CLI-created ML-DSA-65 keys on
  `m/83696968'/505153'/coin_type'/201'/account'/index'` (all hardened) —
  **byte-identical to chainpq's path and scheme index 201**. New/updated detail
  this pass: the exposed helpers are `hd.AccountKeyDerivations(coinType,
  account, index)`, `hd.MlDsa65BIP85`, `hd.CreateMlDsa65BIP85Path(...)`, and
  `hd.DeriveBIP85Entropy(masterPriv, chainCode, path, numBytes)`, plus sentinel
  errors `hd.ErrMlDsa65BIP85Mnemonic`/`hd.ErrMlDsa65BIP85Path`. The old
  `--bip85` flag was **removed** (unreleased); opt-out is `--legacy-bip44`
  (requires `--key-type ml_dsa_65`; not combinable with Ledger/pubkey
  import/multisig). Requires a 24-word BIP-39 mnemonic; nonempty passphrase
  needs `--interactive`. PR is breaking (`!`), documented in `UPGRADING.md`.
- **Candidate for chainpq:** This is the convergence chainpq's roadmap bets on.
  (a) Track #26872 to merge and to the SDK release that carries it; (b) once
  merged, add a **mnemonic-level derivation-parity** test that derives from a
  shared 24-word mnemonic in BOTH chainpq and the new SDK default and asserts
  identical xi / public key — promoting the currently-false "derivation parity =
  NO" to a real parity test against the PQHD-default SDK; (c) keep the existing
  raw-bytes signature/format adapter for pre-#26872 (`--legacy-bip44`) SDKs.
- **Type:** feature (interop test) + tracking
- **Blocking/depends-on:** blocked until #26872 merges and ships in a tagged
  cosmos-sdk release; the "derivation parity = NO" claim in
  `docs/COMPATIBILITY.md` is pinned to v0.55.2's *old* default and must not
  change until a PQHD-default SDK is actually testable.
- **Confidence:** verified (path + default change + open/blocked state + helper
  names, all read from the live PR); likely (final merged form and target
  release, since the PR is open and breaking)
- **Sources:** [github.com/cosmos/cosmos-sdk/pull/26872]
- **Pointer to code-auditor:** chainpq's BIP-85 step and the SDK's must agree
  byte-for-byte (key string `"bip-entropy-from-k"`, SHAKE256 `L=32`). If the
  auditor flags any detail of `experimental/pqhdv010`'s BIP-85/entropy path,
  cross-check it against #26872's `hd.DeriveBIP85Entropy` /
  `hd.CreateMlDsa65BIP85Path` before claiming parity.

---

### [SPEC-3] ML-DSA-44 (200) and ML-DSA-87 (202) schemes — RESOLVED (merged)
- **Area:** PQHD / FIPS
- **Signal:** The registry marks indices 200/201/202 (ML-DSA-44/65/87) all
  "active" at the pinned commit and in the live registry; stdlib `crypto/mldsa`
  exposes all three param sets on the same 32-byte-seed API.
- **Candidate for chainpq:** **Done.** chainpq now derives/signs/verifies all
  three ML-DSA parameter sets behind the `signature` wrapper and the `Scheme`
  registry (`derivation.MLDSA44`/`MLDSA65`/`MLDSA87`), each gated on its pinned
  vectors (CHANGELOG [Unreleased]; ROADMAP "Additional schemes"; DERIVATION.md
  §families table). No new candidate — do not re-propose. Residual: vectors
  expose `public_key_sha256` only (no signature vectors), so sign/verify stays
  round-trip-tested, not vector-compared — same gap for all three schemes; this
  is a test-coverage note for the code-auditor, not a spec action.
- **Type:** fix — **RESOLVED**
- **Blocking/depends-on:** none.
- **Confidence:** verified
- **Sources:** [CHANGELOG.md L10-18], [docs/ROADMAP.md L59-65],
  [docs/DERIVATION.md L103-113],
  [raw.githubusercontent.com/pqdh/pqhd/c98c938…/registry/registry.json],
  [pkg.go.dev/crypto/mldsa]

---

### [SPEC-4] Docs "reserved" vs registry "active" wording — RESOLVED (merged)
- **Area:** PQHD
- **Signal:** Prior pass flagged DERIVATION.md/ROADMAP.md calling 200/202
  "reserved" while the registry marks them "active."
- **Candidate for chainpq:** **Done.** DERIVATION.md now reads "The PQHD registry
  marks three ML-DSA signature indices **active** — 200/201/202 — and all three
  are derivable in this build"; ROADMAP "Additional schemes" says the same. No
  remaining doc-accuracy action. Do not re-propose.
- **Type:** fix — **RESOLVED**
- **Blocking/depends-on:** none.
- **Confidence:** verified
- **Sources:** [docs/DERIVATION.md L109-113], [docs/ROADMAP.md L59-65]

---

### [SPEC-5] SLH-DSA (300–311) is active in the registry but absent from Go stdlib
- **Area:** PQHD / FIPS
- **Signal:** The pinned registry lists twelve SLH-DSA parameter sets (300–311,
  SHA2 + SHAKE families) all "active" (FIPS 205, final Aug 2024). Re-checked
  2026-12-06: Go's standard library still has **no** SLH-DSA package and **no
  accepted `crypto/slhdsa` proposal** (search of pkg.go.dev + golang/go issue
  tracker found only the 2023 golang-dev PQC thread and third-party impls such
  as `cloudflare/circl`, `emmansun/gmsm/slhdsa`). chainpq's stated principle is
  stdlib-only, never hand-rolled crypto.
- **Candidate for chainpq:** Keep SLH-DSA on the roadmap as a *candidate* with
  the hard blocker recorded: adding it today needs a non-stdlib primitive,
  conflicting with the stdlib-only rule. Action is a tracking item — watch for a
  Go stdlib `crypto/slhdsa` proposal — not an implementation task. ROADMAP
  already states this blocker; no new action.
- **Type:** tracking (feature blocked)
- **Blocking/depends-on:** blocked on a Go stdlib SLH-DSA package (still none as
  of this pass).
- **Confidence:** verified (registry active; stdlib absence re-confirmed)
- **Sources:** [raw.githubusercontent.com/pqdh/pqhd/c98c938…/registry/registry.json],
  [golang-dev thread groups.google.com/g/golang-dev/c/-hmSqJm03V0],
  [pkg.go.dev search — no crypto/slhdsa], [NIST FIPS 205]

---

### [SPEC-6] ML-KEM (100–102) is active and in Go stdlib (`crypto/mlkem`) — out of scope by design
- **Area:** FIPS
- **Signal:** The pinned registry lists ML-KEM-512/768/1024 (100–102) "active."
  Go stdlib ships `crypto/mlkem` (present in go1.27.4). KEM is feasible on the
  toolchain chainpq already requires.
- **Candidate for chainpq:** No MVP action — chainpq is a **signature** library
  and KEM is explicitly out of scope. Record only that the *feasibility* blocker
  is gone (stdlib KEM exists): any future key-establishment need would be a
  separate capability behind its own API, never a change to the signing path.
  Parked tracking note. ROADMAP already frames this correctly.
- **Type:** tracking
- **Blocking/depends-on:** out of scope by design.
- **Confidence:** verified
- **Sources:** [pkg.go.dev/crypto/mlkem],
  [raw.githubusercontent.com/pqdh/pqhd/c98c938…/registry/registry.json]

---

### [SPEC-7] EIP-8051 on-chain ML-DSA precompile — caveat RESOLVED; remains ML-DSA-44-only
- **Area:** Ethereum/ERC
- **Signal:** EIP-8051 "Precompile for ML-DSA signature verification" is still
  **Draft** (re-fetched 2026-12-06; Standards Track / Core; created 2025-10-15;
  no status-change history on the page). Scope is still **NIST level II =
  ML-DSA-44 only**; levels III/V (ML-DSA-65/87) are explicitly excluded. As
  drafted it takes an *expanded* public key (not chainpq's 1312-byte FIPS 204
  encoded key), verifies a fixed-size message without FIPS 204 message framing,
  and exposes no context input.
- **Candidate for chainpq:** **Doc caveat already added** — `docs/COMPATIBILITY.md`
  Ethereum section now spells out EIP-8051's Draft/ML-DSA-44-only status and the
  key-encoding/message-framing mismatch (even for chainpq's new scheme-200 key).
  Remaining action is **tracking only**: watch EIP-8051 toward Review/Last Call
  and a live precompile. The on-chain-interop link to chainpq's ML-DSA-44
  (scheme 200) stands, but with the encoding/framing conversion caveat.
- **Type:** tracking (doc refinement RESOLVED)
- **Blocking/depends-on:** EIP-8051 is Draft and unshipped; any on-chain claim
  stays prohibited until a precompile is live on mainnet.
- **Confidence:** verified (status/scope re-confirmed); gas/fork-timing figures
  remain draft/rough.
- **Sources:** [eips.ethereum.org/EIPS/eip-8051], [docs/COMPATIBILITY.md L54,
  L185-203]

---

### [SPEC-8] EIP-8164 — ML-DSA-44 native key delegation via EIP-7702
- **Area:** Ethereum/ERC
- **Signal:** EIP-8164 (created Feb 2026) proposes ML-DSA-44 native key
  delegation through a `0xef0101` designator extending the EIP-7702 delegation
  prefix space (~50,000-gas intrinsic verification). One of several active AA /
  EOA-migration efforts around **ML-DSA-44**.
- **Candidate for chainpq:** Tracking only. Confirms the AA direction chainpq's
  Ethereum prototype gestures at is moving, but around **ML-DSA-44**, reinforcing
  SPEC-7. Keep the adapter's "prototype, not a ratified ERC" framing and cite
  EIP-8164/EIP-7702 as the real direction of travel (COMPATIBILITY.md already
  mentions EIP-8164).
- **Type:** tracking
- **Blocking/depends-on:** draft; nothing to implement.
- **Confidence:** likely (via eips.ethereum.org listing + EF/search summary; not
  deep-read line by line this pass)
- **Sources:** [eips.ethereum.org/EIPS/eip-8164], [eips.ethereum.org/EIPS/eip-8051]

---

### [SPEC-9] ERC-8499 confirmed distinct (SLH-DSA/HKDF); ERC-8517 is its validator-key sibling
- **Area:** Ethereum/ERC
- **Signal:** Re-fetched 2026-12-06: ERC-8499 "Hash-Based Key Derivation from
  BIP-39" derives **SLH-DSA** (FIPS 205) account-key seeds via **HKDF-SHA512**
  from the BIP-39 seed and the abstract states the derivation "never passes
  through BIP-32 or any elliptic-curve operation" — confirming chainpq's docs
  that PQHD (ML-DSA, BIP-85 over hardened BIP-32) and ERC-8499 are separate and
  non-interoperable. The page **explicitly** names **ERC-8517** as the companion
  that derives validator consensus keys (unrelated tree, out of ERC-8499 scope).
  No status/lifecycle field is exposed on the ERC-8499 page.
- **Candidate for chainpq:** No change to the PQHD≠ERC-8499 section (accurate).
  The one-line ERC-8517 validator-key pointer is **already present** in both
  DERIVATION.md and COMPATIBILITY.md. Pure tracking/doc; nothing to add.
- **Type:** tracking
- **Blocking/depends-on:** none; informational.
- **Confidence:** verified (ERC-8499 scope/derivation and the named ERC-8517
  companion both confirmed on the live page); ERC-8499's lifecycle status
  remains unknown (no field exposed).
- **Sources:** [ercs.ethereum.org/ERCS/erc-8499], [docs/DERIVATION.md L115-127],
  [docs/COMPATIBILITY.md L211-216]

---

### [SPEC-10] FN-DSA (400/401) reserved pending FIPS 206 — future-only
- **Area:** PQHD / FIPS
- **Signal:** The pinned registry lists FN-DSA-512/1024 (400/401) status
  **"reserved"** (output_bytes/inputs "not yet defined"). Re-checked 2026-12-06:
  **FIPS 206 is still a draft** — NIST sent it for approval Aug 28, 2025; the
  Initial Public Draft was described as "basically written, awaiting approval"
  in a 2025 NIST presentation; no confirmed publication/finalization date (final
  expected late-2026/early-2027 per vendor explainers). IETF drafts (LAMPS
  certificates/CMS, TLS, COSE) are being written against it but are not
  standards. No Go stdlib FN-DSA primitive.
- **Candidate for chainpq:** None now. Record FN-DSA as genuinely *reserved* (not
  derivable), distinct from the active ML-DSA siblings. Revisit only after FIPS
  206 finalizes, the registry defines params, and a Go primitive exists.
- **Type:** tracking
- **Blocking/depends-on:** blocked on FIPS 206 finalization + registry param
  definition + a Go primitive (none yet).
- **Confidence:** verified (registry reserved; FIPS 206 still draft)
- **Sources:** [raw.githubusercontent.com/pqdh/pqhd/c98c938…/registry/registry.json],
  [csrc.nist.gov FIPS 206 project / NIST pqc-forum "FIPS 206 Status Update"],
  [datatracker.ietf.org/doc/draft-ietf-lamps-fn-dsa-certificates]

---

### [SPEC-11] `crypto/mldsa` availability note — stdlib since Go 1.26, not 1.27 — RESOLVED (merged)
- **Area:** FIPS
- **Signal:** pkg.go.dev states `crypto/mldsa` is available from v1.26.0 (and
  errors under the FIPS 140-3 module). Prior pass flagged README/COMPATIBILITY
  attributing it to "Go 1.27."
- **Candidate for chainpq:** **Addressed.** `docs/COMPATIBILITY.md` now reads
  "`crypto/mldsa` has been in the stdlib since Go 1.26; chainpq's 1.27.4 floor is
  a conservative minimum." Residual: README Requirements still says "ML-DSA lives
  in the standard library `crypto/mldsa` from Go 1.27" (README.md L23) — a minor
  wording mismatch with COMPATIBILITY. Low-priority doc-precision fix; does not
  affect the build (chainpq requires 1.27.4 regardless).
- **Type:** fix (mostly resolved; one README line residual)
- **Blocking/depends-on:** none.
- **Confidence:** verified
- **Sources:** [pkg.go.dev/crypto/mldsa], [README.md L23],
  [docs/COMPATIBILITY.md L14]

---

## Open questions

- **#26872 final form.** Still open and blocked on two change-requests. The
  helper names (`hd.AccountKeyDerivations`, `hd.DeriveBIP85Entropy`,
  `hd.CreateMlDsa65BIP85Path`), error sentinels, and `--legacy-bip44` spelling
  are read from the live PR this pass, but the PR is breaking and may change
  before merge; the PQHD-by-default decision could still be revised in review.
  Which tagged cosmos-sdk release first carries it is unknown (no milestone).
- **PQHD test vectors for non-ML-DSA schemes.** chainpq pins 200/201/202 ML-DSA
  vectors; I did not re-confirm whether the upstream `test-vectors/` at `c98c938`
  contains vectors for SLH-DSA (300–311) or ML-KEM (100–102). If absent, those
  families have no official parity target even before the stdlib-primitive
  question (SPEC-5). None of those schemes are implemented, so this is
  future-only.
- **EIP-8051 / EIP-8164 line-level details.** Read via eips.ethereum.org
  summaries; gas figures, exact addresses, and fork targeting are draft and may
  move. EIP-8164 not deep-read this pass.
- **ERC-8499 / ERC-8517 lifecycle status.** The ERC-8499 page exposes no
  Draft/Review/Final field; ERC-8517 confirmed only as the named validator-key
  companion (not separately fetched). Lifecycle stages unconfirmed.
- **FIPS 206 (FN-DSA) publication date.** No confirmed IPD publication or
  finalization date from a primary NIST page this pass; treated as still-draft
  per the registry note and 2025 NIST signals.
