# spec-tracker candidates

External-signal pass for the chainpq next-steps harness. Scope: the specs and
upstream efforts chainpq depends on — PQHD v0.1.0 draft, the PQHD registry,
FIPS 203/204/205/206, the Cosmos SDK PQ/BIP-85 effort, and Ethereum PQ work.
Facts first (with primary sources), then what chainpq could do. Nothing here
implies real-funds readiness; the independent-audit gate stands above every
candidate.

Re-verified **2026-12-06** against primary sources (upstream repos, EIP/ERC
pages, pkg.go.dev, NIST/IETF). The repo pin was set 2026-12-05. This is an
**update** of the immediately-prior pass (same day): every moving item was
independently re-fetched and is **unchanged** since that pass — the PQHD pin
still matches HEAD, cosmos-sdk #26872 is still open/blocked, EIP-8051/8164 are
still Draft, FIPS 206 is still a draft, and Go stdlib still has no SLH-DSA.
Resolved candidates (ML-DSA-44/87 schemes, "active" doc wording, EIP-8051
caveat, the README Go-1.26 wording) are kept below marked **RESOLVED** so the
synthesizer does not re-propose them. One prior residual (README "from Go 1.27"
line) is now also resolved and re-marked.

---

### [SPEC-1] PQHD upstream pin is still current — no drift, no tags
- **Area:** PQHD
- **Signal:** `github.com/pqdh/pqhd` HEAD of `main` is still
  `c98c9389875e280a6726edb57a62b8b58859bd18` (top commit, merge of PR #6, dated
  Oct 12, 2026) — the exact pinned commit. Re-fetched 2026-12-06 from the live
  commits page: nothing has landed since that merge; the latest commits are all
  Oct 11–12, 2026. No release tags/releases are exposed, so the commit hash
  remains the only possible pin (matches `PROVENANCE.json`).
- **Candidate for chainpq:** No re-pin action. Keep "PQHD draft tracking" open as
  pure monitoring. Optionally record a dated "pin re-verified current 2026-12-06"
  note in CHANGELOG/DERIVATION. Do **not** touch the KDF, vectors, or
  EXPERIMENTAL marker.
- **Type:** tracking
- **Blocking/depends-on:** any action blocked until upstream advances or tags a
  release; re-pin would then be a coordinated move (code + vectors +
  `testdata/pqhd-v0.1.0/PROVENANCE.json` pin + CHANGELOG), never a bare bump.
- **Confidence:** verified
- **Sources:** [github.com/pqdh/pqhd/commits/main (fetched 2026-12-06)],
  [testdata/pqhd-v0.1.0/PROVENANCE.json], [docs/DERIVATION.md L16]

---

### [SPEC-2] Cosmos SDK PR #26872 adopts chainpq's EXACT PQHD path as the default — still OPEN/BLOCKED
- **Area:** Cosmos/BIP-85
- **Signal:** cosmos-sdk PR #26872, "feat(crypto/hd)!: derive ML-DSA-65 account
  keys with PQHD (BIP85) by default," is **still open and blocked** (re-fetched
  2026-12-06): GitHub shows "Requested changes must be addressed to merge."
  Blocking change-requests: dianab-cl (Nov 13, `go mod tidy`) and aljo242
  (Nov 14/17 — overwrite-safety: a failed `keys add` could delete an existing
  key before validation; plus `go mod tidy`, merge-main, changelog Bug Fixes
  entry). zmanian pushed fixes Nov 17 and asked for re-review of head `7ba669f`
  on Dec 3 (reports signing/tidy/lint/build/test green, threads resolved, but
  the earlier change-requests still show as blocking). No milestone or target
  release named; added to the "Interchain Public Works" project Oct 13. Head
  branch `feat/pqhd-mldsa65-account-keys`; patch coverage ~95.97%. It makes the
  PQHD BIP-85 scheme the **default** derivation for CLI-created ML-DSA-65 keys on
  `m/83696968'/505153'/coin_type'/201'/account'/index'` (all hardened) —
  **byte-identical to chainpq's path and scheme index 201**. Exposed helpers
  (read from the PR in the prior pass; not re-diffed this pass): `hd.
  AccountKeyDerivations(coinType, account, index)`, `hd.MlDsa65BIP85`, `hd.
  CreateMlDsa65BIP85Path(...)`, `hd.DeriveBIP85Entropy(masterPriv, chainCode,
  path, numBytes)`; sentinels `hd.ErrMlDsa65BIP85Mnemonic`/
  `hd.ErrMlDsa65BIP85Path`. The old `--bip85` flag was removed (unreleased);
  opt-out is `--legacy-bip44` (requires `--key-type ml_dsa_65`; not combinable
  with Ledger / pubkey import / multisig). Requires a 24-word BIP-39 mnemonic;
  nonempty passphrase needs `--interactive`. Breaking (`!`), documented in
  `UPGRADING.md`.
- **Candidate for chainpq:** This is the convergence chainpq's roadmap bets on.
  (a) Track #26872 to merge and to the SDK release that carries it; (b) once
  merged, add a **mnemonic-level derivation-parity** test that derives from a
  shared 24-word mnemonic in BOTH chainpq and the new SDK default and asserts
  identical `xi` / public key — promoting the currently-true-for-v0.55.2
  "derivation parity = NO" to a real parity test against the PQHD-default SDK;
  (c) keep the existing raw-bytes signature/format adapter for pre-#26872
  (`--legacy-bip44`) SDKs.
- **Type:** feature (interop test) + tracking
- **Blocking/depends-on:** blocked until #26872 merges and ships in a tagged
  cosmos-sdk release; the "derivation parity = NO" claim in
  `docs/COMPATIBILITY.md` is pinned to v0.55.2's *old* default and must not
  change until a PQHD-default SDK is actually testable.
- **Confidence:** verified (path + default change + open/blocked state + review
  history, all re-read from the live PR 2026-12-06); likely (final merged form
  and target release, since the PR is open and breaking)
- **Sources:** [github.com/cosmos/cosmos-sdk/pull/26872 (fetched 2026-12-06)],
  [docs/COMPATIBILITY.md L93-99]
- **Pointer to code-auditor:** chainpq's BIP-85 step and the SDK's must agree
  byte-for-byte (key string `"bip-entropy-from-k"`, SHAKE256 `L=32`). If the
  auditor flags any detail of `experimental/pqhdv010`'s BIP-85/entropy path,
  cross-check it against #26872's `hd.DeriveBIP85Entropy` /
  `hd.CreateMlDsa65BIP85Path` before claiming parity.

---

### [SPEC-3] ML-DSA-44 (200) and ML-DSA-87 (202) schemes — RESOLVED (merged)
- **Area:** PQHD / FIPS
- **Signal:** The registry marks indices 200/201/202 (ML-DSA-44/65/87) all
  "active" at the pinned commit; stdlib `crypto/mldsa` exposes all three param
  sets on the same 32-byte-seed API.
- **Candidate for chainpq:** **Done.** chainpq now derives/signs/verifies all
  three ML-DSA parameter sets behind the `signature` wrapper and the `Scheme`
  registry (`derivation.MLDSA44`/`MLDSA65`/`MLDSA87`), each gated on its pinned
  vectors (CHANGELOG [Unreleased]; ROADMAP "Additional schemes"; DERIVATION.md
  §families table L103). Registry-pin regression now table-driven over
  200/201/202 (`registry-200/201/202.json`). No new candidate — do not
  re-propose. Residual (test-coverage, for the code-auditor, not a spec action):
  vectors expose `public_key_sha256` only (no signature vectors), so sign/verify
  stays round-trip-tested, not vector-compared — same gap for all three schemes.
- **Type:** fix — **RESOLVED**
- **Blocking/depends-on:** none.
- **Confidence:** verified
- **Sources:** [CHANGELOG.md L12-33, L57-62], [docs/ROADMAP.md L59-65],
  [docs/DERIVATION.md L103-113], [pkg.go.dev/crypto/mldsa]

---

### [SPEC-4] Docs "reserved" vs registry "active" wording — RESOLVED (merged)
- **Area:** PQHD
- **Signal:** A prior pass flagged DERIVATION.md/ROADMAP.md calling 200/202
  "reserved" while the registry marks them "active."
- **Candidate for chainpq:** **Done.** DERIVATION.md L109-113 now reads the PQHD
  registry marks three ML-DSA indices **active** — 200/201/202 — and all three
  are derivable in this build; ROADMAP "Additional schemes" says the same. No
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
  accepted `crypto/slhdsa` proposal** (pkg.go.dev + search surface only ML-DSA in
  stdlib — `crypto/mldsa`, published go1.27.0 on 2026-08-19 — and third-party
  SLH-DSA impls such as `cloudflare/circl`, `gmsm/slhdsa`, and a luxfi stub).
  New adjacent signal (informational, not a chainpq action): NIST published
  **SP 800-230 IPD** (Apr 2026) proposing *additional* SLH-DSA parameter sets for
  limited-signature use cases — comment period closed Jun 12, 2026; does not
  change the FIPS 205 base or the stdlib gap. chainpq's stated principle is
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
- **Sources:** [pkg.go.dev search — crypto/mldsa present, no crypto/slhdsa],
  [csrc.nist.gov/news/2026/nist-releases-draft-sp-800-230], [NIST FIPS 205],
  [golang-dev PQC thread groups.google.com/g/golang-dev/c/-hmSqJm03V0]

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
- **Sources:** [pkg.go.dev/crypto/mlkem], [docs/ROADMAP.md L66-68]

---

### [SPEC-7] EIP-8051 on-chain ML-DSA precompile — caveat RESOLVED; remains ML-DSA-44-only
- **Area:** Ethereum/ERC
- **Signal:** EIP-8051 "Precompile for ML-DSA signature verification" is still
  **Draft** (re-fetched 2026-12-06; Standards Track / Core; created 2025-10-15).
  Scope is **NIST level II (128-bit)** = **ML-DSA-44 only**; the page explicitly
  **excludes levels III and IV** (so ML-DSA-65/87 are out). As drafted it takes
  an **expanded** public key — full `A_hat` (16,384 B) + `tr` (32 B) + `t1` in
  NTT domain (4,096 B) = **20,512 bytes** — not chainpq's 1312-byte FIPS 204
  encoded ML-DSA-44 key; it specifies a **32-byte message** input hashed with
  `tr` into μ, with **no FIPS 204 message framing and no context input**, whereas
  chainpq signs FIPS-framed arbitrary-length messages.
  (Note: a prior pass wrote "levels III/V"; the live page says it excludes
  "III and IV" — immaterial to the conclusion that only ML-DSA-44/level II is in
  scope.)
- **Candidate for chainpq:** **Doc caveat already added** — `docs/COMPATIBILITY.md`
  (L185-203) spells out EIP-8051's Draft/ML-DSA-44-only status and the
  key-encoding/message-framing mismatch (even for chainpq's new scheme-200 key).
  Remaining action is **tracking only**: watch EIP-8051 toward Review/Last Call
  and a live precompile. The on-chain-interop link to chainpq's ML-DSA-44
  (scheme 200) stands, but with the encoding/framing conversion caveat.
- **Type:** tracking (doc refinement RESOLVED)
- **Blocking/depends-on:** EIP-8051 is Draft and unshipped; any on-chain claim
  stays prohibited until a precompile is live on mainnet.
- **Confidence:** verified (status/scope/key-encoding re-confirmed on the live
  page); gas/fork-timing figures remain draft/rough.
- **Sources:** [eips.ethereum.org/EIPS/eip-8051 (fetched 2026-12-06)],
  [docs/COMPATIBILITY.md L54, L185-203]

---

### [SPEC-8] EIP-8164 — ML-DSA-44 native key delegation via EIP-7702
- **Area:** Ethereum/ERC
- **Signal:** EIP-8164 "Native Key Delegation for EOAs" is **Draft** (Standards
  Track / Core; created 2026-02-17; re-fetched 2026-12-06). It adds a `0xef0101`
  delegation designator on top of EIP-7702's `0xef0100`, embedding an
  **ML-DSA-44** public key (1312-byte key / 2420-byte signature; NIST Level 1,
  128-bit PQ) directly in the account's code — **no contract, no code
  execution**. Conversion is **one-way**: once an account is `0xef0101`, ECDSA
  txs and EIP-7702 authorizations from it are rejected and it cannot revert to
  `0xef0100`; native-key accounts cannot also use EIP-7702 code delegation
  (listed as future work). Reuses EIP-7702's per-authorization gas constants.
  One of several active AA / EOA-migration efforts around **ML-DSA-44**.
- **Candidate for chainpq:** Tracking only. Confirms the AA direction chainpq's
  Ethereum prototype gestures at is moving — but around **ML-DSA-44**,
  reinforcing SPEC-7. Keep the adapter's "prototype, not a ratified ERC" framing
  and cite EIP-8164/EIP-7702 as the real direction of travel
  (COMPATIBILITY.md already mentions EIP-8164).
- **Type:** tracking
- **Blocking/depends-on:** draft; nothing to implement.
- **Confidence:** verified (title/status/created/param-set and the one-way
  `0xef0101` mechanism re-read from the live page 2026-12-06)
- **Sources:** [eips.ethereum.org/EIPS/eip-8164 (fetched 2026-12-06)],
  [docs/COMPATIBILITY.md L202]

---

### [SPEC-9] ERC-8499 confirmed distinct (SLH-DSA/HKDF); ERC-8517 is its validator-key sibling
- **Area:** Ethereum/ERC
- **Signal:** ERC-8499 "Hash-Based Key Derivation from BIP-39" derives **SLH-DSA**
  (FIPS 205) account-key seeds via **HKDF-SHA512** from the BIP-39 seed and
  states the derivation "never passes through BIP-32 or any elliptic-curve
  operation" — confirming chainpq's docs that PQHD (ML-DSA, BIP-85 over hardened
  BIP-32) and ERC-8499 are separate and non-interoperable. The page names
  **ERC-8517** as the companion that derives validator consensus keys (unrelated
  tree, out of ERC-8499 scope). No status/lifecycle field is exposed on the page.
  (Carried from the prior pass; not re-fetched this pass — no signal it moved.)
- **Candidate for chainpq:** No change to the PQHD≠ERC-8499 section (accurate,
  DERIVATION.md L115-127). The ERC-8517 validator-key pointer is **already
  present** in DERIVATION.md and COMPATIBILITY.md. Pure tracking/doc; nothing to
  add.
- **Type:** tracking
- **Blocking/depends-on:** none; informational.
- **Confidence:** likely (scope/derivation confirmed in the prior same-day pass;
  not independently re-fetched this pass); ERC-8499's lifecycle status remains
  unknown (no field exposed).
- **Sources:** [ercs.ethereum.org/ERCS/erc-8499], [docs/DERIVATION.md L115-127],
  [docs/COMPATIBILITY.md L211-216]

---

### [SPEC-10] FN-DSA (400/401) reserved pending FIPS 206 — future-only
- **Area:** PQHD / FIPS
- **Signal:** The pinned registry lists FN-DSA-512/1024 (400/401) status
  **"reserved"** (output_bytes/inputs "not yet defined"). Re-checked 2026-12-06:
  **FIPS 206 is still a draft** — NIST submitted the FN-DSA (FALCON) draft for
  approval Aug 28, 2025; Perlner's 6th PQC-Conference slides said an Initial
  Public Draft was expected "soon," but no primary NIST page this pass confirms
  the IPD was actually published; vendor explainers extrapolate a final in late
  2026 / early 2027. IETF drafts (LAMPS certificates/CMS, TLS) are being written
  against it (May 2026 I-Ds) but are not standards. No Go stdlib FN-DSA
  primitive.
- **Candidate for chainpq:** None now. Record FN-DSA as genuinely *reserved*
  (not derivable), distinct from the active ML-DSA siblings. Revisit only after
  FIPS 206 finalizes, the registry defines params, and a Go primitive exists.
- **Type:** tracking
- **Blocking/depends-on:** blocked on FIPS 206 finalization + registry param
  definition + a Go primitive (none yet).
- **Confidence:** verified (registry reserved; FIPS 206 still draft per NIST
  pqc-forum + vendor sources); publication date itself unconfirmed by a primary
  NIST page.
- **Sources:** [csrc.nist.gov FIPS 206 project / pqc-forum "FIPS 206 Status
  Update"], [csrc.nist.gov/media/presentations/2025/fips-206-fn-dsa-(falcon)],
  [datatracker.ietf.org/doc/draft-ietf-lamps-fn-dsa-certificates],
  [PQHD registry/registry.json @ c98c938]

---

### [SPEC-11] `crypto/mldsa` availability wording — stdlib since Go 1.26 — RESOLVED (both docs)
- **Area:** FIPS
- **Signal:** pkg.go.dev states `crypto/mldsa` is available from v1.26.0 (and
  errors under the FIPS 140-3 module v1.0.0). A prior pass flagged README and
  COMPATIBILITY attributing it to "Go 1.27."
- **Candidate for chainpq:** **Done — fully resolved this pass.** Both docs now
  match: `docs/COMPATIBILITY.md` L14 reads "`crypto/mldsa` has been in the stdlib
  since Go 1.26; chainpq's 1.27.4 floor is a conservative minimum," and
  `README.md` L23 now reads "ML-DSA lives in the standard library `crypto/mldsa`
  (in the stdlib since Go 1.26; chainpq's 1.27+ floor is a conservative
  minimum)." The prior-pass README residual ("from Go 1.27") is gone. No
  remaining action. Do not re-propose.
- **Type:** fix — **RESOLVED**
- **Blocking/depends-on:** none.
- **Confidence:** verified
- **Sources:** [pkg.go.dev/crypto/mldsa], [README.md L23],
  [docs/COMPATIBILITY.md L14], [CHANGELOG.md L81-83]

---

## Open questions

- **#26872 final form.** Still open and blocked on two change-requests
  (dianab-cl, aljo242) despite zmanian's Dec 3 re-review request on head
  `7ba669f`. The helper names / error sentinels / `--legacy-bip44` spelling were
  read from the PR in the prior same-day pass; the PR is breaking and may change
  before merge, and the PQHD-by-default decision could still be revised in
  review. Which tagged cosmos-sdk release first carries it is unknown (no
  milestone).
- **PQHD test vectors for non-ML-DSA schemes.** chainpq pins 200/201/202 ML-DSA
  vectors; not re-confirmed whether upstream `test-vectors/` at `c98c938`
  contains vectors for SLH-DSA (300–311) or ML-KEM (100–102). If absent, those
  families have no official parity target even before the stdlib-primitive
  question (SPEC-5). None of those schemes are implemented, so this is
  future-only.
- **EIP-8051 level wording.** The live page excludes "levels III and IV" (prior
  pass wrote "III/V"). ML-DSA-44 = level II is unambiguous; the roman-numeral
  tail does not affect any chainpq claim, but exact gas figures, addresses, and
  fork targeting remain draft and may move.
- **ERC-8499 / ERC-8517 lifecycle status.** ERC-8499 exposes no
  Draft/Review/Final field; ERC-8517 confirmed only as the named validator-key
  companion. Not independently re-fetched this pass. Lifecycle stages
  unconfirmed.
- **FIPS 206 (FN-DSA) publication date.** No confirmed IPD publication or
  finalization date from a primary NIST page this pass; treated as still-draft
  per the registry note, NIST pqc-forum signals, and vendor extrapolation
  (final ~late-2026/early-2027).
- **SP 800-230 (additional SLH-DSA params).** NIST IPD published Apr 2026,
  comments closed Jun 2026; final form and whether it adds registry-relevant
  SLH-DSA parameter sets is not yet settled. Informational only — SLH-DSA is
  blocked in chainpq on the stdlib primitive regardless (SPEC-5).
