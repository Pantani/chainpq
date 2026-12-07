# spec-tracker candidates — "lift the five Limits" lens

External-signal pass for the chainpq next-steps harness, run this cycle with a
**specific lens**: the README **Limits** section (`README.md:104–131`) lists five
limits the maintainer wants a plan to **lift**. This file is the external/
spec-and-upstream half: for each limit, the external milestone that must land
before the limit can be **truthfully removed**, its **current status re-verified
today (2026-12-07)** against primary sources, what chainpq would do once it
lands, and an honest verdict on whether the lift is **realistic** or
**effectively permanent**. The in-repo code half is the code-auditor's job.

Nothing here implies real-funds readiness; the independent-audit gate
(`docs/ROADMAP.md:95–106`) stands above every candidate. Facts first (primary
source), then recommendation.

**What changed since the prior pass (2026-12-06):** one material new finding —
the **Go Cryptographic Module is now CMVP-validated** (FIPS 140-3 Certificate
**#5581**, Active, initial validation 2026-11-13), and its approved-algorithm
list includes **ML-DSA** KeyGen/SigGen/SigVer and **ML-KEM**. The prior pass
reported chainpq as flatly "not FIPS-certified" without noting the underlying
module's validation. This reshapes Limit 1(b) — see **[SPEC-L1b]**. Everything
else re-verified **unchanged**: PQHD pin still `c98c938` with no tags, cosmos-sdk
#26872 still open/blocked, EIP-8051/8164 still Draft, ERC-8499 still a distinct
SLH-DSA/HKDF scheme, `crypto/mlkem` in stdlib, `runtime/secret` still
experimental.

The five limits and their IDs below:
- **Limit 1** Not for real funds → **[SPEC-L1a]** (PQHD v1.0) + **[SPEC-L1b]** (FIPS/audit)
- **Limit 2** No native blockchain interop → **[SPEC-L2-cosmos]**, **[SPEC-L2-eth]**, **[SPEC-L2-btc]**, **[SPEC-L2-other]**
- **Limit 3** PQHD is not ERC-8499 → **[SPEC-L3]**
- **Limit 4** ML-DSA, not ML-KEM → **[SPEC-L4]**
- **Limit 5** Best-effort secret wiping → **[SPEC-L5]**

---

## Limit 1 — "Not for real funds"

Two independent external gates, both in `docs/ROADMAP.md:95–106`: (a) PQHD
reaching a stable non-draft v1.0; (b) FIPS certification / independent audit.

### [SPEC-L1a] PQHD v1.0 stable release — gate (a) for Limit 1
- **Area:** PQHD
- **External milestone:** `github.com/pqdh/pqhd` cuts a **stable, non-draft
  v1.0** (or at minimum tags a release), and the derivation stops changing
  between revisions.
- **Current status (verified 2026-12-07):** NOT met, and no motion. HEAD of
  `main` is still `c98c9389875e280a6726edb57a62b8b58859bd18` — the exact pinned
  commit (matches `testdata/pqhd-v0.1.0/PROVENANCE.json` and
  `docs/DERIVATION.md:16`). The only version string in the repo is the commit
  "Draft pqhd v0.1.0 spec…"; the latest commits are all dated Oct 11–12, 2026
  (merge of PR #6). **No release tags and no Releases section exist**, so the
  commit hash remains the only possible pin. The draft is still explicitly
  non-final; keys are not stable across draft revisions (`docs/SECURITY.md:9–11`,
  `docs/ROADMAP.md:60–62`).
- **What chainpq does once it lands:** a **coordinated re-pin** — move code +
  vectors + `testdata/pqhd-v0.1.0/PROVENANCE.json` pin + `docs/DERIVATION.md`
  table + CHANGELOG **together**, never a bare commit bump. Only after v1.0 is
  stable does gate (a) of the hard-gate list clear; the EXPERIMENTAL marker still
  cannot drop until gate (b) (audit) also clears.
- **Type:** tracking (re-pin feature blocked)
- **Blocking/depends-on:** entirely upstream; nothing chainpq can do to
  accelerate. The `docs/ROADMAP.md:60` "derivation expected to change before
  v1.0" statement must stand until upstream says otherwise.
- **Confidence:** verified (HEAD, dates, absence of tags all re-fetched today)
- **Realistic lift or permanent?** **Realistic but not imminent** — depends
  wholly on an upstream draft that has shown no commits in ~8 weeks and has never
  tagged a release. No evidence a v1.0 is near.
- **Sources:** [github.com/pqdh/pqhd/commits/main (fetched 2026-12-07)],
  [https://pqhd.projecteleven.com/], [testdata/pqhd-v0.1.0/PROVENANCE.json],
  [docs/DERIVATION.md:16], [docs/ROADMAP.md:60–62]

### [SPEC-L1b] FIPS certification + independent audit — gate (b) for Limit 1 (STATUS SHIFTED)
- **Area:** FIPS
- **External milestone:** (i) the ML-DSA primitive chainpq relies on is
  CMVP-validated, **and** (ii) chainpq's own surrounding system passes an
  independent third-party security audit (`docs/ROADMAP.md:97–102`).
- **Current status (verified 2026-12-07):**
  - **(i) Primitive-level FIPS 140-3 validation — NOW ACHIEVED upstream.** The
    **Go Cryptographic Module** (vendor **Geomys LLC**, Filippo Valsorda) holds
    **CMVP Certificate #5581**, FIPS 140-3, overall **Level 1**, status
    **Active**, embodiment **Software/MultiChipStand**, sunset **2031-11-12**.
    Validation history: Initial **2026-11-13** (lab Lightship Security), Update
    **2026-11-20**. Its approved algorithms **include ML-DSA KeyGen / SigGen /
    SigVer** (and ML-KEM EncapDecap/KeyGen), all under CAVP cert **A8028**. The
    validated module is **v1.26.0**, selectable at build with
    `GOFIPS140=v1.26.0` (which also enables FIPS 140-3 mode), available from Go
    1.26.12 / 1.27.5 / 1.28. This is the backend behind chainpq's `crypto/mldsa`.
  - **(ii) System-level audit — NOT met.** chainpq itself has had **no
    independent audit** and is not itself a validated module. CMVP validation
    covers the module "when operated in approved mode," with no assurance for
    externally-loaded keys — it validates the **primitive**, not chainpq's
    derivation (`experimental/pqhdv010`), wallet lifecycle, or secret handling.
- **Honest realism on CMVP for an open-source Go library:** chainpq does **not**
  need, and realistically cannot by itself obtain, its own CMVP certificate — a
  module validation requires a NVLAP-accredited testing lab (CAVP algorithm
  testing + CMVP module testing), a Security Policy, an entropy-source (ESV)
  assessment, a named vendor/boundary, lab fees typically in the tens of
  thousands of USD, and a multi-quarter-to-year queue. What actually matters for
  chainpq is that it can **inherit** the Geomys module's validation by building
  under `GOFIPS140=v1.26.0`, so the ML-DSA/SHA/HMAC/PBKDF primitives run in an
  approved module. That removes the "no FIPS-validated primitive exists"
  obstacle; it does **not** FIPS-validate chainpq's own code, and it does **not**
  substitute for the independent audit.
- **What chainpq does now (realistic, before any gate clears):**
  1. Correct the overbroad "not FIPS-certified" framing. README/ROADMAP/SECURITY
     currently imply the whole stack is un-validated; the **primitive is now
     CMVP-validated (cert #5581)** even though chainpq's surrounding system is
     not. Recommend a precise sentence: "chainpq's ML-DSA primitive runs in the
     CMVP-validated Go Cryptographic Module (FIPS 140-3 cert #5581) when built
     with `GOFIPS140=v1.26.0`; chainpq's own derivation and wallet code are
     neither FIPS-validated nor independently audited." This keeps the existing
     true caveat (`README.md:104–107`, `docs/ROADMAP.md:104–106`, "using a
     standard-library primitive does not make the surrounding system validated")
     while fixing the stale "no certification anywhere" impression.
     **[pointer to code-auditor]**: verify chainpq actually builds and passes
     under `GOFIPS140=v1.26.0` / FIPS mode (and that `ErrMLDSAUnavailable`
     behaves as documented in `README.md:24`) before any doc claims inheritance.
  2. Document a FIPS-mode build recipe in `docs/COMPATIBILITY.md`.
- **What lifts the limit:** only (ii) — an **independent third-party audit** —
  combined with [SPEC-L1a] (PQHD v1.0) and dropping EXPERIMENTAL. CMVP of the
  primitive is necessary context but **not sufficient**.
- **Type:** fix (doc precision, available now) + tracking (audit, blocked)
- **Blocking/depends-on:** (i) done upstream; (ii) requires commissioning an
  audit — out of spec-tracker scope, gated behind PQHD v1.0 per the roadmap.
- **Confidence:** verified (CMVP cert #5581 details and ML-DSA scope read off the
  NIST certificate page and `go.dev/doc/security/fips140`); the audit gate is a
  policy fact from the repo, not a spec claim.
- **Realistic lift or permanent?** Gate (b) is **realistic but expensive and
  sequenced**: the primitive-validation obstacle has genuinely cleared this
  month; the system audit is a funding/scheduling decision the maintainer
  controls, but it must wait on PQHD v1.0. The limit as a whole cannot lift until
  Limit 1(a) also clears.
- **Sources:** [https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5581
  (fetched 2026-12-07)], [https://go.dev/doc/security/fips140 (fetched
  2026-12-07)], [docs/ROADMAP.md:97–106], [README.md:104–107],
  [docs/SECURITY.md:1–7]

---

## Limit 2 — "No native blockchain interop"

Per-chain: is there real upstream movement toward a chain **natively** accepting
ML-DSA keys that would let chainpq lift the "nothing on-chain" claim for that
chain? Ordered by closeness.

### [SPEC-L2-cosmos] Cosmos SDK PR #26872 — closest to lifting part of Limit 2
- **Area:** Cosmos/BIP-85
- **External milestone:** #26872 ("feat(crypto/hd)!: derive ML-DSA-65 account
  keys with PQHD (BIP85) by default") **merges** and ships in a **tagged
  cosmos-sdk release**, and a live Cosmos chain activates ML-DSA-65 accounts.
- **Current status (verified 2026-12-07):** **Still open and blocked.** GitHub
  shows "Requested changes must be addressed to merge this pull request." Two
  change-requests remain blocking: **dianab-cl** (Nov 13) and **aljo242**
  (Nov 14/17). On **Dec 3** zmanian noted the inline threads are resolved but the
  earlier change-requests still show as blocking, and asked both reviewers to
  re-review head `7ba669f103` (reports signed-commit / `go mod tidy` / lint /
  build / test all green). **No milestone and no target release version**; it is
  on the "Interchain Public Works" project board and described as experimental,
  pre-v1. The derivation path is
  `m/83696968'/505153'/coin_type'/201'/account'/index'`, all hardened, scheme
  index **201** — **byte-identical to chainpq's PQHD path and ML-DSA-65 index**.
  As of the pinned matrix, only v0.55.1/v0.55.2 expose `crypto/keys/mldsa65` and
  neither carries #26872's by-default PQHD derivation, so chainpq's
  mnemonic-level derivation still diverges from the SDK default
  (`docs/COMPATIBILITY.md:88–91`, `127–133`).
- **What chainpq does once it lands:** (a) re-pin an adapter module to the
  tagged SDK release that carries #26872; (b) add a **mnemonic-level
  derivation-parity** test that derives from one shared 24-word mnemonic in BOTH
  chainpq and the new SDK default and asserts identical `xi` / public key /
  address — promoting the currently-true "derivation parity = NO"
  (`docs/COMPATIBILITY.md:127–133`) to a real parity claim; (c) keep the existing
  raw-bytes signature/format adapter for pre-#26872 (`--legacy-bip44`) SDKs. Even
  then, this lifts only the **Cosmos derivation-parity** half — not "on-chain
  activation," which needs a live chain enabling ML-DSA-65 accounts.
- **Type:** feature (interop/parity test) + tracking
- **Blocking/depends-on:** blocked until #26872 merges **and** ships in a tagged
  release. The "derivation parity = NO" line in `docs/COMPATIBILITY.md` is pinned
  to v0.55.2's **old** default and must not change until a PQHD-default SDK is
  actually testable.
- **Confidence:** verified (open/blocked state, review history, path + default +
  scheme 201 all re-read from the live PR today); likely (final merged form and
  target release — PR is breaking and may change).
- **Realistic lift or permanent?** **Realistic and the single most likely lift**
  of any Limit-2 clause — the PR literally adopts chainpq's exact path/scheme and
  is in active review — but partial (derivation parity, not on-chain activation)
  and blocked on an upstream merge + release with no ETA.
- **Sources:** [github.com/cosmos/cosmos-sdk/pull/26872 (fetched 2026-12-07)],
  [docs/COMPATIBILITY.md:88–99, 127–133], [docs/ROADMAP.md:63–72]
- **Pointer to code-auditor:** chainpq's BIP-85 step must agree byte-for-byte
  with the SDK's (key string `"bip-entropy-from-k"`, SHAKE256 `L=32`). If the
  auditor flags anything in `experimental/pqhdv010`'s BIP-85/entropy path,
  cross-check against #26872 before any parity claim.

### [SPEC-L2-eth] Ethereum EIP-8051 (precompile) + EIP-8164 (EIP-7702 native key) — both Draft
- **Area:** Ethereum/ERC
- **External milestone:** a ratified, deployed on-chain ML-DSA verification path
  on an Ethereum network — either EIP-8051's precompile or EIP-8164's native-key
  delegation reaching Final and shipping on mainnet.
- **Current status (verified 2026-12-07):** both **Draft [Standards Track:
  Core]**, nothing live.
  - **EIP-8051** "Precompile for ML-DSA signature verification" — Draft, created
    2025-10-15. Scope is **NIST level II = ML-DSA-44 only** ("128 bits of
    security," "the ML-DSA-44 parameter set in FIPS-204"); levels III/IV
    (ML-DSA-65/87) are out of scope. As drafted it takes an **expanded** public
    key (not chainpq's FIPS 204 encoded key) and a fixed-size message **without**
    FIPS 204 framing and with no context input (`docs/COMPATIBILITY.md:244–265`).
  - **EIP-8164** "Native Key Delegation for EOAs" — Draft, builds on **EIP-7702**
    (`0xef0100`), adds designator **`0xef0101`** embedding an **ML-DSA-44**
    public key (1312-byte key / 2420-byte sig, NIST Level 1) directly in account
    code with no contract execution. Conversion is **one-way**: once `0xef0101`,
    ECDSA txs and EIP-7702 authorizations are permanently rejected and it cannot
    revert; native-key accounts cannot also use code delegation.
- **What chainpq does once it lands:** nothing until an EIP reaches
  **Review/Last Call** with a stable key encoding (the existing
  `docs/ROADMAP.md:85–93` decision, and MEMORY "eth-adapter-tracking-only"). Then
  the `adapters/ethereum` prototype could re-point at **ML-DSA-44 (scheme 200)**
  with a key-encoding/message-framing conversion layer. ML-DSA-65 (chainpq's
  default) is out of scope for both EIPs, so any Ethereum-native path forces a
  parameter-set change, not just an adapter tweak.
- **Type:** tracking
- **Blocking/depends-on:** both Draft and unshipped; any on-chain claim stays
  prohibited until a verification path is live on mainnet.
- **Confidence:** verified (both statuses, param sets, and the one-way `0xef0101`
  mechanism re-read from the live EIP pages today).
- **Realistic lift or permanent?** **Realistic eventually, but ML-DSA-44-gated
  and years-off** — Draft Core EIPs face a long road; even success lifts the
  limit only for an ML-DSA-44 adapter, not chainpq's ML-DSA-65 default.
- **Sources:** [eips.ethereum.org/EIPS/eip-8051 (fetched 2026-12-07)],
  [eips.ethereum.org/EIPS/eip-8164 (fetched 2026-12-07)],
  [docs/COMPATIBILITY.md:244–265], [docs/ROADMAP.md:85–93],
  [memory/eth-adapter-tracking-only]

### [SPEC-L2-btc] Bitcoin BIP-360 / BIP-361 — PQ outputs proposed, but no ML-DSA verification
- **Area:** other (Bitcoin)
- **External milestone:** a Bitcoin consensus change that can **verify ML-DSA**
  (the hypothetical `OP_CHECKMLDSA` soft fork the Bitcoin adapter section posits,
  `docs/COMPATIBILITY.md:908–917`).
- **Current status (verified 2026-12-07, secondary sources):** **BIP-360**
  ("QuBit", Pay-to-Merkle-Root / SegWit v2, commits to post-quantum keys) was
  merged into the bitcoin/bips repo (~Feb 2026) but is still **Draft** and "far
  from activation"; **BIP-360 does not itself add an ML-DSA signature-
  verification opcode** — a second BIP would be needed. **BIP-361** ("Post
  Quantum Migration and Legacy Signature Sunset") is also Draft (assigned
  2026-02-11); there is no consensus on approach (a StarkWare researcher proposed
  a no-soft-fork path). A BIP-360 co-author estimated ~**7 years** for full
  rollout.
- **What chainpq does:** nothing — the Bitcoin adapter's "purely illustrative /
  cannot be spent" framing (`README.md:119–123`, `docs/COMPATIBILITY.md:726–732,
  908–920`) stays exactly as written. The PQ movement is real but does not reach
  ML-DSA verification.
- **Type:** tracking
- **Blocking/depends-on:** no ML-DSA verification path exists or is proposed as
  activatable; soft fork + multi-year horizon.
- **Confidence:** likely (BIP-360/361 are draft and merged per multiple reports;
  **not** re-read from the primary BIP text this pass — naming/address-prefix
  details conflicted across sources, so treat specifics as unverified). The core
  conclusion (no ML-DSA verification on Bitcoin today) is verified by the absence
  of any such opcode.
- **Realistic lift or permanent?** **Effectively permanent on any near horizon** —
  the Bitcoin limit is the hardest of all; even the active PQ proposals don't
  deliver ML-DSA verification and estimate ~7 years.
- **Sources:** [cointelegraph.com/features/bitcoin-s-quantum-upgrade-path-what-bip-360-changes-and-what-it-does-not],
  [raw.githubusercontent.com/bitcoin/bips/master/bip-0361.mediawiki],
  [theblock.co/.../2026-04-15-bitcoin-researchers-propose-phased-sunset…],
  [README.md:119–123], [docs/COMPATIBILITY.md:908–920]

### [SPEC-L2-other] Solana / Substrate-Polkadot / NEAR / Aptos / Sui — no native ML-DSA path
- **Area:** other (Solana, Substrate/Polkadot, NEAR, Aptos, Sui)
- **External milestone:** any of these chains adding ML-DSA as a **native** key
  type or protocol-level verification (not just a Move module / WASM contract /
  pallet a dApp could deploy).
- **Current status (verified: repo docs re-read; upstream not exhaustively
  re-fetched this pass):** no known native-ML-DSA proposal for any of them. Per
  `docs/COMPATIBILITY.md`: Solana auth is ed25519 with no ML-DSA syscall and a
  ~1232-byte tx cap the 5261-byte artifacts exceed (L472–489); Substrate
  `MultiSignature` has only sr25519/ed25519/ecdsa — no ML-DSA variant without a
  runtime/type change (L368–377); NEAR access keys are ed25519/secp256k1,
  ML-DSA only inside a WASM contract (L865–875); Aptos and Sui would only verify
  ML-DSA **inside a Move module**, never in native tx auth (L646–655, L679–689).
  Each adapter is an explicit Go-only prototype.
- **What chainpq does:** nothing; keep every adapter's "prototype / not a
  protocol change / no native key type" caveats as written. These are the
  correct, honest claims given no upstream movement.
- **Type:** tracking
- **Blocking/depends-on:** no upstream effort to track; purely speculative for
  all five.
- **Confidence:** likely (repo caveats are accurate and reflect the chains'
  current auth models; I did **not** run a fresh exhaustive web scan for every
  chain this pass, so a nascent proposal could exist unnoticed — flagged in Open
  questions).
- **Realistic lift or permanent?** **Effectively permanent for the foreseeable
  future** — none of these has a native-ML-DSA proposal; the limit clause for
  them is accurate and should not change.
- **Sources:** [docs/COMPATIBILITY.md:472–489, 368–377, 865–875, 646–655,
  679–689], [README.md:108–123]

---

### [SPEC-L3] Limit 3 — "PQHD is not ERC-8499": distinct by design, convergence is NOT a goal
- **Area:** Ethereum/ERC
- **External milestone (to lift):** would require ERC-8499 (or PQHD) to change
  derivation or signature family so the two become interoperable — i.e. a
  convergence that neither spec proposes.
- **Current status (verified 2026-12-07):** confirmed **permanently distinct**.
  ERC-8499 "Hash-Based Key Derivation from BIP-39" derives secrets with
  **HKDF-SHA512** (salt "HBKD/v1") from the BIP-39 seed and explicitly "never
  passes through BIP-32 or any elliptic-curve operation"; the only signature
  scheme it specifies is **SLH-DSA (FIPS 205)**. It mentions **BIP-85 only as a
  contrast** — noting BIP-85 draws from BIP-32 node keys, "which this ERC avoids"
  — and proposes **no** interoperability/convergence with BIP-85, ML-DSA, or
  PQHD. Its companion **ERC-8517** derives validator consensus keys under its own
  HMAC-SHA512 tree (out of scope). The ERCs page exposes **no lifecycle status
  field** (Draft/Review/Final not shown). So the two differ in both **derivation**
  (HKDF vs BIP-85-over-BIP-32) and **signature family** (SLH-DSA vs ML-DSA) —
  exactly as `docs/DERIVATION.md:115–127` and `docs/COMPATIBILITY.md:273–278`
  state.
- **What chainpq does:** **nothing** — this limit is a correct statement of a
  permanent design fact, not a gap to close. Keep the PQHD≠ERC-8499 table as
  written; keep the ERC-8517 validator-key pointer. No re-pin, no convergence
  work.
- **Type:** tracking (informational; limit is accurate)
- **Blocking/depends-on:** none; there is no milestone because convergence is not
  a goal of either spec.
- **Confidence:** verified (derivation/scheme/BIP-85-contrast re-read from the
  live ERC today); ERC-8499/8517 lifecycle stage remains unknown (no field
  exposed on the page).
- **Realistic lift or permanent?** **Permanent by design.** This limit should not
  be "lifted" — it is a true, protective distinction. The only honest
  improvement is to keep it accurate.
- **Sources:** [ercs.ethereum.org/ERCS/erc-8499 (fetched 2026-12-07)],
  [docs/DERIVATION.md:115–127], [docs/COMPATIBILITY.md:273–278]

---

### [SPEC-L4] Limit 4 — "ML-DSA, not ML-KEM": feasibility blocker is GONE; it is a scope decision
- **Area:** FIPS
- **External milestone (to enable, if ever wanted):** a FIPS 203 ML-KEM
  primitive in the Go stdlib — so the maintainer could add a KEM capability
  without hand-rolling crypto.
- **Current status (verified 2026-12-07):** `crypto/mlkem` **is in the Go
  standard library** ("Package mlkem implements the quantum-resistant key
  encapsulation method ML-KEM (formerly known as Kyber), as specified in NIST
  **FIPS 203**"), present in go1.27.4 with go1.26.0-era methods, and ML-KEM
  KeyGen/EncapDecap are among the **CMVP-validated** algorithms in the Go
  Cryptographic Module (cert #5581, see [SPEC-L1b]). So the **feasibility
  blocker is removed** — a KEM is buildable on the toolchain chainpq already
  requires, stdlib-only.
- **What chainpq does:** this limit is **not a spec blocker — it is a scope
  decision.** chainpq is a **signature** library and ML-KEM (encryption/key
  establishment) is explicitly out of the MVP (`docs/ROADMAP.md:80–82`,
  `docs/SECURITY.md:27–31`, `docs/DERIVATION.md:104`). If the maintainer ever
  wants key-establishment, ML-KEM would be a **separate capability behind its own
  API**, never a change to the signing path. Recommend only a one-line doc note
  that the *feasibility* blocker is gone (stdlib + CMVP KEM exist), while keeping
  the scope decision as-is. No implementation candidate.
- **Type:** tracking (scope decision; feasibility unblocked)
- **Blocking/depends-on:** nothing external — purely a product-scope choice.
- **Confidence:** verified (`crypto/mlkem` stdlib status and FIPS 203 wording,
  and ML-KEM in cert #5581, re-read today).
- **Realistic lift or permanent?** **Liftable at will** — not spec-gated at all.
  Whether to lift it is the maintainer's scope call, not an upstream dependency.
  Recommend keeping it (signatures-only focus) unless a concrete KEM need arises.
- **Sources:** [pkg.go.dev/crypto/mlkem (fetched 2026-12-07)],
  [csrc.nist.gov/.../certificate/5581], [docs/ROADMAP.md:80–82],
  [docs/SECURITY.md:27–31], [docs/DERIVATION.md:104]

---

### [SPEC-L5] Limit 5 — "Best-effort secret wiping": real upstream movement in `runtime/secret`
- **Area:** other (Go runtime)
- **External milestone (to improve the guarantee):** a Go runtime facility that
  can actually zero secret memory the GC would otherwise leave behind — so
  chainpq's wiping could become more than best-effort.
- **Current status (verified 2026-12-07):** there is **concrete, experimental
  upstream movement**. Go now ships an **experimental `runtime/secret`
  package** — "helper functions for zeroing out memory that is otherwise
  invisible to a user program," "to support forward secrecy." It is built only
  with `GOEXPERIMENT=runtimesecret` (build constraint `goexperiment.runtimesecret`),
  is **experimental and explicitly outside the Go 1 compatibility promise**, and
  is associated with a `secret.Do`-style scope that wipes temporary material when
  a function returns (per secondary summaries; the published `doc.go` describes
  the package purpose but does not itself spell out `secret.Do`'s guarantee).
  Go's long-standing position still holds: nothing in Go can *guarantee* full
  erasure — the compiler may keep copies in registers, and the GC may relocate
  values — which is exactly chainpq's documented caveat
  (`docs/SECURITY.md:62–68`, `README.md:129–131`). Third-party `mlock`-based
  options exist (`secmem`: OS-locked, swap-excluded pages) but are not stdlib and
  conflict with chainpq's minimal-dependency rule.
- **What chainpq does once it stabilizes:** if/when `runtime/secret` (or a
  successor) graduates from experimental to a stable, Go-1-compatible API,
  chainpq could route `Destroy` and intermediate-secret wiping
  (`experimental/pqhdv010` seed/entropy/`xi`, `wallet` retained buffers) through
  it to upgrade the wording from "best-effort" toward a stronger (still
  caveated) guarantee. **Today it is tracking-only** — adopting an experimental,
  non-compatibility-promise, GOEXPERIMENT-gated package in a security-critical
  library is premature.
- **Type:** tracking (future hardening; adoption blocked on stabilization)
- **Blocking/depends-on:** blocked until `runtime/secret` is non-experimental and
  under the Go 1 compatibility promise; adopting a `mlock` dependency conflicts
  with the stdlib-only/minimal-dependency rule (`docs/DEPENDENCIES.md`,
  `docs/SECURITY.md:27–28`).
- **Confidence:** verified (the package's existence, experimental status, and
  GOEXPERIMENT gate re-read from `tip.golang.org/src/runtime/secret/doc.go`
  today); likely (the `secret.Do` wipe-on-return semantics, from secondary
  summaries — the primary `doc.go` did not restate the guarantee, flagged in Open
  questions).
- **Realistic lift or permanent?** **Partially liftable, long-term** — the limit
  can only ever be *softened*, never fully removed (Go cannot guarantee erasure,
  by its own maintainers' statements). `runtime/secret` is the first credible
  path to a stronger-than-best-effort claim, but it is experimental and must not
  be adopted yet.
- **Sources:** [tip.golang.org/src/runtime/secret/doc.go (fetched 2026-12-07)],
  [pkg.go.dev/runtime/secret@go1.27.3], [antonz.org/accepted/runtime-secret/],
  [github.com/golang/go/issues/76795], [docs/SECURITY.md:62–68],
  [README.md:129–131]

---

## Open questions (could not fully verify / honest ambiguity)

- **Does chainpq actually build + pass under `GOFIPS140=v1.26.0`?** [SPEC-L1b]'s
  doc-precision recommendation assumes it does; that is a code fact for the
  **code-auditor** to confirm (and to confirm `ErrMLDSAUnavailable` fires when the
  FIPS build disables the primitive, per `README.md:24`). Do not publish any
  "runs in a CMVP-validated module" claim until verified in-repo.
- **cosmos-sdk #26872 final form & release.** Still open, blocked on two
  change-requests despite zmanian's Dec 3 re-review request; breaking (`!`), so
  helper names / `--legacy-bip44` spelling / the PQHD-by-default decision may
  change before merge. **No milestone** — which tagged SDK release first carries
  it is unknown.
- **Bitcoin BIP-360/361 specifics.** Status (Draft, merged) is corroborated by
  multiple reports, but address-prefix/output-type naming conflicted across
  secondary sources and the primary BIP text was **not** re-read this pass. The
  load-bearing conclusion (no ML-DSA verification path on Bitcoin) is safe; the
  details are not pinned.
- **Solana/Substrate/NEAR/Aptos/Sui native-ML-DSA proposals.** I relied on the
  repo's (accurate) caveats and did not run a fresh exhaustive upstream scan for
  each chain this pass. A nascent proposal could exist unnoticed; the current
  "no native key type" claims remain the safe default.
- **ERC-8499 / ERC-8517 lifecycle stage.** The ERCs page exposes no
  Draft/Review/Final field; stage unconfirmed. Derivation/scheme distinctness
  (the only thing Limit 3 depends on) is verified regardless.
- **`runtime/secret` guarantee semantics.** The published `doc.go` states the
  package's purpose and experimental status but does not restate what `secret.Do`
  guarantees; the wipe-on-return behavior comes from secondary summaries. Confirm
  against the full package docs / proposal before any adoption.
- **PQHD vectors for non-ML-DSA families.** Not re-confirmed whether upstream
  `test-vectors/` at `c98c938` contains SLH-DSA (300–311) or ML-KEM (100–102)
  vectors; moot while those families are unimplemented and (SLH-DSA) blocked on a
  stdlib primitive.
