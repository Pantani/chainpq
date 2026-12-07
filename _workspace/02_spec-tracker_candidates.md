# spec-tracker candidates

External-signal pass for the chainpq next-steps harness. Scope: the specs and
upstream efforts chainpq depends on — PQHD v0.1.0 draft, the PQHD registry,
FIPS 203/204/205/206, the Cosmos SDK PQ/BIP-85 effort, Ethereum PQ work, and
(new this pass) the per-chain post-quantum signature efforts of every chain the
newly-added adapters target (Bitcoin, Solana, Substrate/Polkadot, NEAR, Aptos,
Sui). Facts first (with primary sources), then what chainpq could do. Nothing
here implies real-funds readiness; the independent-audit gate stands above every
candidate.

Re-verified **2026-12-06** against primary sources (upstream repos, EIP/ERC
pages, BIP repo, project blogs, pkg.go.dev, NIST/IETF). The repo pin was set
2026-12-05. This is an **update** of the prior same-day pass.

**What moved since the prior (2026-12-06) pass.** The prior pass predated the
adapter-expansion commits now on this branch (Bitcoin, `cosmos-next` @ v0.55.1,
Sui, Aptos, NEAR prototypes — PRs #14–#18). This pass therefore adds a **new
per-chain tracking block (SPEC-12 … SPEC-17)** covering whether each target
chain has any real upstream PQ signature standardization, and surfaces **two
genuinely new convergence signals** that make two of chainpq's own adapter
caveats start to drift:

- **Sui** added **ML-DSA-65 as a native account signature type** on devnet
  (devnet-v1.82.0 / protocol v139, Oct 12 2026) — the *exact* scheme chainpq
  emits — available now on Testnet (Sui blog, updated 3-Dec-2026; the FAQ still
  says "progressing toward Testnet"), Mainnet targeted Q1 2027 (SPEC-15).
- **NEAR** reportedly shipped **native ML-DSA signing in the protocol** in Q2
  2026 (SPEC-16).

Both contradict the "ML-DSA is not a native key type / only inside a
Move|WASM module" wording in `docs/COMPATIBILITY.md`, so those caveats are now a
**doc-drift fix candidate**. The core spec items are unchanged: PQHD pin still
matches HEAD, cosmos-sdk #26872 still open/blocked, EIP-8051/8164 still Draft,
FIPS 206 still draft, Go stdlib still has no SLH-DSA. Resolved items are kept
below marked **RESOLVED** so the synthesizer does not re-propose them.

---

### [SPEC-1] PQHD upstream pin is still current — no drift, no tags
- **Area:** PQHD
- **Signal:** `github.com/pqdh/pqhd` HEAD of `main` is still
  `c98c9389875e280a6726edb57a62b8b58859bd18` (top commit, merge of PR #6, dated
  Oct 12 2026) — the exact pinned commit. Re-fetched 2026-12-06 from the live
  commits page: nothing has landed since that merge; the latest commits are all
  Oct 11–12 2026. No release tags/releases are exposed, so the commit hash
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
  2026-12-06): GitHub shows "requested changes must be addressed before merge."
  Two change-requests block: dianab-cl (Nov 13) and aljo242 (Nov 17 —
  overwrite-safety plus `go mod tidy` / merge-main / changelog Bug-Fixes entry);
  a Nov 13 Codex review found no major issues. The author replied Nov 17 that
  aljo242's items were addressed, and on Dec 3 asked for re-review at head
  `7ba669f103` (noting GitHub still shows the earlier requests as blocking); the
  page also shows a `main`-merge head `ba116c11d9caaa96a536bd96b835938f1ff6fbf7`.
  No milestone / target release named. It makes the PQHD BIP-85 scheme the
  **default** derivation for CLI-created ML-DSA-65 keys on
  `m/83696968'/505153'/coin_type'/201'/account'/index'` (all hardened) —
  **byte-identical to chainpq's path and scheme index 201** — deriving the seed
  from BIP-85 entropy expanded with SHAKE256 and requiring a checksum-valid
  24-word English BIP-39 mnemonic. Opt-out is `--legacy-bip44` (prints a
  warning); the unreleased `--bip85` flag is removed; `--ledger` with
  `ml_dsa_65` is now rejected; a new `hd.AccountKeyDerivations` lists the
  derivations a wallet should try on restore. Breaking CLI change, marked
  experimental.
- **Candidate for chainpq:** This is the convergence chainpq's roadmap bets on.
  (a) Track #26872 to merge and to the SDK release that carries it; (b) once
  merged and tagged, add a **mnemonic-level derivation-parity** test that derives
  from a shared 24-word mnemonic in BOTH chainpq and the new SDK default and
  asserts identical `xi` / public key — promoting the currently-true-for-v0.55.x
  "derivation parity = NO" to a real parity test against the PQHD-default SDK;
  (c) keep the existing raw-bytes signature/format adapter for pre-#26872
  (`--legacy-bip44`) SDKs.
- **Type:** feature (interop test) + tracking
- **Blocking/depends-on:** blocked until #26872 merges and ships in a tagged
  cosmos-sdk release; the "derivation parity = NO" claim in
  `docs/COMPATIBILITY.md` is pinned to v0.55.x's *old* default and must not
  change until a PQHD-default SDK is actually testable.
- **Confidence:** verified (path + default change + open/blocked state + review
  history re-read from the live PR 2026-12-06); likely (final merged form and
  target release, since the PR is open and breaking).
- **Sources:** [github.com/cosmos/cosmos-sdk/pull/26872 (fetched 2026-12-06)],
  [docs/COMPATIBILITY.md L93-99]
- **Pointer to code-auditor:** chainpq's BIP-85 step and the SDK's must agree
  byte-for-byte (key string `"bip-entropy-from-k"`, SHAKE256 `L=32`). If the
  auditor flags any detail of `experimental/pqhdv010`'s BIP-85/entropy path,
  cross-check it against #26872's helpers before claiming parity.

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
  §families table). Registry-pin regression now table-driven over 200/201/202.
  No new candidate — do not re-propose. Residual (test-coverage, for the
  code-auditor): vectors expose `public_key_sha256` only (no signature vectors),
  so sign/verify stays round-trip-tested, not vector-compared — same gap for all
  three schemes.
- **Type:** fix — **RESOLVED**
- **Blocking/depends-on:** none.
- **Confidence:** verified
- **Sources:** [CHANGELOG.md L177-183], [docs/ROADMAP.md L73-79],
  [docs/DERIVATION.md L103-113], [pkg.go.dev/crypto/mldsa]

---

### [SPEC-4] Docs "reserved" vs registry "active" wording — RESOLVED (merged)
- **Area:** PQHD
- **Signal:** A prior pass flagged DERIVATION.md/ROADMAP.md calling 200/202
  "reserved" while the registry marks them "active."
- **Candidate for chainpq:** **Done.** DERIVATION.md now reads that the PQHD
  registry marks three ML-DSA indices **active** — 200/201/202 — all derivable in
  this build; ROADMAP "Additional schemes" says the same. No remaining
  doc-accuracy action. Do not re-propose.
- **Type:** fix — **RESOLVED**
- **Blocking/depends-on:** none.
- **Confidence:** verified
- **Sources:** [docs/DERIVATION.md L109-113], [docs/ROADMAP.md L73-79]

---

### [SPEC-5] SLH-DSA (300–311) is active in the registry but absent from Go stdlib
- **Area:** PQHD / FIPS
- **Signal:** The pinned registry lists twelve SLH-DSA parameter sets (300–311,
  SHA2 + SHAKE families) all "active" (FIPS 205, final Aug 2024). Re-checked
  2026-12-06: Go's standard library still has **no** SLH-DSA package and **no
  accepted `crypto/slhdsa` proposal** (pkg.go.dev surfaces only `crypto/mldsa`,
  published go1.27.0 on 2026-08-19, and third-party SLH-DSA impls such as
  `cloudflare/circl`). chainpq's stated principle is stdlib-only, never
  hand-rolled crypto. (Adjacent, informational: NIST SP 800-230 IPD, Apr 2026,
  proposes *additional* SLH-DSA parameter sets; comment period closed Jun 12
  2026; it does not change the FIPS 205 base or the stdlib gap.)
- **Candidate for chainpq:** Keep SLH-DSA on the roadmap as a *candidate* with
  the hard blocker recorded: adding it today needs a non-stdlib primitive,
  conflicting with the stdlib-only rule. Action is a tracking item — watch for a
  Go stdlib `crypto/slhdsa` proposal — not an implementation task. ROADMAP
  already states this blocker; no new action. (Note the cross-link: SLH-DSA is
  exactly what Aptos (SPEC-17) and Sui's vault track (SPEC-15) adopt, so a future
  stdlib SLH-DSA would unblock both those adapters too.)
- **Type:** tracking (feature blocked)
- **Blocking/depends-on:** blocked on a Go stdlib SLH-DSA package (still none).
- **Confidence:** verified (registry active; stdlib absence re-confirmed)
- **Sources:** [pkg.go.dev search — crypto/mldsa present, no crypto/slhdsa],
  [csrc.nist.gov/news — SP 800-230 IPD], [NIST FIPS 205]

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
- **Sources:** [pkg.go.dev/crypto/mlkem], [docs/ROADMAP.md L80-82]

---

### [SPEC-7] EIP-8051 on-chain ML-DSA precompile — still Draft, still ML-DSA-44-only
- **Area:** Ethereum/ERC
- **Signal:** EIP-8051 "Precompile for ML-DSA signature verification" is still
  **Draft** (re-fetched 2026-12-06; Standards Track / Core; created 2025-10-15;
  page lists no status history beyond Draft). Scope is **NIST security level II
  (128-bit) = ML-DSA-44 only** (fixed params n=256, q=8380417, k=4, l=4, η=2,
  τ=39, d=13; ML-DSA-65/87 out of scope). It takes an **expanded 20,512-byte**
  public key — full `A_hat` (16,384 B) + `tr` (32 B) + `t1` in NTT domain
  (4,096 B) — **not** chainpq's 1312-byte FIPS 204 encoded ML-DSA-44 key; the
  message input is a **32-byte** value hashed with `tr` into μ, with **no FIPS
  204 message framing and no context input**, whereas chainpq signs FIPS-framed
  arbitrary-length messages.
- **Candidate for chainpq:** **Doc caveat already present** —
  `docs/COMPATIBILITY.md` spells out EIP-8051's Draft/ML-DSA-44-only status and
  the key-encoding/message-framing mismatch (even for chainpq's scheme-200 key).
  Remaining action is **tracking only**: watch EIP-8051 toward Review/Last Call
  and a live precompile. Memory NEXT-1 holds: don't re-point the ETH adapter at
  ML-DSA-44 until an EIP reaches Review/Last Call with a stable key encoding.
- **Type:** tracking (doc caveat RESOLVED)
- **Blocking/depends-on:** EIP-8051 is Draft and unshipped; any on-chain claim
  stays prohibited until a precompile is live on mainnet.
- **Confidence:** verified (status/scope/key-encoding re-confirmed on the live
  page); gas/fork-timing figures remain draft/rough.
- **Sources:** [eips.ethereum.org/EIPS/eip-8051 (fetched 2026-12-06)],
  [docs/COMPATIBILITY.md L65, L250-265]

---

### [SPEC-8] EIP-8164 — ML-DSA-44 native key delegation via EIP-7702
- **Area:** Ethereum/ERC
- **Signal:** EIP-8164 "Native Key Delegation for EOAs" is **Draft** (Standards
  Track / Core; created 2026-02-17). It adds a `0xef0101` delegation designator
  on top of EIP-7702's `0xef0100`, embedding an **ML-DSA-44** public key
  (1312-byte key / 2420-byte signature; NIST security category 2) directly in the account's
  code — no contract, no code execution. Conversion is one-way. One of several
  active AA / EOA-migration efforts around **ML-DSA-44**. *(Status re-confirmed
  Draft in the prior same-day pass; not independently re-fetched this pass — no
  signal it moved.)*
- **Candidate for chainpq:** Tracking only. Confirms the AA direction chainpq's
  Ethereum prototype gestures at is moving — but around **ML-DSA-44**,
  reinforcing SPEC-7 and SPEC-17's scheme-split theme. Keep the adapter's
  "prototype, not a ratified ERC" framing.
- **Type:** tracking
- **Blocking/depends-on:** draft; nothing to implement.
- **Confidence:** likely (Draft status carried from prior same-day fetch, not
  re-fetched this pass).
- **Sources:** [eips.ethereum.org/EIPS/eip-8164 (fetched prior pass 2026-12-06)],
  [docs/COMPATIBILITY.md L261-265]

---

### [SPEC-9] ERC-8499 confirmed distinct (SLH-DSA/HKDF); ERC-8517 is its validator-key sibling
- **Area:** Ethereum/ERC
- **Signal:** ERC-8499 "Hash-Based Key Derivation from BIP-39" derives **SLH-DSA**
  (FIPS 205) account-key seeds via **HKDF-SHA512** from the BIP-39 seed,
  "never passes through BIP-32 or any elliptic-curve operation" — confirming
  chainpq's docs that PQHD (ML-DSA, BIP-85 over hardened BIP-32) and ERC-8499 are
  separate and non-interoperable. The page names **ERC-8517** as the companion
  for validator consensus keys. *(Carried from the prior pass; not re-fetched —
  no signal it moved. No lifecycle status field exposed on the page.)*
- **Candidate for chainpq:** No change to the PQHD≠ERC-8499 section (accurate,
  DERIVATION.md L115-127). The ERC-8517 validator-key pointer is already present
  in DERIVATION.md and COMPATIBILITY.md. Pure tracking/doc; nothing to add.
- **Type:** tracking
- **Blocking/depends-on:** none; informational.
- **Confidence:** likely (scope/derivation confirmed in the prior same-day pass;
  lifecycle status unknown — no field exposed).
- **Sources:** [ercs.ethereum.org/ERCS/erc-8499], [docs/DERIVATION.md L115-127],
  [docs/COMPATIBILITY.md L273-278]

---

### [SPEC-10] FN-DSA (400/401) reserved pending FIPS 206 — future-only
- **Area:** PQHD / FIPS
- **Signal:** The pinned registry lists FN-DSA-512/1024 (400/401) status
  **"reserved"** (output_bytes/inputs "not yet defined"). Re-checked 2026-12-06:
  **FIPS 206 is still a draft** — NIST submitted the FN-DSA (FALCON) draft for
  approval Aug 2025; no primary NIST page this pass confirms an Initial Public
  Draft was actually published; vendor explainers extrapolate a final in late
  2026 / early 2027. No Go stdlib FN-DSA primitive. (Cross-link: Falcon/FN-DSA is
  the scheme Polkadot's hybrid accounts and some Solana recovery paths name —
  SPEC-17.)
- **Candidate for chainpq:** None now. Record FN-DSA as genuinely *reserved* (not
  derivable), distinct from the active ML-DSA siblings. Revisit only after FIPS
  206 finalizes, the registry defines params, and a Go primitive exists.
- **Type:** tracking
- **Blocking/depends-on:** blocked on FIPS 206 finalization + registry param
  definition + a Go primitive (none yet).
- **Confidence:** verified (registry reserved; FIPS 206 still draft); publication
  date itself unconfirmed by a primary NIST page.
- **Sources:** [csrc.nist.gov FIPS 206 project / pqc-forum],
  [PQHD registry/registry.json @ c98c938]

---

### [SPEC-11] `crypto/mldsa` availability wording — stdlib since Go 1.26 — RESOLVED (both docs)
- **Area:** FIPS
- **Signal:** pkg.go.dev states `crypto/mldsa` is available from v1.26.0. A prior
  pass flagged README and COMPATIBILITY attributing it to "Go 1.27."
- **Candidate for chainpq:** **Done — resolved.** Both docs now match:
  COMPATIBILITY.md L18 and README.md L23 read "`crypto/mldsa` … in the stdlib
  since Go 1.26; chainpq's 1.27+ floor is a conservative minimum." No remaining
  action. Do not re-propose.
- **Type:** fix — **RESOLVED**
- **Blocking/depends-on:** none.
- **Confidence:** verified
- **Sources:** [pkg.go.dev/crypto/mldsa], [README.md L23],
  [docs/COMPATIBILITY.md L18]

---

## Per-chain PQ-signature standardization (adapter reality check — NEW this pass)

The adapters recently added to this branch (Bitcoin, Solana, Substrate, NEAR,
Aptos, Sui, plus Cosmos) each claim in `docs/COMPATIBILITY.md` to be Go-only
prototypes because "no native on-chain ML-DSA verification exists" on the target
chain. This block tests that claim chain-by-chain against upstream. **Headline:
the claim is accurate for Bitcoin, Solana, Substrate/Polkadot, and Aptos, but is
starting to drift for Sui and NEAR, and is on a convergence path for Cosmos.** A
cross-cutting theme (SPEC-17): chains split by *which* PQ scheme they adopt, and
only Cosmos and Sui land on chainpq's ML-DSA-65.

---

### [SPEC-12] Bitcoin BIP-360 (P2MR) — real soft-fork proposal, but NOT an ML-DSA verifier
- **Area:** other (Bitcoin)
- **Signal:** BIP-360 "Pay-to-Merkle-Root (P2MR)" (formerly P2QRH) is a **Draft**
  BIP (Type: Specification) proposing a new SegWit-v2 output type (`bc1z…`) via
  soft fork, resistant to *long-exposure* quantum attacks. It **explicitly does
  not add post-quantum signature verification**: the text states "this proposal
  does not include the introduction of post-quantum signature schemes," names
  "Quantum-resistant signature algorithms (e.g. ML-DSA or SLH-DSA)" only as
  future work "added via opcodes or leaf version," and notes P2MR alone does not
  protect against short-exposure attacks. Not activated, not in a Core release,
  no miner signalling.
- **Candidate for chainpq:** **Confirms and sharpens** the Bitcoin adapter's
  "purely illustrative / no ML-DSA opcode / would need a soft fork" caveat —
  BIP-360 is exactly the real-world soft-fork vehicle the adapter alludes to, and
  it still would not verify ML-DSA without a *further* companion proposal.
  Candidate fix: cite BIP-360 by name in `docs/COMPATIBILITY.md`'s Bitcoin
  section as the concrete direction of travel (replacing the purely hypothetical
  `OP_CHECKMLDSA` framing with "a future scheme BIP layered on BIP-360's P2MR"),
  while keeping "cannot be spent on any network today."
- **Type:** tracking + doc-refinement (fix)
- **Blocking/depends-on:** none to implement; BIP-360 is Draft and a PQ-signature
  companion BIP does not yet exist.
- **Confidence:** verified (BIP-360 text and Draft status read from the BIP repo
  2026-12-06).
- **Sources:** [github.com/bitcoin/bips bip-0360.mediawiki (fetched 2026-12-06)],
  [docs/COMPATIBILITY.md Bitcoin section L726-945]
- **Pointer to code-auditor:** no code change implied — the adapter's digest is
  acknowledged as a non-sighash prototype; this is a docs pointer only.

---

### [SPEC-13] Solana — Winternitz-vault (opt-in, hash-based) only; no native ML-DSA
- **Area:** other (Solana)
- **Signal:** Solana's base protocol still authenticates with ed25519 and has
  **no native ML-DSA**. What exists today is the **Winternitz Vault**, an opt-in
  on-chain program (hash-based, ~176-bit PQ, fits the 1232-byte tx limit, needs a
  fresh address per spend) — not a network primitive. ML-DSA/Falcon/SLH-DSA are
  discussed as *recovery-key* candidates; one (unverified) blog reports a Solana
  Foundation target of Mar 31 2027 for PQ recovery keys using Falcon-512 /
  **ML-DSA-44** / SLH-DSA-128s. ML-DSA-65 (chainpq's scheme) is specifically too
  large for Solana's tx cap and is not on the native path.
- **Candidate for chainpq:** **Confirms** the Solana adapter caveat ("no ML-DSA
  syscall/precompile; 5261-byte artifacts exceed the 1232-byte tx limit; must be
  staged into accounts"). No code change. Optional doc note: where Solana PQ work
  does land it is ML-DSA-**44**/Falcon/hash-based recovery keys, not the native
  ML-DSA-65 the adapter emits.
- **Type:** tracking
- **Blocking/depends-on:** none; nothing native to integrate.
- **Confidence:** verified for "no native ML-DSA + Winternitz-vault opt-in";
  speculative for the Mar-2027 Foundation target (single unverified blog).
- **Sources:** [blueshift.gg/research/quantum-proofing-solana],
  [helius.dev/blog/solana-post-quantum-cryptography], [sanctum.so 2026 guide],
  [docs/COMPATIBILITY.md Solana section]

---

### [SPEC-14] Substrate/Polkadot — W3F roadmap hash-based-then-Falcon; no native ML-DSA
- **Area:** other (Polkadot)
- **Signal:** The Web3 Foundation published a PQ roadmap (Jun 2025) covering
  accounts, consensus, and JAM; the technical direction adds **hash-based**
  signatures first, then **hybrid accounts using Falcon (FN-DSA)**. No native
  ML-DSA is reported, and `MultiSignature` still exposes only
  sr25519/ed25519/ecdsa. No shipped 2026 milestone found.
- **Candidate for chainpq:** **Confirms** the Substrate adapter caveat ("no
  ML-DSA `MultiSignature` variant; needs a runtime/type change"). No code change.
  Scheme mismatch is even sharper here: Polkadot's PQ direction is hash-based /
  Falcon, not ML-DSA at all.
- **Type:** tracking
- **Blocking/depends-on:** none; nothing native to integrate.
- **Confidence:** likely (press + W3F-roadmap summaries; no primary W3F page
  fetched this pass; "planned not shipped").
- **Sources:** [web3.foundation PQ roadmap (via press summaries)],
  [docs/COMPATIBILITY.md Substrate section L288-397]

---

### [SPEC-15] Sui adds NATIVE ML-DSA-65 (devnet→testnet→Q1-2027 mainnet) — adapter caveat now DRIFTING
- **Area:** other (Sui) — **convergence signal**
- **Signal:** Sui shipped **ML-DSA-65 as a native account signature type** on
  **devnet-v1.82.0 / protocol version 139 (Oct 12 2026)** and ran its first
  native ML-DSA-65 devnet transaction (announced by Mysten's Kostas Chalkias,
  Oct 13 2026). Mysten's own blog (updated 3-Dec-2026) says native ML-DSA-65
  accounts are **available now on Testnet** (the FAQ still says "progressing
  toward Testnet"), **Mainnet Q1 2027**; a separate **SLH-DSA-SHA2-128s**
  track for high-value vaults inside Move. Mysten deliberately chose the
  **category-3 ML-DSA-65** variant — **the exact scheme chainpq's adapters
  emit** — over the cheaper ML-DSA-44.
- **Candidate for chainpq:** **Doc-drift fix + convergence tracking.** chainpq's
  `docs/COMPATIBILITY.md` Sui section asserts "ML-DSA is **not** a native key
  type … ML-DSA verification would only be possible **inside a Move module**,
  never in native tx authentication; **no native on-chain ML-DSA verification
  exists**." As of Sui devnet protocol 139 that is **becoming false** — ML-DSA-65
  is a native signature type on devnet and available now on testnet (Sui blog,
  3-Dec-2026). Candidate: soften the
  Sui caveat to "no native ML-DSA-65 on **mainnet** yet (devnet protocol 139 /
  testnet have it; mainnet targeted Q1 2027)," and open a roadmap item to build a
  **real** Sui adapter path once the mainnet BCS `TransactionData` signing format
  and ML-DSA-65 flag byte are stable — Sui is, with Cosmos, the second chain
  where chainpq's ML-DSA-65 keys could become natively verifiable. Honest scope
  stays: the current adapter's payload is still a prototype, not Sui's real BCS
  `TransactionData`.
- **Type:** fix (doc-drift) + feature (future real adapter) + tracking
- **Blocking/depends-on:** a real adapter is blocked on Sui's ML-DSA-65 signing
  format stabilizing (testnet/mainnet) and ideally a published SIP; the doc-drift
  fix can land now.
- **Confidence:** verified (devnet protocol-139 native ML-DSA-65 + roadmap from
  Mysten blog and multiple reports, 2026-12-06); likely (testnet "end-2026" /
  mainnet "Q1 2027" dates are project targets, not guarantees).
- **Sources:** [sui.io/blog/suis-post-quantum-signature-schemes],
  [sui.io/blog/making-sui-quantum-ready],
  [theblock.co 2026-08-06 Sui post-quantum],
  [crypto.news — Sui targets 2027 mainnet PQ auth], [docs/COMPATIBILITY.md Sui
  section L503-677]
- **Pointer to code-auditor:** no bug, but the Sui/NEAR "not a native key type"
  wording in COMPATIBILITY.md is now factually drifting and should be flagged
  alongside any other doc-accuracy findings.

---

### [SPEC-16] NEAR ships native ML-DSA signing in-protocol — adapter caveat now DRIFTING
- **Area:** other (NEAR) — **convergence signal**
- **Signal:** NEAR's own blog ("Quantum-Safe NEAR") states NEAR "began its
  post-quantum security upgrades in Q2 2026" and that "step one was updating NEAR
  to support its first quantum-safe signature scheme" — **ML-DSA (Dilithium)
  signing is in the protocol**, Meteor Wallet is live, and validators can use PQ
  keys to authorize transactions/staking (block production still on the Edison
  curve). Falcon (FN-DSA) is "under consideration." Universal Account IDs planned
  for the autumn-2026 protocol update; PQ consensus targeted end-2027.
- **Candidate for chainpq:** **Doc-drift fix + tracking.** chainpq's NEAR adapter
  caveat says "Access keys are ed25519/secp256k1 — ML-DSA is **not** a native key
  type … ML-DSA verification is possible only **inside a WASM contract**, not
  natively, and none is deployed." NEAR's blog says native ML-DSA signing shipped
  in-protocol in Q2 2026, so that caveat is **drifting**. Candidate: re-verify
  the exact NEAR ML-DSA *parameter set* (the blog says "ML-DSA" but not which
  level) and, if confirmed, soften the NEAR caveat to acknowledge native ML-DSA
  access keys exist, while keeping the honest scope (the adapter's digest is not
  NEAR's real Borsh `Transaction` hash; account ids are opaque).
- **Type:** fix (doc-drift) + tracking
- **Blocking/depends-on:** the doc-drift fix can land now; a real adapter path is
  blocked on confirming NEAR's ML-DSA level + signing-payload format.
- **Confidence:** verified (NEAR's own blog states native ML-DSA signing shipped
  Q2 2026); **open question** — the blog does not state the ML-DSA *level*, so
  whether it matches chainpq's ML-DSA-65 is unconfirmed.
- **Sources:** [near.org/blog/near-quantum-safe-roadmap (fetched 2026-12-06)],
  [docs/COMPATIBILITY.md NEAR section L715-896]
- **Pointer to code-auditor:** see SPEC-15 pointer — same "not a native key type"
  wording drift.

---

### [SPEC-17] Aptos (AIP-137 SLH-DSA) + the cross-cutting scheme-split — adapters emit ML-DSA-65, most chains don't
- **Area:** other (Aptos) + cross-cutting framing
- **Signal:** Aptos **AIP-137** proposes **SLH-DSA-SHA2-128s** (hash-based, NOT
  ML-DSA) account authentication with key rotation that preserves addresses;
  sources disagree on whether it is "Accepted" or merely "proposed." So Aptos's
  PQ direction is **SLH-DSA**, which chainpq does not implement (SPEC-5) and whose
  adapter (ML-DSA-65) would not align. Cross-cutting, the chains split by scheme:
  - **ML-DSA-65** (chainpq's scheme): **Cosmos** (#26872, SPEC-2) and **Sui**
    (native devnet, SPEC-15) — the only convergent targets.
  - **ML-DSA-44:** Ethereum (EIP-8051/8164, SPEC-7/8), Solana recovery keys
    (SPEC-13).
  - **Hash-based / SLH-DSA / Falcon:** Aptos (AIP-137), Polkadot (SPEC-14), Sui's
    vault track, Bitcoin's candidate set (SPEC-12), NEAR's Falcon "under
    consideration" (SPEC-16).
- **Candidate for chainpq:** **Roadmap-framing input (no code change).** The
  synthesizer should frame the adapter suite honestly: all adapters emit
  **ML-DSA-65**, but only **Cosmos and Sui** are on a scheme-converging path; the
  rest target ML-DSA-44 or hash-based schemes — **NEAR excepted**: its native
  ML-DSA parameter set is unconfirmed and could still be ML-DSA-65 (see open
  question), so it must not be filed as mismatched — so those adapters remain
  *illustrative* even as real PQ work ships upstream. Recommend ROADMAP add a
  short "per-chain PQ scheme alignment" note so the prototypes aren't mistaken for
  convergence bets. Aptos specifically: if chainpq ever wants a non-illustrative
  Aptos path it needs SLH-DSA (blocked on stdlib, SPEC-5), not ML-DSA.
- **Type:** tracking + doc (roadmap framing)
- **Blocking/depends-on:** none to write; Aptos/SLH-DSA adapter blocked on stdlib
  SLH-DSA.
- **Confidence:** verified (AIP-137 = SLH-DSA; the scheme-split is assembled from
  the per-chain sources above); likely (AIP-137 exact lifecycle status disputed).
- **Sources:** [AIP-137 (aptos-foundation AIPs)],
  [financefeeds.com — Solana/Sui/NEAR/Zcash PQ], [tokenpost.com — PQ targets
  across 2027], [docs/ROADMAP.md L32-44 adapters], [docs/COMPATIBILITY.md Aptos
  section L515-713]

---

## Open questions

- **#26872 final form & target release.** Still open and blocked on two
  change-requests despite the Dec 3 re-review request on head `7ba669f103`. Final
  merged form (helper names, `--legacy-bip44` spelling, the PQHD-by-default
  decision itself) and which tagged cosmos-sdk release first carries it are
  unknown (no milestone).
- **NEAR ML-DSA parameter set (SPEC-16).** NEAR's blog confirms native "ML-DSA"
  signing shipped but does not state the *level*. Whether it is ML-DSA-65
  (chainpq-aligned) or ML-DSA-44/87 is unconfirmed and blocks any parity claim.
- **Sui mainnet timing & signing format (SPEC-15).** ML-DSA-65 is native on
  devnet protocol 139 and available now on testnet (Sui blog, 3-Dec-2026);
  mainnet "Q1 2027" is a project target. No formal SIP was found — the source is
  Mysten's blog + press. The
  exact mainnet BCS `TransactionData` + ML-DSA-65 flag-byte encoding (needed for a
  real, non-prototype adapter) is not yet pinned.
- **Aptos AIP-137 status (SPEC-17).** Sources split between "Accepted" and
  "proposed"; the canonical AIP lifecycle state was not fetched from the
  aptos-foundation AIPs repo this pass.
- **Solana Foundation Mar-2027 PQ target (SPEC-13).** Single unverified blog;
  recovery-key scheme list (Falcon-512 / ML-DSA-44 / SLH-DSA-128s) not confirmed
  against a Foundation announcement.
- **EIP-8164 / ERC-8499 / ERC-8517 lifecycle.** EIP-8164 Draft status and
  ERC-8499/8517 scope are carried from the prior same-day pass, not re-fetched;
  ERC lifecycle fields are not exposed on the ERC pages.
- **FIPS 206 (FN-DSA) publication date.** No confirmed IPD/finalization date from
  a primary NIST page; treated as still-draft (final ~late-2026/early-2027 per
  vendor extrapolation).
- **PQHD test vectors for non-ML-DSA schemes.** Not re-confirmed whether upstream
  `test-vectors/` at `c98c938` contains SLH-DSA (300–311) or ML-KEM (100–102)
  vectors. None of those schemes are implemented, so future-only.
