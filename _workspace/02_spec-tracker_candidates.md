# spec-tracker candidates — external specs & upstream (fresh upstream scan)

External-signal half of the chainpq next-steps harness. This pass **re-scans
upstream and the web** (not repo docs alone) and re-verifies every claim
**today, 2026-12-07**, preferring primary sources (live repo source, merged PRs,
EIP pages) and labelling secondary ones (chain blogs, news, quantum-readiness
indices) accordingly.

Nothing here implies real-funds readiness; the independent-audit hard gate
(`docs/ROADMAP.md:127–140`) stands above every candidate. Facts first, then the
concrete chainpq candidate.

## Why this pass differs from the prior one — a corrected error

The prior artifact (`_workspace_prev/02_spec-tracker_candidates.md`, same date)
reached **[SPEC-L2-other]** — "no native ML-DSA path for
Solana/Substrate/NEAR/Aptos/Sui, keep caveats" — from a **repo-docs-only** read
without re-scanning upstream. That is **wrong for Sui and NEAR**, both of which
have shipped native ML-DSA-65 using the *exact* FIPS 204 parameter set chainpq
emits. This pass corrects it with primary confirmation and surfaces two **real**
(not illustrative) adapter candidates. `docs/COMPATIBILITY.md` on this branch has
already been corrected to match (PR #32); the ROADMAP convergence table
(`docs/ROADMAP.md:68–72`) already lists Sui as convergent.

**Freshness caveat the orchestrator asked me to flag explicitly:** the
protocol-version numbers and rollout dates for Sui and NEAR below come largely
from **secondary** sources (chain blogs, LimeChain/LayerQu readiness indices,
news). The *schemes and merge facts* are primary-verified; the *version/date
specifics* should be confirmed against each chain's **primary release notes**
before any adapter build commits to them.

---

## NEW REAL candidates (genuine convergence with chainpq's ML-DSA-65)

### [SPEC-SUI] Sui native ML-DSA-65 account auth — promote the adapter from prototype to real
- **Area:** other (Sui)
- **Signal:** Sui added **native ML-DSA-65** account authentication as signature
  scheme **flag `0x07`** (standalone and as a multisig member). **Primary-verified
  today:** the live `main` source `crates/sui-types/src/crypto.rs` defines
  `SignatureScheme::MLDSA65 => 0x07` (with `ZkLoginAuthenticator => 0x05`,
  `PasskeyAuthenticator => 0x06`); the devnet-enabling PR **MystenLabs/sui #27810**
  ("ML-DSA-65 account signature scheme (flag 0x07), devnet only") **merged
  2026-10-07**. **Secondary (confirm against release notes):** devnet ≈ protocol
  139 (~Oct 2026); **testnet live now** — Sui's own blog (updated 2026-12-03)
  states "Native ML-DSA-65 accounts are available now on Testnet" — reportedly
  ≈ protocol 143 / testnet-v1.85.1 (~Nov 2026); **mainnet NOT live**, targeted
  **Q1 2027** ("native account authentication on Mainnet in Q1 2027… Timelines
  remain open while independent review continues"). This is the **same FIPS 204
  parameter set chainpq emits** → a genuine convergence point. Sui's separate
  **high-value-vault** track uses hash-based **SLH-DSA-SHA2-128s inside Move**
  (targeted mainnet H1 2027) — a different scheme chainpq does not implement.
  **I resolved a secondary-source discrepancy:** some SDK/news sources claimed
  the flag moved to `0x08` (zkLogin v2 taking `0x07`); the **live protocol
  source shows `0x07` for ML-DSA-65**, so `0x07` is authoritative on `main`
  today. Sui keys derive from a 32-byte seed via Sui's **own** "new standard
  derivation path" (not PQHD/BIP-85), so mnemonic-level derivation parity with
  chainpq will **not** hold.
- **Candidate for chainpq:** build a **real Sui adapter** (replace the Go-only
  prototype) that (a) assembles Sui's real **BCS `TransactionData`**, (b) computes
  the real `blake2b_256(intent || BCS(TransactionData))` digest with intent
  `{0,0,0}`, (c) emits the `flag(0x07) || pubkey` / `flag || sig` wire encodings
  Sui's native verifier accepts, and (d) derives the real **SuiAddress** from the
  ML-DSA-65 public key — turning the current "opaque Sender, prototype payload"
  caveats into tested native-format parity. Keep off-chain Go verification until
  mainnet; add a "signs for Sui testnet accounts" claim only once format parity
  is tested against Sui's own libraries.
- **Type:** feature (real adapter) + tracking (mainnet activation)
- **Blocking/depends-on:** blocked on (i) stabilizing against Sui's **BCS
  `TransactionData`** layout + address-derivation code, and (ii) **mainnet
  activation (Q1 2027)** before any "spendable on mainnet" claim. Testnet parity
  work can begin now; the hard audit gate still bars real-funds use.
- **Confidence:** verified (flag `0x07`, scheme merged — live source + merged PR);
  likely (testnet-now / mainnet-Q1-2027 / protocol numbers — blog + secondary).
- **Sources:** [github.com/MystenLabs/sui/blob/main/crates/sui-types/src/crypto.rs
  (`SignatureScheme::MLDSA65 => 0x07`, fetched 2026-12-07)],
  [github.com/MystenLabs/sui/pull/27810 (MERGED 2026-10-07, gh)],
  [sui.io/blog/making-sui-quantum-ready (updated 2026-12-03)],
  [github.com/MystenLabs/sui-rust-sdk/pull/308],
  [limechain.tech/blockchain-quantum-readiness-index/sui/ (secondary)],
  [docs/COMPATIBILITY.md:521–641], [docs/ROADMAP.md:68–72]
- **Pointer to code-auditor:** the current `adapters/sui` digest is a **prototype**
  (real intent prefix, non-BCS payload, opaque Sender). If the auditor touches
  `adapters/sui`, flag that promoting it to real requires actual BCS
  `TransactionData` encoding and SuiAddress derivation — not just relabelling.

### [SPEC-NEAR] NEAR native ML-DSA-65 access keys on MAINNET — promote the adapter from prototype to real
- **Area:** other (NEAR)
- **Signal:** NEAR shipped **native ML-DSA-65 full-access keys on MAINNET** via
  **NEP-645** ("ML-DSA-65 Post-Quantum Transaction Signatures"). **Primary-verified
  today:** `near/neps#645` is **MERGED 2026-07-21**. **Secondary (confirm against
  release notes):** delivered in **nearcore protocol v2.13** (mainnet ~2026-07-20);
  a user can add an ML-DSA-65 full-access key to an existing account (same address,
  no asset migration) then revoke the old key; the public key is stored on-chain
  as a **32-byte SHA3-256 hash**; signature verification is charged ≈ an extra
  **100 Ggas**; ML-DSA-65 sigs ≈ 3,300 B vs ed25519's 64 B. Consensus/validator
  signatures **remain ed25519** (PQ consensus targeted later). This is the **same
  FIPS 204 parameter set chainpq emits** → genuine convergence. (One readiness
  index reports *measured* mainnet ML-DSA signing traffic is still ~zero — adoption
  is nascent, but the native key type is live.)
- **Candidate for chainpq:** build a **real NEAR adapter** (replace the Go-only
  prototype) that (a) builds and **Borsh-serializes a real NEAR `Transaction`**
  (signer id, the ML-DSA-65 public key, nonce, receiver id, block hash, actions in
  protocol order), (b) hashes it as NEAR actually does (the prototype's
  `chainpq/near/op` domain tag + SHA-256-over-opaque-hashes must be replaced), and
  (c) derives the on-chain **SHA3-256 pubkey hash / access-key** representation so
  key/address parity can be tested against NEAR's own tooling. No mainnet gate —
  the key type is already live — so this is the **least-blocked** real-adapter
  candidate, subject only to format/derivation parity work and the audit gate.
- **Type:** feature (real adapter)
- **Blocking/depends-on:** blocked only on implementing the real Borsh
  `Transaction` payload + SHA3-256 access-key derivation and testing parity
  against NEAR's libraries. Not blocked on any upstream milestone.
- **Confidence:** verified (NEP-645 merged on mainnet — gh); likely (v2.13 /
  SHA3-256-hash / 100 Ggas / dates — secondary news + readiness indices).
- **Sources:** [github.com/near/neps/pull/645 (MERGED 2026-07-21, gh)],
  [cryptobriefing.com/near-protocol-post-quantum-key-support/ (secondary)],
  [blockchainposts.com/.../near-2-13-mainnet-fips-204-ml-dsa-dynamic-resharding
  (secondary)], [layerqu.com/chains/near/ (secondary, adoption=~0)],
  [docs/COMPATIBILITY.md:762–859]
- **Pointer to code-auditor:** the current `adapters/near` digest is explicitly a
  prototype ("NOT the SHA-256 of a real Borsh-serialized NEAR `Transaction`";
  NEAR hashes pubkeys with SHA3-256, adapter uses SHA-256). Promoting to real
  means real Borsh + SHA3-256 derivation.

---

## Closest-to-landing interop (derivation parity)

### [SPEC-COSMOS] Cosmos SDK PR #26872 — ML-DSA-65 PQHD/BIP-85 by default
- **Area:** Cosmos/BIP-85
- **Signal:** **Verified today (gh):** `cosmos/cosmos-sdk#26872`
  ("feat(crypto/hd)!: derive ML-DSA-65 account keys with PQHD (BIP85) by default")
  is **still OPEN**, `mergeStateStatus = BLOCKED`, `reviewDecision =
  CHANGES_REQUESTED`, **no milestone**, base `main`, last updated 2026-12-06. Its
  derivation path and scheme index **201** are byte-identical to chainpq's PQHD
  ML-DSA-65 path. Only cosmos-sdk v0.55.1/v0.55.2 expose `crypto/keys/mldsa65`
  today and neither carries #26872's by-default PQHD derivation, so chainpq's
  mnemonic-level derivation still diverges from the SDK default.
- **Candidate for chainpq:** once #26872 merges **and** ships in a tagged release:
  (a) pin an adapter to that release; (b) add a **mnemonic-level derivation-parity**
  test (one shared 24-word mnemonic → identical `xi`/pubkey/address in both chainpq
  and the SDK default), promoting `docs/COMPATIBILITY.md`'s "derivation parity = NO"
  to a real parity claim; (c) keep the raw-bytes bridge for pre-#26872 SDKs. Lifts
  only the Cosmos **derivation-parity** half, not on-chain activation.
- **Type:** feature (parity test) + tracking
- **Blocking/depends-on:** blocked until #26872 merges and ships in a tagged
  release (no ETA; breaking PR `!`, helper/flag names may change).
- **Confidence:** verified (open/blocked/no-milestone state via gh today); likely
  (final merged form + target release).
- **Sources:** [github.com/cosmos/cosmos-sdk/pull/26872 (OPEN/BLOCKED, gh
  2026-12-07)], [docs.cosmos.network/sdk/next/keys/post-quantum-keys],
  [docs/COMPATIBILITY.md:145–151], [docs/ROADMAP.md:87–95]
- **Pointer to code-auditor:** chainpq's BIP-85 step must match the SDK's
  byte-for-byte (key string `"bip-entropy-from-k"`, SHAKE256 `L=32`). Cross-check
  any `experimental/pqhdv010` BIP-85/entropy finding against #26872 before a
  parity claim.

---

## Standing items — re-verified this pass

### [SPEC-PQHD] PQHD v0.1.0 draft pin — no movement
- **Area:** PQHD
- **Signal:** **Verified today (gh):** `github.com/pqdh/pqhd` HEAD of `main` is
  still `c98c9389875e280a6726edb57a62b8b58859bd18` (commit dated 2026-10-12, "Merge
  pull request #6"), matching the repo's pin exactly. **No tags / no releases** —
  the commit hash remains the only possible pin. Draft is still non-final; keys
  not stable across revisions.
- **Candidate for chainpq:** nothing now. When upstream cuts a stable v1.0 (or at
  least tags), perform a **coordinated re-pin** — code + vectors +
  `testdata/pqhd-v0.1.0/PROVENANCE.json` + `docs/DERIVATION.md` + CHANGELOG moved
  **together**, never a bare commit bump. Gate (a) of the hard gate clears only
  then; EXPERIMENTAL still cannot drop until the audit (gate b) also clears.
- **Type:** tracking (re-pin blocked upstream)
- **Blocking/depends-on:** entirely upstream; no commits in ~8 weeks, never tagged.
- **Confidence:** verified (HEAD, date, absence of tags re-fetched today).
- **Sources:** [github.com/pqdh/pqhd/commits/main (gh, 2026-12-07)],
  [testdata/pqhd-v0.1.0/PROVENANCE.json], [docs/DERIVATION.md],
  [docs/ROADMAP.md:84–86]

### [SPEC-FIPS] FIPS 203/204/205 + Go Cryptographic Module cert #5581
- **Area:** FIPS
- **Signal:** FIPS 204 (ML-DSA) and FIPS 203 (ML-KEM) are final; the **Go
  Cryptographic Module** holds **CMVP cert #5581** (FIPS 140-3) whose approved
  algorithms include ML-DSA KeyGen/SigGen/SigVer and ML-KEM, inheritable via
  `GOFIPS140` on a certified toolchain. The repo's FIPS-mode section
  (`docs/COMPATIBILITY.md:20–39`) and ROADMAP (`:6–11`, `:136–140`) already state
  this precisely — the stale "no FIPS anywhere" framing the prior pass flagged has
  been corrected on this branch. **FIPS 205 (SLH-DSA)** has no Go stdlib backend,
  so chainpq cannot implement SLH-DSA (no hand-rolled crypto) — this gates the
  Aptos/Sui-vault/Bitcoin hash-based tracks.
- **Candidate for chainpq:** none new. The primitive-level FIPS obstacle is gone;
  the **system-level independent audit** (hard gate b) remains and is out of
  spec-tracker scope. Keep tracking a future `crypto/slhdsa` stdlib backend as the
  unblocker for any FIPS 205 scheme.
- **Type:** tracking
- **Blocking/depends-on:** audit is a maintainer funding/scheduling decision gated
  behind PQHD v1.0; SLH-DSA blocked on a stdlib backend.
- **Confidence:** verified (cert #5581 + FIPS finality established prior same-day
  pass; repo docs already reconciled).
- **Sources:** [csrc.nist.gov/.../certificate/5581], [go.dev/doc/security/fips140],
  [docs/COMPATIBILITY.md:20–39], [docs/ROADMAP.md:96–105, 136–140]

### [SPEC-ETH] Ethereum EIP-8051 + EIP-8164 — both Draft, both ML-DSA-44
- **Area:** Ethereum/ERC
- **Signal:** **Re-fetched today.** **EIP-8051** ("Precompile for ML-DSA signature
  verification") — Status **Draft [Standards Track: Core]**, created 2025-10-15,
  scope **NIST level II = ML-DSA-44 only** ("128 bits of security," "the ML-DSA-44
  parameter set in FIPS-204"). **EIP-8164** ("Native Key Delegation for EOAs") —
  **Draft [Standards Track: Core]**, created 2026-02-17, **ML-DSA-44** (NIST Level
  1), designator **`0xef0101 || pubkey`** (1,315-byte account code), builds on
  EIP-7702. Nothing live on any network. chainpq's default is ML-DSA-65 (scheme
  201) — out of scope for both EIPs.
- **Candidate for chainpq:** none — hold the existing **tracking-only** decision
  (`docs/ROADMAP.md:117–125`, MEMORY "eth-adapter-tracking-only"): do not re-point
  `adapters/ethereum` at ML-DSA-44 until an EIP reaches **Review/Last Call** with a
  stable key encoding. Any Ethereum-native path would force a parameter-set change
  (ML-DSA-44), not an adapter tweak.
- **Type:** tracking
- **Blocking/depends-on:** both Draft/unshipped; ML-DSA-44-gated even on success.
- **Confidence:** verified (both statuses/param-sets/designator re-read from live
  EIP pages today).
- **Sources:** [eips.ethereum.org/EIPS/eip-8051 (fetched 2026-12-07)],
  [eips.ethereum.org/EIPS/eip-8164 (fetched 2026-12-07)],
  [docs/ROADMAP.md:117–125], [memory/eth-adapter-tracking-only]

### [SPEC-APTOS] Aptos AIP-137 — accepted, but SLH-DSA (divergent from chainpq)
- **Area:** other (Aptos)
- **Signal:** **Re-scanned today.** AIP-137 ("Post-quantum Aptos accounts via
  **SLH-DSA-SHA2-128s**") is **accepted** (last-call ended ~2026-02-09; accepted
  ~2026-04-2026 per secondary), opt-in, addresses unchanged, ed25519 stays default.
  **Live on Devnet only**; testnet/mainnet pending governance + testnet + wallet/SDK
  + audits. Sig ≈ 7,856 B. The scheme is **SLH-DSA (FIPS 205), hash-based** — **not**
  chainpq's ML-DSA-65 → **not** a convergence point (ROADMAP already classifies
  Aptos under the hash-based/divergent row).
- **Candidate for chainpq:** none — keep the Aptos adapter illustrative. chainpq
  cannot emit SLH-DSA without a `crypto/slhdsa` stdlib backend (see [SPEC-FIPS]).
- **Type:** tracking
- **Blocking/depends-on:** divergent scheme; blocked on stdlib SLH-DSA regardless.
- **Confidence:** verified (SLH-DSA scheme + accepted + devnet-only — multiple
  sources incl. the AIP text); likely (exact acceptance date — secondary).
- **Sources:** [gregnazario.github.io/AIPs/aips/137/],
  [cryptobriefing.com/aptos-aip-137-post-quantum-signatures/ (secondary)],
  [docs/ROADMAP.md:68–72], [docs/COMPATIBILITY.md:643–761]

### [SPEC-BTC] Bitcoin BIP-360 "QuBit" — draft, no ML-DSA verification
- **Area:** other (Bitcoin)
- **Signal:** BIP-360 ("QuBit", Pay-to-Merkle-Root) is **Draft**, merged into
  bitcoin/bips (~2026), and commits to post-quantum keys **but does NOT itself add
  an ML-DSA verification opcode** — a second BIP would be needed; a co-author
  estimated a ~7-year horizon. BIP-361 (migration/legacy-sunset) also Draft, no
  consensus on approach. (Per the orchestrator brief and the prior same-day pass;
  **not** re-read from primary BIP text this pass — specifics unverified.)
- **Candidate for chainpq:** none — the Bitcoin adapter stays **purely illustrative
  / cannot be spent** exactly as written. The PQ movement is real but reaches no
  ML-DSA verification.
- **Type:** tracking
- **Blocking/depends-on:** no ML-DSA verification path exists or is activatable;
  soft fork + multi-year horizon.
- **Confidence:** likely (BIP-360/361 draft+merged per multiple reports);
  conclusion (no ML-DSA verification on Bitcoin today) is verified by the absence
  of any such opcode.
- **Sources:** [cointelegraph bitcoin-s-quantum-upgrade-path-bip-360 (secondary)],
  [raw.githubusercontent.com/bitcoin/bips/master/bip-0361.mediawiki],
  [README.md Limits], [docs/COMPATIBILITY.md:85 (matrix row)]

### [SPEC-OTHER] Solana / Substrate-Polkadot — no native ML-DSA path
- **Area:** other (Solana, Substrate/Polkadot)
- **Signal:** No native-ML-DSA key type or protocol-level verification for either.
  Solana auth is ed25519 with no ML-DSA syscall and a ~1232-byte tx cap the
  5261-byte artifacts exceed; Substrate `MultiSignature` has only
  sr25519/ed25519/ecdsa (no ML-DSA variant without a runtime/type change). No
  known native-ML-DSA proposal for either as of this scan. (The chains I **did**
  find native movement on — Sui, NEAR — are split out above as real candidates;
  Aptos is SLH-DSA, split to [SPEC-APTOS].)
- **Candidate for chainpq:** none — keep both adapters' prototype caveats.
- **Type:** tracking
- **Blocking/depends-on:** no upstream effort to track.
- **Confidence:** likely (chains' auth models + repo caveats; no fresh proposal
  surfaced for these two this pass).
- **Sources:** [docs/COMPATIBILITY.md:84, 86, 417–520, 306–416], [README.md Limits]

### [SPEC-ERC] ERC-8499 / ERC-8517 — distinct SLH-DSA/HKDF scheme by design
- **Area:** Ethereum/ERC
- **Signal:** ERC-8499 ("Hash-Based Key Derivation from BIP-39") derives secrets
  with **HKDF-SHA512** (never through BIP-32/EC) and specifies only **SLH-DSA
  (FIPS 205)**; it cites BIP-85 only as a contrast and proposes **no** convergence
  with ML-DSA/PQHD. Companion ERC-8517 covers validator consensus keys under its
  own HMAC-SHA512 tree. So PQHD ≠ ERC-8499 in both derivation (HKDF vs
  BIP-85-over-BIP-32) and signature family (SLH-DSA vs ML-DSA). (Carried from the
  prior same-day pass, which re-read the live ERC; lifecycle stage not exposed on
  the ERCs page.)
- **Candidate for chainpq:** none — this is a correct, protective **permanent
  distinction**, not a gap. Keep the PQHD≠ERC-8499 docs and the ERC-8517 pointer.
- **Type:** tracking (informational; limit is accurate)
- **Blocking/depends-on:** none — convergence is not a goal of either spec.
- **Confidence:** verified (scheme/derivation distinctness); unknown (ERC lifecycle
  stage — no field on page).
- **Sources:** [ercs.ethereum.org/ERCS/erc-8499], [docs/DERIVATION.md],
  [docs/COMPATIBILITY.md:291–296]

### [SPEC-SECRET] Go `runtime/secret` — experimental; future wiping hardening
- **Area:** other (Go runtime)
- **Signal:** Go ships an **experimental `runtime/secret`** package (zero
  otherwise-invisible memory; "to support forward secrecy"), built only with
  `GOEXPERIMENT=runtimesecret`, **outside the Go 1 compatibility promise**. Go's
  standing position still holds: nothing in Go can *guarantee* full erasure
  (registers/GC relocation) — exactly chainpq's documented best-effort caveat.
  (Carried from prior same-day pass; existence + experimental gate verified then.)
- **Candidate for chainpq:** none now. If/when `runtime/secret` graduates to a
  stable, Go-1-compatible API, chainpq could route `Destroy` + intermediate-secret
  wiping (`experimental/pqhdv010` seed/entropy/`xi`, `wallet` buffers) through it
  to strengthen the wording beyond "best-effort." Adopting an experimental,
  GOEXPERIMENT-gated package in a security-critical library is premature today.
- **Type:** tracking (future hardening)
- **Blocking/depends-on:** blocked until non-experimental + under the Go 1
  compatibility promise; an `mlock` dependency conflicts with the minimal-deps rule.
- **Confidence:** verified (experimental status/gate); likely (`secret.Do`
  wipe-on-return semantics — secondary summaries).
- **Sources:** [tip.golang.org/src/runtime/secret/doc.go],
  [github.com/golang/go/issues/76795], [docs/SECURITY.md], [README.md Limits]

---

## Open questions (could not fully verify / honest ambiguity)

- **Sui / NEAR protocol-version numbers and dates** (Sui devnet≈139, testnet≈143,
  testnet-v1.85.1, mainnet Q1 2027; NEAR v2.13, mainnet 2026-07-20, ~100 Ggas,
  SHA3-256 pubkey hash) come from **secondary** sources. The *schemes* and the
  *merge facts* (Sui #27810 merged, flag `0x07` in live source; NEP-645 merged on
  mainnet) are primary-verified; the *version/date/gas specifics* must be confirmed
  against each chain's **primary release notes** before an adapter commits to them.
- **Sui flag byte.** Live `main` source shows `MLDSA65 => 0x07` today; some
  secondary/SDK sources described a move to `0x08` (zkLogin v2 claiming `0x07`).
  Treat `0x07` as authoritative on `main` now, but re-check the `SignatureScheme`
  enum at the exact Sui version an adapter targets — the value could differ across
  release branches.
- **cosmos-sdk #26872 final form & release.** Still OPEN/BLOCKED/CHANGES_REQUESTED,
  no milestone; breaking (`!`) so helper/flag names and the PQHD-by-default decision
  may change before merge. Which tagged SDK release first carries it is unknown.
- **NEAR real adoption.** A readiness index reports ~zero measured mainnet ML-DSA
  signing traffic; the native key type is live but little-used. Not blocking, but
  relevant if the adapter claims real-world interop.
- **Aptos AIP-137 acceptance date.** Devnet-only status is consistent across 2026
  sources; the exact acceptance date (~April 2026) is secondary and inconsistent.
- **Bitcoin BIP-360/361 specifics & ERC-8499/8517 lifecycle stage.** Not re-read
  from primary text this pass; load-bearing conclusions (no ML-DSA verification on
  Bitcoin; PQHD≠ERC-8499 by design) are safe regardless.
- **`runtime/secret` guarantee semantics.** The `secret.Do` wipe-on-return behavior
  is from secondary summaries; confirm against full package docs before adoption.
