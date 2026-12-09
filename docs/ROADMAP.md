# chainpq Roadmap

**Status: v0.1.0-alpha (not yet tagged — no git tag or release exists for the
alpha) — EXPERIMENTAL.** chainpq is a post-quantum wallet
interoperability laboratory built on the **PQHD v0.1.0 draft** derivation. It
has **not** been independently audited and must **not** protect real funds. Its
ML-DSA primitive runs inside the CMVP-validated Go Cryptographic Module (FIPS
140-3 certificate #5581) when built with `GOFIPS140=v1.26.0` on an officially
certified toolchain (Go 1.27.5 / 1.28+; chainpq requires Go 1.27+ because
`crypto/mldsa` was added in Go 1.27, and an earlier 1.27.x selects the module
as *in-process*, not certified), but chainpq's own derivation, wallet, and secret
handling are neither FIPS-validated nor audited. See
[SECURITY.md](SECURITY.md) for the full status and threat model.

This roadmap records what the alpha covers, what is being considered next, and
the hard gate that stands before any production use.

## Alpha scope (done)

The current alpha implements, with ≥90% per-package coverage, strict complexity
budgets (cyclomatic ≤6, cognitive ≤8), race-clean tests, fuzzing, and parity
against the pinned official vectors:

- **BIP-39 mnemonic** (`mnemonic`): 24-word generation from `crypto/rand`,
  NFKD-normalized validation (wordlist + checksum), and PBKDF2-HMAC-SHA512 seed
  derivation. Validated against the Trezor BIP-39 vectors.
- **PQHD v0.1.0 derivation** (`experimental/pqhdv010`): the draft path
  `m/83696968'/505153'/<coin_type>'/<scheme>'/<account>'/<index>'`, BIP-85 entropy
  (`HMAC-SHA512(key="bip-entropy-from-k", k)`), and `SHAKE256(entropy)[0:32]`
  to a 32-byte `xi`. Byte-for-byte parity with the pinned PQHD v0.1.0 vectors.
  Derivation lives only here, behind the version-named package.
- **NEAR NEP-649 derivation** (`experimental/nearnep649`): SLIP-0010
  HMAC-SHA512 with the `"ML-DSA-65 seed"` master key at
  `m/44'/397'/<account>'`, the path NEAR wallets use for ML-DSA-65. Checked
  against the pinned upstream raw-seed vectors; the mnemonic level has one
  chainpq-built regression vector and is not cross-checked against a NEAR
  wallet. Separate from PQHD and not reachable through `wallet` or the CLI.
- **ML-DSA signatures** (`signature`): FIPS 204 signing/verification for
  ML-DSA-44/65/87 over the standard-library `crypto/mldsa` backend (Go 1.27+),
  wrapped behind a small, stable API. No cryptographic primitive is hand-rolled.
- **High-level wallet** (`wallet`): `Create` / `Restore` / `Sign` / `Verify` /
  `Scheme` / `Fingerprint` / `Destroy`, deterministic restoration, public
  fingerprint from the public key only, and best-effort secret wiping.
- **Blockchain adapters** (isolated submodules): a Cosmos SDK ML-DSA-65
  compatibility adapter — a **real** signature/key-format bridge now extended
  with ADR-28-style account-address derivation (`SHA256(pubkey)[:20]` via the
  SDK's own `mldsa65.PubKey.Address()`), kept in **two independent Go modules**
  (`adapters/cosmos` and `adapters/cosmos-next`, both currently @
  `cosmos-sdk v0.55.2` — the latest release exposing `crypto/keys/mldsa65`) so
  that CI exercises API / release stability across two separate module graphs;
  when a newer release adds `crypto/keys/mldsa65`, `adapters/cosmos` moves to
  it while `adapters/cosmos-next` holds the previous release, re-establishing
  the cross-SDK-version matrix. The genuinely independent FIPS 204 cross-check
  (chainpq's Go stdlib `crypto/mldsa` vs the SDK's circl backend) lives in the
  `adapters/cosmos` suite; an Ethereum smart-account prototype adapter; a Solana verifier-program
  prototype adapter; a Substrate/Polkadot signed-extrinsic prototype adapter; a
  NEAR verifier-contract prototype adapter; Aptos and Sui Move-verifier-module
  prototype adapters; and a Bitcoin purely-illustrative prototype adapter
  (Bitcoin has no way to verify ML-DSA, so nothing it produces is spendable).
  Every prototype is Go-only with no chain SDK dependency. The Cosmos work is
  derivation parity, not on-chain activation; the rest are integration
  experiments, not protocol activation.
- **Threshold multisig (k-of-n, ML-DSA-65)**: a chain-agnostic primitive
  (`multisig/`, canonical byte descriptor + parse round-trip) plus five adapter
  bridges — Cosmos natively over the SDK's `LegacyAminoPubKey`
  (`adapters/cosmos/multisig.go`, pure wiring over code the pinned v0.55.2
  already registers in its codecs and ante-handler gas consumer), and
  verify-in-Go prototypes on Sui, Aptos, NEAR, and Solana
  (`adapters/{sui,aptos,near,solana}/multisig.go`) that run the k-of-n check
  entirely in Go against each adapter's own digest and derive clearly-labeled
  **prototype** multisig identifiers with each chain's native hash (SHA3-256
  for Aptos, BLAKE2b-256 for Sui, SHA-256 for NEAR/Solana). ML-DSA (FIPS 204) has **no native
  signature aggregation**, so every bridge carries a k-of-n *collection* of
  independent signatures — the assembled blob grows linearly with the number
  of signers. The four verify-in-Go bridges are integration prototypes, not
  on-chain activation: no non-Cosmos chain verifies ML-DSA multisig natively
  today.
- **Hardening**: benchmarks, extended fuzzing with persisted corpus,
  `govulncheck` across all ten modules, dependency/license review, CI matrix
  (Linux + macOS), and this release's documentation.
- **Minimal derivation dependency surface**: the hardened PQHD path is derived
  in-tree over the standard library plus the reviewed `decred secp256k1`
  scalar library, with no `btcd`/`btcutil` and no hand-rolled curve math. The
  root module's `go.mod` has one indirect requirement (`golang.org/x/sys`, via
  `golang.org/x/crypto`) and **0** `govulncheck`
  entries (down from 26; see [DEPENDENCIES.md](DEPENDENCIES.md)). The one
  in-tree key-combination file (`bip32.go`) has a focused review and dedicated
  scalar-path fuzzers — see [BIP32-REVIEW.md](BIP32-REVIEW.md).

### Per-chain PQ scheme alignment (read the prototypes honestly)

Every adapter emits **ML-DSA-65** (scheme 201), because that is what chainpq
derives. But the chains themselves diverge by *which* post-quantum scheme they
are adopting, and only three converge with chainpq's choice. A prototype adapter
existing for a chain does **not** mean that chain will natively verify a chainpq
key:

| Upstream scheme | Chains moving toward it | Relationship to chainpq |
|-----------------|-------------------------|-------------------------|
| **ML-DSA-65** (chainpq's) | Cosmos SDK (`mldsa65` key types) · NEAR (native access keys, **live on mainnet**, NEP-645) · Sui (native, **live on mainnet** since 2026-12-09, protocol version 145, standalone and in the upgraded multisig format) | **convergent** — the targets where a chainpq ML-DSA-65 key is or will be natively verifiable |
| **ML-DSA-44 / 65 / 87 (Ethereum precompiles)** | Ethereum (EIP-8051 / EIP-8164 target ML-DSA-44; **EIP-8355** Draft 2026-07-30 proposes precompiles for all three parameter sets at `0x12`/`0x13`/`0x14`) | all three EIPs are Draft; **EIP-8355's `0x13` precompile uses the compressed FIPS 204 encoding chainpq already emits (1952-byte ML-DSA-65 key), explicitly rejecting EIP-8051's expanded key** — the remaining blocker is Draft status (ML-DSA-65 and ML-DSA-87 verify vectors were merged upstream on 2026-11-07; a pull request to revert them is open), **not** a key-format mismatch |
| **Hash-based / SLH-DSA / FN-DSA (Falcon)** | Aptos (AIP-137 = SLH-DSA-SHA2-128s), Polkadot, Sui vault track (SLH-DSA), Bitcoin PQ candidates | chainpq does not implement these (blocked on a Go stdlib backend) |

Consequence: the Bitcoin/Solana/Substrate/Aptos adapters stay **illustrative**,
because their chains target a different parameter set (or no PQ signature path at
all). The **Cosmos, NEAR, and Sui** tracks are the genuine convergence bets —
NEAR and Sui now verify native ML-DSA-65 on mainnet (Sui since 2026-12-09,
protocol version 145). The Sui adapter remains a verify-in-Go prototype and
does not produce Sui's native signature envelope or address, and real
adapters there still depend on the hard gate below. **Mnemonic-level parity
caveat**: NEP-649 chose SLIP-10 HMAC-SHA512 for NEAR's ML-DSA-65 mnemonic →
account-key derivation (key string `"ML-DSA-65 seed"`), not PQHD's BIP-85 /
SHAKE256 path, so on the PQHD path the same BIP-39 mnemonic yields DIFFERENT keys
in chainpq vs. a NEAR or Sui wallet (bytes still cross-verify at the shared `xi`
level). chainpq ships both SLIP-0010 derivations as separate capabilities:
`experimental/nearnep649` (NEP-649) and `experimental/suiv1853` (Sui, pinned to
release `mainnet-v1.85.3`), sharing one SLIP-0010 core in
`internal/slip10mldsa`. Both are tested against upstream vectors (Sui against
its own CLI keystore vectors, mnemonic → `suiprivkey` → address), neither is
cross-checked against a live wallet, and both stay derivation-only under the
hard gate. None of this implies real-funds readiness.
_(Native-PQ status re-verified 2026-12-09 against each project's own releases
and live network state.)_

### Derivation families

There is no single cross-chain mnemonic standard for ML-DSA. Two families
exist:

- **SLIP-0010-style** (HMAC-SHA512, master key `"ML-DSA-65 seed"`), used by
  NEAR (NEP-649) and Sui on mainnet. Its generic SLIP text is still an open
  upstream proposal, not a merged SLIP.
- **PQHD / BIP-85**, used by chainpq and by the unmerged Cosmos SDK PR #26872.

chainpq keeps PQHD as its default behind `experimental/pqhdv010` and
implements a chain's native derivation only as a separate version-named
package (`experimental/nearnep649`, `experimental/suiv1853`). The Cosmos
convergence is not general.

### Integration scales by adapter family, not by chain

The ML-DSA-convergent targets cluster into a few families, and chainpq's
existing adapters already model each family's shape — so a newly-convergent
chain is usually an incremental extension of an existing adapter, not a
greenfield build. (Landscape cross-checked 2026-12-08 against an external PQC
migration tracker's per-row primary-source links; each chain below still needs
its own primary-source confirmation and sits under the hard gate — nothing here
is a commitment or a claim of real-funds readiness.)

| Family (adapter shape) | Further convergent chains beyond the current set | Reuse |
|------------------------|---------------------------------------------------|-------|
| **Cosmos SDK** (`adapters/cosmos`, `mldsa65` key types) | Injective, Celestia (ADR-035), Sei (SIP-5, ML-DSA-44); Cosmos Hub's Gaia v29.2.0 IBC light client already verifies ML-DSA-65 *counterparty* headers (not Hub tx signing) | High — the format/address bridge transfers; HRP and maturity differ per chain |
| **EVM precompile** (`adapters/ethereum`, EIP-8355) | Polygon (ML-DSA-65 devnet), BNB (ML-DSA-44 PoC), Monad, Ethereum Classic (ECIP-1122) | High — same digest/encoding work; all gated on EIP-8355 leaving Draft |
| **Move native** (`adapters/sui`) | — Sui is the ML-DSA-65 member; Aptos (AIP-137) is SLH-DSA, non-convergent | Mnemonic-level Sui **derivation parity delivered** (`experimental/suiv1853`, pinned to `mainnet-v1.85.3`, vectors from Sui's own CLI keystore). **Sui native-format mode is the lead format-bridge candidate** now that the scheme is live on mainnet: the verify-in-Go `adapters/sui` prototype would gain Sui's own digest, signature envelope, address, and upgraded multisig encoding, each pinned from a tagged upstream release first (Go-only, EXPERIMENTAL) |
| **Standalone native** | NEAR (live on mainnet); **Stellar** (Soroban host-function verification, CAP-0087) | **Stellar is a new-adapter candidate** — CAP-0087 advanced to *Implemented* (assigned to protocol 30) and defines Soroban host functions covering ML-DSA-44/65/87, so the interface is now pinnable and a Go-only verify-in-Go prototype shaped like `adapters/ethereum` is actionable (pin the exact host-function signatures/digest from the primary `stellar/stellar-protocol` repo first). Protocol 30 has been **active on the public network since 2026-11-23**. The host functions are contract-callable verifiers, not a native account signer type, so an adapter is contract-verifier shaped with no chain-defined transaction digest. Real use stays under the hard gate below |

**Watch-only** (an ML-DSA proposal is moving but not yet stable enough to act):
XRPL (ML-DSA-44 "Quantum" amendment, ~2028), Tezos (ML-DSA-44 Quantumnet
testnet), Cardano (CIP-0206 draft, ML-DSA Plutus verifier), BNB (PoC).

**Non-convergent by scheme** (chainpq signs ML-DSA only; these need a Go stdlib
backend chainpq will not hand-roll): Algorand (Falcon-1024, live mainnet), QRL
(XMSS → SLH-DSA), Nervos CKB / Arc / Quranium (SLH-DSA), Aptos (SLH-DSA,
AIP-137), Bitcoin (BIP-360 still Draft, no verify opcode; a draft proposal for ML-DSA-65
transaction authorization exists and depends on BIP-360), Solana (no native path),
Polkadot/Substrate (no ML-DSA `MultiSignature` variant), Hedera / TRON / XDC
(FN-DSA/Falcon). The one structural unblock for the SLH-DSA names is a
`crypto/slhdsa` stdlib backend (FIPS 205); none exists in Go 1.27.

## Near-term (candidates, not commitments)

Ordered roughly by likelihood; nothing here is scheduled and all of it depends
on the PQHD draft stabilizing.

- **PQHD draft tracking.** Follow PQHD toward v1.0 and re-pin vectors as the
  draft changes. The derivation is expected to change before v1.0; keys are not
  stable across draft revisions. _(Upstream re-verified 2026-12-09: no drift —
  still pinned at `c98c938` with zero release tags; one open upstream issue
  asks questions that would change derivation if accepted. Nothing to action.)_ When
  the draft does move, re-pinning is a **coordinated unit landed in one PR** —
  the `experimental/pqhdv010` derivation code (wherever the new draft changes
  behavior) + spec text in [DERIVATION.md](DERIVATION.md) + regenerated
  `testdata/pqhd-v0.1.0/` vectors + the
  `testdata/pqhd-v0.1.0/PROVENANCE.json` record (its `pinned_commit` and the
  per-file `files.*.sha256` digests) + CHANGELOG — never a bare commit bump.
- **BIP-85 alignment with the Cosmos effort.** Track the Cosmos SDK
  post-quantum / BIP-85 derivation discussion (cosmos-sdk PR #26872) and align
  chainpq's BIP-85 step and registry indices with whatever consensus emerges, so
  independently-built wallets derive identical keys. Interoperability depends on
  agreement about derivation, not just the signature scheme. As of the pinned
  matrix, only v0.55.1 and v0.55.2 expose `crypto/keys/mldsa65`; the PR #26872
  derivation work has **not** shipped in a newer release, so chainpq's
  mnemonic-level derivation still diverges from the SDK default (byte-level
  key/signature/address parity holds only for a shared xi seed). _(Re-verified
  2026-12-09: PR #26872 is open, currently conflicting with `main`, with the
  remaining review objections procedural rather than about derivation, and now
  derives ML-DSA-65
  keys on chainpq's **exact** PQHD path — same `m/83696968'/505153'/…/201'/…`
  layout, same BIP-85 `HMAC-SHA512` + SHAKE256-first-32 = xi over a 24-word NFKD
  mnemonic — making the SDK **default** mnemonic-level identical to chainpq, with
  legacy shared-BIP44 opt-in behind `--legacy-bip44`. It is still unmerged and
  in no tagged release. When it merges and ships, stage a parity cross-check in
  `adapters/cosmos` against `hd.MlDsa65BIP85` and flip the "mnemonic-level
  derivation diverges" caveat to "converges on the default PQHD path.")_
- **Additional schemes.** The three active ML-DSA parameter sets — ML-DSA-44
  (200), ML-DSA-65 (201), and ML-DSA-87 (202) — are now implemented behind the
  `signature` wrapper, each gated on its pinned PQHD v0.1.0 vectors (xi parity
  plus the keygen `public_key_sha256` oracle). `SLH-DSA` (FIPS 205) remains a
  candidate stateless-hash alternative but is blocked on a `crypto/slhdsa`
  stdlib backend (chainpq hand-rolls no crypto). Any further addition must land
  behind the same wrapper with its own pinned vectors.
- **ML-KEM (key establishment).** Signatures are not a KEM. If chainpq ever
  needs encryption/key-agreement, ML-KEM (FIPS 203) would be a separate
  capability, not a change to the signing path. The backend is no longer a
  blocker — `crypto/mlkem` is in the standard library (FIPS 203, Go 1.26+) and
  the pinned PQHD registry already defines ML-KEM vector indices upstream — so
  only a product decision gates a capability. It stays **out of scope**: chainpq
  is a signature library.
- **Signature aggregation (out of scope).** ML-DSA (FIPS 204) has no native
  signature aggregation, so every chainpq multisig — Cosmos native or
  verify-in-Go on Sui/Aptos/NEAR/Solana — is a k-of-n *collection* of
  independent signatures whose blob grows linearly with the signer count.
  True aggregation would require a different primitive and is not a near-term
  target. On-chain (non-Cosmos) multisig activation is likewise bounded by
  each chain's own PQ plans and the hard gate below; real deployment on
  Ethereum/Solana/Substrate would be a contract-level affair, not a chainpq
  change.
- **Ethereum post-quantum (tracking only).** The Ethereum account-abstraction
  proposals — EIP-8051 (ML-DSA precompile) and EIP-8164 (ML-DSA-44 via
  EIP-7702) — are both Draft and target ML-DSA-44 with their own key encoding
  (EIP-8051 takes an expanded ~20 KB key, not the FIPS 204 encoding chainpq
  emits). A newer proposal, **EIP-8355** ("Precompiles for ML-DSA Verification",
  Draft 2026-07-30), adds precompiles for all three ML-DSA parameter sets at
  `0x12`/`0x13`/`0x14` and — unlike EIP-8051 — uses the **compressed FIPS 204
  key encoding chainpq already emits** (1952 bytes for ML-DSA-65 at `0x13`),
  explicitly rejecting EIP-8051's expanded key. So the historical key-format
  mismatch would no longer block an ML-DSA-65 adapter; the remaining blocker
  is that EIP-8355 is still Draft (its ML-DSA-65 and ML-DSA-87 verify vectors
  merged upstream on 2026-11-07; a pull request to revert them is open).
  The `adapters/ethereum` prototype therefore stays on ML-DSA-65 and these EIPs
  are tracked, not implemented: the adapter is not re-pointed until an EIP
  reaches Review/Last Call with a stable encoding.
  Building a conversion against a Draft precompile is deliberately deferred.
- **Signing known-answer coverage.** The standard library offers a
  deterministic signing method; chainpq signs hedged by choice and uses the
  deterministic method only in tests, against pinned third-party seed-keyed
  vectors. NIST ACVP sigGen stays unpinned because its cases carry only the
  expanded private key.
- **Chain-native formats and derivations (candidates).** Sui mnemonic-level
  derivation as a separate version-named package; a Sui native-format mode
  for `adapters/sui`; a Stellar verify-in-Go prototype. Each needs its format
  pinned from a tagged upstream source first, and all of it sits under the
  hard gate below.

## Hard gate before any real use

**Independent security audit required.** chainpq must not be used to protect
real funds, production keys, or anything of value until:

1. the PQHD derivation it targets reaches a stable (v1.0, non-draft) release,
2. the implementation passes an **independent, third-party security audit**, and
3. the release notes drop the EXPERIMENTAL marker.

Using a standard-library primitive (`crypto/mldsa`) does **not** make the
surrounding system validated or audited: the Go Cryptographic Module's CMVP
validation (FIPS 140-3 certificate #5581) covers the ML-DSA primitive, not
chainpq's derivation, wallet, or secret handling. Until all three conditions
above hold, treat every chainpq release as experimental.
