# chainpq Roadmap

**Status: v0.1.0-alpha — EXPERIMENTAL.** chainpq is a post-quantum wallet
interoperability laboratory built on the **PQHD v0.1.0 draft** derivation. It
has **not** been independently audited, is **not** FIPS-certified, and must
**not** protect real funds. See [SECURITY.md](SECURITY.md) for the full status
and threat model.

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
- **ML-DSA signatures** (`signature`): FIPS 204 signing/verification for
  ML-DSA-44/65/87 over the standard-library `crypto/mldsa` backend (Go 1.27+),
  wrapped behind a small, stable API. No cryptographic primitive is hand-rolled.
- **High-level wallet** (`wallet`): `Create` / `Restore` / `Sign` / `Verify` /
  `Scheme` / `Fingerprint` / `Destroy`, deterministic restoration, public
  fingerprint from the public key only, and best-effort secret wiping.
- **Blockchain adapters** (isolated submodules): a Cosmos SDK ML-DSA-65
  compatibility adapter — a **real** signature/key-format bridge now extended
  with ADR-28-style account-address derivation (`SHA256(pubkey)[:20]` via the
  SDK's own `mldsa65.PubKey.Address()`), proven across **two** released SDK
  versions (`adapters/cosmos` @ v0.55.2 and `adapters/cosmos-next` @ v0.55.1);
  an Ethereum smart-account prototype adapter; a Solana verifier-program
  prototype adapter (Go-only, stdlib SHA-256, no Solana SDK dependency); a
  Substrate/Polkadot signed-extrinsic prototype adapter; and a Bitcoin
  purely-illustrative prototype adapter (Go-only, stdlib SHA-256 BIP-340 tagged
  hash, no Bitcoin dependency — Bitcoin has no way to verify ML-DSA, so nothing
  it produces is spendable). The Cosmos work is derivation parity, not on-chain
  activation; the rest are integration experiments, not protocol activation.
- **Blockchain adapters** (prototype, isolated submodules): a Cosmos SDK v0.55
  ML-DSA-65 compatibility adapter, an Ethereum smart-account prototype adapter,
  a Solana verifier-program prototype adapter (Go-only, stdlib SHA-256, no Solana
  SDK dependency), a Substrate/Polkadot signed-extrinsic prototype adapter, a
  Bitcoin purely-illustrative prototype adapter (Go-only, stdlib SHA-256 BIP-340
  tagged hash, no Bitcoin dependency — Bitcoin has no way to verify ML-DSA, so
  nothing it produces is spendable), and a Sui Move-verifier-module prototype
  adapter (Go-only, BLAKE2b-256 intent-prefixed digest). These are integration
  experiments, not protocol activation.
  SDK dependency), a Substrate/Polkadot signed-extrinsic prototype adapter, and a
  NEAR verifier-contract prototype adapter (Go-only, stdlib SHA-256, no NEAR SDK
  dependency). These are integration experiments, not protocol activation.
  Bitcoin purely-illustrative prototype adapter (Go-only, stdlib SHA-256 BIP-340
  tagged hash, no Bitcoin dependency — Bitcoin has no way to verify ML-DSA, so
  nothing it produces is spendable), and an Aptos Move-verifier-module prototype
  adapter (Go-only, stdlib SHA3-256, no Aptos SDK dependency). These are
  integration experiments, not protocol activation.
- **Hardening**: benchmarks, extended fuzzing with persisted corpus,
  `govulncheck` across all three modules, dependency/license review, CI matrix
  (Linux + macOS), and this release's documentation.
- **Minimal derivation dependency surface**: the hardened PQHD path is derived
  in-tree over the standard library plus the reviewed `decred secp256k1`
  scalar library, with no `btcd`/`btcutil` and no hand-rolled curve math. The
  root module's `go.mod` has no indirect requirements and **0** `govulncheck`
  entries (down from 26; see [DEPENDENCIES.md](DEPENDENCIES.md)). The one
  in-tree key-combination file (`bip32.go`) has a focused review and dedicated
  scalar-path fuzzers — see [BIP32-REVIEW.md](BIP32-REVIEW.md).

## Near-term (candidates, not commitments)

Ordered roughly by likelihood; nothing here is scheduled and all of it depends
on the PQHD draft stabilizing.

- **PQHD draft tracking.** Follow PQHD toward v1.0 and re-pin vectors as the
  draft changes. The derivation is expected to change before v1.0; keys are not
  stable across draft revisions.
- **BIP-85 alignment with the Cosmos effort.** Track the Cosmos SDK
  post-quantum / BIP-85 derivation discussion (cosmos-sdk PR #26872) and align
  chainpq's BIP-85 step and registry indices with whatever consensus emerges, so
  independently-built wallets derive identical keys. Interoperability depends on
  agreement about derivation, not just the signature scheme. As of the pinned
  matrix, only v0.55.1 and v0.55.2 expose `crypto/keys/mldsa65`; the PR #26872
  derivation work has **not** shipped in a newer release, so chainpq's
  mnemonic-level derivation still diverges from the SDK default (byte-level
  key/signature/address parity holds only for a shared xi seed).
- **Additional schemes.** The three active ML-DSA parameter sets — ML-DSA-44
  (200), ML-DSA-65 (201), and ML-DSA-87 (202) — are now implemented behind the
  `signature` wrapper, each gated on its pinned PQHD v0.1.0 vectors (xi parity
  plus the keygen `public_key_sha256` oracle). `SLH-DSA` (FIPS 205) remains a
  candidate stateless-hash alternative but is blocked on a `crypto/slhdsa`
  stdlib backend (chainpq hand-rolls no crypto). Any further addition must land
  behind the same wrapper with its own pinned vectors.
- **ML-KEM (key establishment).** Signatures are not a KEM. If chainpq ever
  needs encryption/key-agreement, ML-KEM (FIPS 203) would be a separate
  capability, not a change to the signing path.
- **Multisig / aggregation.** Out of scope for the alpha; a candidate once the
  single-key derivation and scheme set are stable.
- **Ethereum post-quantum (tracking only).** The Ethereum account-abstraction
  proposals — EIP-8051 (ML-DSA precompile) and EIP-8164 (ML-DSA-44 via
  EIP-7702) — are both Draft and target ML-DSA-44 with their own key encoding
  (EIP-8051 takes an expanded ~20 KB key, not the FIPS 204 encoding chainpq
  emits). The `adapters/ethereum` prototype therefore stays on ML-DSA-65 and
  these EIPs are tracked, not implemented: the adapter is not re-pointed at
  ML-DSA-44 until an EIP reaches Review/Last Call and its key encoding is
  stable. Building a conversion against a Draft precompile is deliberately
  deferred.

## Hard gate before any real use

**Independent security audit required.** chainpq must not be used to protect
real funds, production keys, or anything of value until:

1. the PQHD derivation it targets reaches a stable (v1.0, non-draft) release,
2. the implementation passes an **independent, third-party security audit**, and
3. the release notes drop the EXPERIMENTAL marker.

Using a standard-library primitive (`crypto/mldsa`) does **not** make the
surrounding system validated or audited. Until all three conditions above hold,
treat every chainpq release as experimental.
