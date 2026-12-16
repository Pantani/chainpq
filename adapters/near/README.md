# chainpq — NEAR adapter

**Status: verifier-contract prototype and host-function model (verify-in-Go).**

Signs and verifies ML-DSA-65 (FIPS 204) signatures over a SHA-256,
domain-separated digest modeled on what a NEAR WASM verifier contract
would check. Verification runs **entirely in Go**; nothing is submitted
to, or depends on, a live NEAR network.

This module has **no NEAR SDK dependency** — it uses only the Go
standard library (`crypto/sha256`) and chainpq's `signature` package.

## PQ convergence

| Chain scheme | chainpq scheme | Status |
|--------------|----------------|--------|
| **ML-DSA-65** native access keys | **ML-DSA-65** | **Convergent — mainnet-live** |

NEAR shipped native ML-DSA-65 access keys on **mainnet** as of
[`nearcore v2.13`][nearcore] (NEP-645 Final, mid-2026), with a 100 Ggas
per-verify gas surcharge. A NEAR account can now hold an access key
whose public-key type is ML-DSA-65 — the FIPS 204 parameter set chainpq
emits.

**But this adapter does NOT use NEAR's native verification.** It
performs its own Go-side `crypto/mldsa` check. A real NEAR interaction
with chainpq keys would need integration with a NEAR client against the
protocol's native verifier, which this adapter does not provide.

[nearcore]: https://github.com/near/nearcore/releases

## What it provides

**NEAR's `ml_dsa_verify` host function** (`hostfn.go`). Contracts can call it
since protocol 87 (nearcore 2.14.0); it is enabled on mainnet.
- `SignMessage(key, msg)` — sign the full message with the empty context, as
  the host expects. Do not pre-hash.
- `MLDSAVerify(sig, msg, pub)` — `true` where the host returns 1, `false`
  with a nil error where it returns 0, and an error wrapping `ErrHostAbort`
  where it aborts on a wrong length. **Check the bool, not only the error.**
- The host binds only the message. Put the network, the contract's account id,
  and a nonce in it to prevent replay.

**Single-key, over the prototype digest.**
- `Digest(op)` — compute the signing digest for an `Operation`
- `SignOperation(key, op)` — sign; returns `(sig, digest, err)`
- `VerifyOperation(pub, op, sig)` — verify an operation against a public key
- `HashAccountID` / `HashNetworkID` — fixed-size hashes of
  variable-length NEAR identifiers (NEAR account ids are strings; the
  adapter only ever carries their SHA-256 hashes)
- `EstimateActionBytes(pubLen, sigLen)` — size budget relative to
  NEAR's native 64-byte ed25519 signature

**Threshold multisig** (`multisig.go`, over the chain-agnostic
`chainpq/multisig` primitive).
- `NewMultisig`, `SignOperationMember`, `AssembleMultisig`,
  `VerifyOperationMultisig`, `VerifyOperationMultisigParts`
- `MultisigAccountIDHash` — SHA-256 under a chainpq-specific domain
  prefix. Deliberately **not** a NEAR account id or access key: the
  value is an opaque, fixed-size identifier a prototype verifier
  contract could store.
- `EstimateMultisigActionBytes`

## What this adapter does NOT do

- No native-verification path. It verifies in Go, not on NEAR: no contract
  is deployed, and gas is not modeled. A contract in NEAR's VM, run
  **locally**, does verify its signatures in an opt-in test: see
  [`../../interop/nearvm`](../../interop/nearvm/README.md).
- No real Borsh-serialized NEAR `Transaction`. The digest encoding is a
  prototype, modeled on what a WASM contract would commit to.
- No real NEAR access-key or account id derivation.
- No multisig access-key — ML-DSA has no aggregation, so every k-of-n
  carries k × 3309-byte signatures.

## See also

- [`near.go`](near.go), [`hostfn.go`](hostfn.go), [`multisig.go`](multisig.go) — authoritative
  package godoc.
- [`../../docs/COMPATIBILITY.md#near-prototype`](../../docs/COMPATIBILITY.md#near-prototype)
  — tested facts, size budget, vulnerabilities.
- [`../../docs/ROADMAP.md`](../../docs/ROADMAP.md) — NEAR is one of
  three convergent targets (Cosmos / NEAR / Sui).
