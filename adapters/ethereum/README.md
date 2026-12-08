# chainpq — Ethereum adapter

**Status: smart-account prototype (verify-in-Go).**

Signs and verifies ML-DSA-65 (FIPS 204) signatures over an EIP-712-style,
domain-separated digest modeled on what a smart-contract account
(ERC-4337 / EIP-7702-style) would check. Verification runs **entirely
in Go**; nothing is submitted to, or depends on, a live EVM network.

This module deliberately isolates its keccak256 dependency so it never
enters the core chainpq module's `go.mod`.

## PQ convergence

| Chain scheme | chainpq scheme | Status |
|--------------|----------------|--------|
| **ML-DSA-44** (EIP-8051 / EIP-8164 drafts) | ML-DSA-65 | **Divergent** — different FIPS 204 parameter set |

Ethereum's live post-quantum proposals target **ML-DSA-44** (security
category 2), not ML-DSA-65. chainpq emits ML-DSA-65, so a chainpq key
cannot be verified by what Ethereum is standardizing on, even if the
EIPs reach activation. This adapter is a **smart-account prototype**
showing the shape of an ERC-4337-style verifier contract — not a
mainnet-compatible EOA key.

**ERC-8499 is a separate scheme.** It defines BIP-39-based derivation
for **SLH-DSA** (hash-based) keys using HKDF-SHA512, not ML-DSA and
not PQHD. This package does not implement and does not claim
compatibility with ERC-8499.

## What it provides

- `Digest(op)` — compute the signing digest for an `Operation`
- `SignOperation(key, op)` — sign; returns `(sig, digest, err)`
- `VerifyOperation(pub, op, sig)` — verify an operation against a public key
- `EstimateCalldataGas(pubLen, sigLen)` — rough calldata gas budget
  (illustrative; a real smart-account verifier would need a
  precompile or an impractical Solidity implementation)

Fuzzers: `FuzzDigest`, `FuzzVerifyOperationUntrusted`,
`FuzzSignVerifyRoundTrip`.

## What this adapter does NOT do

- No native-verification path. Ethereum EOAs use secp256k1/ECDSA, and
  the live PQ EIPs target ML-DSA-44, not ML-DSA-65.
- No on-chain ML-DSA verification today, by precompile or Solidity
  (current gas costs make a hand-written Solidity verifier
  impractical).
- No real EIP-712 `TypedData` encoding. The digest is a prototype
  modeled on EIP-712 for domain-separation shape.
- No ERC-4337 UserOperation construction, no bundler interaction.

## See also

- [`ethereum.go`](ethereum.go) — authoritative package godoc.
- [`../../docs/COMPATIBILITY.md#ethereum-prototype`](../../docs/COMPATIBILITY.md#ethereum-prototype)
  — tested facts, exact digest encoding, hard limits.
- [`../../docs/ROADMAP.md`](../../docs/ROADMAP.md) — why this adapter
  stays illustrative (parameter-set divergence).
