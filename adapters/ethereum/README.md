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
| **ML-DSA-65/87** (EIP-8051 Draft, precompiles `0x25`/`0x26`) | ML-DSA-65 | **Only the ML-DSA-65 set matches.** chainpq's ML-DSA-65 key/encoding aligns with EIP-8051's ML-DSA-65 precompile; this adapter emits and accepts **ML-DSA-65 only** (it rejects ML-DSA-87). EIP-8051 is still Draft, and on-chain use needs more than activation — see below. |

Ethereum's leading post-quantum precompile proposal, **EIP-8051**, targets
**ML-DSA-65 and ML-DSA-87** (precompiles `0x25`/`0x26`) in the compressed
FIPS 204 `pkEncode` — the same encoding chainpq already emits — and explicitly
**excludes ML-DSA-44**. (The broader **EIP-8355** Draft covers all three
parameter sets at `0x12`/`0x13`/`0x14`; **EIP-8052** is a *different* scheme,
Falcon-512.) chainpq's ML-DSA-65 key format already matches EIP-8051's
**ML-DSA-65** precompile encoding — and this adapter handles ML-DSA-65 only; it
rejects ML-DSA-87. Matching the key format is **not** enough for on-chain use:
EIP-8051 is still **Draft and unshipped**; there is **no deployed smart-contract
verifier**; this adapter's **digest encoding is a prototype** that no wallet or
contract implements; and although EIP-8051's message framing is now specified
(it `Requires: EIP-7932`: a non-32-byte message is keccak256-hashed to the
32-byte field, then verified with an empty context — see
`docs/COMPATIBILITY.md`), this adapter's prototype digest does **not** yet
implement that framing. This adapter is a **smart-account prototype** showing the
shape of an ERC-4337-style verifier contract — not a mainnet-compatible EOA key.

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

- No native-verification path. Ethereum EOAs use secp256k1/ECDSA, and the
  ML-DSA precompile EIPs (EIP-8051 for ML-DSA-65/87, EIP-8355 for all three
  parameter sets) are still Draft — nothing is deployed on-chain.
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
