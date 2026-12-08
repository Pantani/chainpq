# chainpq — Bitcoin adapter

**Status: purely illustrative.**

Signs and verifies ML-DSA-65 (FIPS 204) signatures over a
domain-separated digest modeled on a Bitcoin spend authorization.
Verification runs **entirely in Go**. **Nothing this adapter produces
is spendable on mainnet, testnet, signet, or any other Bitcoin
network.** There is no address, no `scriptPubKey`, and no wallet that
accepts it.

This module uses only the Go standard library (`crypto/sha256`) and
chainpq's `signature` package. It pulls in **no Bitcoin library** and
adds no third-party dependency.

## PQ convergence

| Chain scheme | chainpq scheme | Status |
|--------------|----------------|--------|
| **None chosen** (BIP-360 is Draft; BIP-361 proposes a migration timeline) | ML-DSA-65 | **No convergence** — Bitcoin Script has no ML-DSA path |

Bitcoin Script's verification opcodes are secp256k1-only: ECDSA
(`OP_CHECKSIG`) and, since Taproot, BIP-340 Schnorr. There is **no**
opcode, precompile, or soft-fork feature that can verify an ML-DSA
signature. On-chain ML-DSA verification would require a new
`OP_CHECKMLDSA`-style opcode introduced by a soft fork, or a covenant
construction that does not exist on any Bitcoin network.

BIP-360 (the current PQ security-proposal draft) explicitly does not
introduce a post-quantum signature scheme by itself; the companion
BIP-361 outlines a migration timeline. Neither is activated and neither
pins a specific scheme yet.

## What it provides

- `Digest(op)` — compute the signing digest for an `Operation`
- `SignOperation(key, op)` — sign; returns `(sig, digest, err)`
- `VerifyOperation(pub, op, sig)` — verify an operation against a public key
- `EstimateWitnessBytes(pubLen, sigLen)` — size comparison vs
  Schnorr/ECDSA witness

Fuzzers: `FuzzDigest`, `FuzzVerifyOperationUntrusted`,
`FuzzSignVerifyRoundTrip`.

## What this adapter does NOT do

- No address derivation. There is no PQ address format on Bitcoin.
- No `scriptPubKey`, no witness, no spend. Nothing produced here is
  accepted by any Bitcoin network.
- No soft-fork claim. This package introduces no opcode and no
  covenant.

## See also

- [`bitcoin.go`](bitcoin.go) — authoritative package godoc.
- [`../../docs/COMPATIBILITY.md#bitcoin-prototype`](../../docs/COMPATIBILITY.md#bitcoin-prototype)
  — tested facts, exact digest encoding, hard limits, BIP-360/361
  references.
- [`../../docs/ROADMAP.md`](../../docs/ROADMAP.md) — why this adapter
  stays illustrative.
