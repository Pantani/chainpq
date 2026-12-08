# chainpq — Substrate / Polkadot adapter

**Status: signed-extrinsic prototype (verify-in-Go).**

Signs and verifies ML-DSA-65 (FIPS 204) signatures over a
Substrate/Polkadot-style signed-extrinsic payload. Verification runs
**entirely in Go**; nothing is submitted to, or depends on, a live
Polkadot or Kusama network.

This module deliberately isolates its blake2b dependency — blake2-256 is
Substrate's native hash — so it never enters the core chainpq module,
exactly as the Ethereum adapter isolates keccak256.

## PQ convergence

| Chain scheme | chainpq scheme | Status |
|--------------|----------------|--------|
| **Falcon / FN-DSA** track | ML-DSA-65 | **Divergent** — Substrate is tracking Falcon, not ML-DSA |

Substrate's post-quantum research emphasis has been on the FN-DSA
(Falcon) family, not ML-DSA. chainpq does not implement FN-DSA — the
Go standard library has no Falcon backend today. This adapter remains
**illustrative** even if a PQ `MultiSignature` variant eventually
lands upstream.

## What it provides

- `Digest(op)` — compute the signing digest for an `Operation`
- `SignOperation(key, op)` — sign; returns `(sig, digest, err)`
- `VerifyOperation(pub, op, sig)` — verify an operation against a public key
- `EstimateExtrinsicBytes(pubLen, sigLen)` — size budget relative to
  Substrate's native 64-byte sr25519/ed25519 signature

## What this adapter does NOT do

- No `MultiSignature` variant. Substrate's runtime currently defines
  exactly three: `sr25519`, `ed25519`, `ecdsa`. Adding ML-DSA would
  require a runtime upgrade (new variant or a custom
  `SignedExtension`); this package does not perform one.
- No native-verification path. Verifying an ML-DSA-65 signature
  on-chain would need a runtime upgrade adding a
  pallet/host-function, or a smart contract (`pallet-contracts` / ink!,
  or the Frontier EVM).
- No real extrinsic. The prototype digest carries a fixed-size
  `CallHash` instead of the full SCALE-encoded call, so it is not
  re-decodable by any node and no node or wallet produces it.
- No multisig helper — the chain-agnostic `chainpq/multisig` primitive
  is available but no Substrate-specific identifier is defined here.

## See also

- [`substrate.go`](substrate.go) — authoritative package godoc.
- [`../../docs/COMPATIBILITY.md#substrate--polkadot-prototype`](../../docs/COMPATIBILITY.md#substrate--polkadot-prototype)
  — tested facts, exact digest encoding, hard limits.
- [`../../docs/ROADMAP.md`](../../docs/ROADMAP.md) — why this adapter
  stays illustrative (chain scheme divergence).
