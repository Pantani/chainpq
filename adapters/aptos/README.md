# chainpq — Aptos adapter

**Status: verifier-module prototype (verify-in-Go).**

Signs and verifies ML-DSA-65 (FIPS 204) signatures over a SHA3-256,
domain-separated digest modeled on what an Aptos Move verifier module
would check. Verification runs **entirely in Go**; nothing is submitted
to, or depends on, a live Aptos network.

This module has **no Aptos SDK dependency** — it uses only the Go
standard library (`crypto/sha3`) and chainpq's `signature` package.

## PQ convergence

| Chain scheme | chainpq scheme | Status |
|--------------|----------------|--------|
| **SLH-DSA** (AIP-137, hash-based) | ML-DSA-65 | **Divergent** — Aptos targets hash-based signatures, not ML-DSA |

Aptos's post-quantum roadmap (AIP-137) commits to **SLH-DSA**
(hash-based, formerly SPHINCS+), not ML-DSA. chainpq does not
implement SLH-DSA — the Go standard library has no SLH-DSA backend
today. This adapter remains **illustrative**: a Move module that
verified an ML-DSA-65 signature would still not match the parameter
set Aptos is adopting natively.

## What it provides

**Single-key.** `Digest`, `SignOperation`, `VerifyOperation`,
`EstimateTxnBytes`, `FitsInMaxTxnSize`.

**Threshold multisig** (`multisig.go`, over the chain-agnostic
`chainpq/multisig` primitive). `NewMultisig`, `SignOperationMember`,
`AssembleMultisig`, `VerifyOperationMultisig`,
`VerifyOperationMultisigParts`, `MultisigAddress`,
`EstimateMultisigTxnBytes`, `MultisigFitsInMaxTxnSize`.

`MultisigAddress` derives a 32-byte prototype identifier with SHA3-256
(Aptos's native hash family) under a chainpq-specific domain prefix —
deliberately **not** Aptos's real multi-ed25519 / multisig
authentication-key scheme.

## What this adapter does NOT do

- No native-verification path, now or on the planned PQ roadmap (Aptos
  is going SLH-DSA, not ML-DSA).
- No on-chain verification today. The `aptos_std` modules expose
  BLS12-381 and ed25519/secp256k1 primitives, but no ML-DSA
  (Dilithium) verification.
- No real Aptos `RawTransaction` encoding. The digest is a prototype
  modeled on a Move module's signing input.
- No real Aptos multi-ed25519 or multisig auth-key.

## See also

- [`aptos.go`](aptos.go), [`multisig.go`](multisig.go) — authoritative
  package godoc.
- [`../../docs/COMPATIBILITY.md#aptos-prototype`](../../docs/COMPATIBILITY.md#aptos-prototype)
  — tested facts, size budget, vulnerabilities.
- [`../../docs/ROADMAP.md`](../../docs/ROADMAP.md) — why this adapter
  stays illustrative (chain scheme divergence).
