# chainpq — Sui adapter

**Status: verifier-module prototype (verify-in-Go).**

Signs and verifies ML-DSA-65 (FIPS 204) signatures over a SHA-256,
domain-separated digest modeled on what a Sui Move verifier module
would check. Verification runs **entirely in Go**; nothing is submitted
to, or depends on, a live Sui network.

This module has **no Sui SDK dependency** — it uses only the Go
standard library and chainpq's `signature` package.

## PQ convergence

| Chain scheme | chainpq scheme | Status |
|--------------|----------------|--------|
| **ML-DSA-65** native signature scheme (flag `0x07`) | **ML-DSA-65** | **Convergent — devnet/testnet; mainnet Q1 2027** |

Sui accepts native ML-DSA-65 accounts on **devnet and testnet**
(signature flag `0x07`); **mainnet activation is targeted Q1 2027**.
A chainpq ML-DSA-65 key is or will be natively verifiable on each of
those networks.

**But this adapter does NOT use Sui's native verification.** It
performs its own Go-side `crypto/mldsa` check against a prototype
Move-module digest, not the real Sui transaction `TransactionData`
intent-signing blob. A real Sui interaction with chainpq keys would need
integration with a Sui client against the protocol's native verifier,
which this adapter does not provide.

## What it provides

**Single-key.** `Digest`, `SignOperation`, `VerifyOperation`,
`EstimateTxnBytes`, `FitsInMaxTxnSize`.

**Threshold multisig** (`multisig.go`, over the chain-agnostic
`chainpq/multisig` primitive). `NewMultisig`, `SignOperationMember`,
`AssembleMultisig`, `VerifyOperationMultisig`,
`VerifyOperationMultisigParts`, `MultisigAddress`,
`EstimateMultisigTxnBytes`, `MultisigFitsInMaxTxnSize`.

`MultisigAddress` derives a 32-byte prototype identifier with SHA-256
under a chainpq-specific domain prefix — deliberately **not** Sui's
real multisig authentication-key scheme, so it can never be mistaken
for an address a Sui wallet would produce.

## What this adapter does NOT do

- No native-verification path. It verifies in Go, not on Sui.
- No real Sui `TransactionData` or `IntentMessage` encoding.
- No real Sui multisig flag or account derivation.
- No aggregation — every k-of-n multisig is k × 3309-byte signatures.

## See also

- [`sui.go`](sui.go), [`multisig.go`](multisig.go) — authoritative
  package godoc.
- [`../../docs/COMPATIBILITY.md#sui-prototype`](../../docs/COMPATIBILITY.md#sui-prototype)
  — tested facts, size budget, vulnerabilities.
- [`../../docs/ROADMAP.md`](../../docs/ROADMAP.md) — Sui is one of
  three convergent targets (Cosmos / NEAR / Sui).
