# chainpq — Sui adapter

**Status: verifier-module prototype (verify-in-Go).**

Signs and verifies ML-DSA-65 (FIPS 204) signatures over a BLAKE2b-256,
intent-prefixed digest modeled on what a Sui Move verifier module
would check. Verification runs **entirely in Go**; nothing is submitted
to, or depends on, a live Sui network.

This module has **no Sui SDK dependency** — it uses only the Go
standard library and chainpq's `signature` package.

## PQ convergence

| Chain scheme | chainpq scheme | Status |
|--------------|----------------|--------|
| **ML-DSA-65** native signature scheme (flag `0x07`) | **ML-DSA-65** | **Convergent — live on mainnet since 2026-12-09 (protocol version 145)** |

Sui accepts native ML-DSA-65 accounts (signature flag `0x07`) on
devnet, testnet, and — since 2026-12-09, protocol version 145 —
**mainnet**, standalone and as a member of Sui's upgraded multisig
format. That is the FIPS 204 parameter set chainpq emits.

**But this adapter does NOT use Sui's native verification.** It
performs its own Go-side `crypto/mldsa` check against a prototype
Move-module digest, not the real Sui transaction `TransactionData`
intent-signing blob. It does not produce Sui's native signature
envelope or a Sui address, and chainpq does not implement Sui's
mnemonic derivation, so the same mnemonic yields different keys in
chainpq and in a Sui wallet. A real Sui interaction with chainpq keys would need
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

`MultisigAddress` derives a 32-byte prototype identifier with
BLAKE2b-256 under a chainpq-specific domain prefix — deliberately **not** Sui's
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
