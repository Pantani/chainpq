# chainpq — Solana adapter

**Status: verifier-program prototype (verify-in-Go).**

Signs and verifies ML-DSA-65 (FIPS 204) signatures over a SHA-256,
domain-separated digest modeled on what an on-chain Solana verifier
program would check. Verification runs **entirely in Go**; nothing is
submitted to, or depends on, a live Solana cluster.

This module has **no Solana SDK dependency** — it uses only the Go
standard library and chainpq's `signature` package.

## PQ convergence

| Chain scheme | chainpq scheme | Status |
|--------------|----------------|--------|
| **ML-DSA-44** (proposed recovery keys) | ML-DSA-65 | **Divergent** — different FIPS 204 parameter set |

Solana's post-quantum recovery-key proposals target **ML-DSA-44**
(security category 2), not ML-DSA-65. chainpq emits ML-DSA-65, so even
a future on-chain ML-DSA verifier program would not accept a chainpq
key without a parameter-set change. This adapter is **illustrative**:
nothing it produces is spendable on any Solana cluster.

## What it provides

**Single-key.** `Digest`, `SignOperation`, `VerifyOperation`,
`EstimateInstructionBytes`, `FitsInSingleTransaction`.

**Threshold multisig** (`multisig.go`). `NewMultisig`,
`SignOperationMember`, `AssembleMultisig`, `VerifyOperationMultisig`,
`VerifyOperationMultisigParts`, `MultisigAuthority`,
`EstimateMultisigInstructionBytes`,
`MultisigFitsInSingleTransaction`, `MinTransactionsForMultisig`.

**Note the packet budget.** Solana's hard transaction limit is
~1232 bytes. Even a 1-of-1 ML-DSA-65 multisig is 1952 + 3309 = 5261
bytes — roughly 4× a single transaction. A real design would stage
the artifacts into on-chain buffer accounts across several
transactions; `MinTransactionsForMultisig` reports how many packets
that staging would take.

## What this adapter does NOT do

- No native-verification path. Solana has no ML-DSA syscall,
  precompile, or sysvar.
- No on-chain spending. Nothing it produces is accepted anywhere.
- No real Solana `MessageV0` or `SignedTransaction` encoding.
- The digest is **not** Solana's off-chain message signing format
  (`"\xffsolana offchain"` + version byte) either — it is a prototype
  modeled on what an on-chain program would commit to.

## See also

- [`solana.go`](solana.go), [`multisig.go`](multisig.go) —
  authoritative package godoc.
- [`../../docs/COMPATIBILITY.md#solana-prototype`](../../docs/COMPATIBILITY.md#solana-prototype)
  — tested facts, size budget, vulnerabilities.
- [`../../docs/ROADMAP.md`](../../docs/ROADMAP.md) — why this adapter
  stays illustrative (parameter-set divergence).
