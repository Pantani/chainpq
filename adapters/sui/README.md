# chainpq — Sui adapter

**Status: verifier module (verify-in-Go), with native-format mode.**

Signs and verifies ML-DSA-65 (FIPS 204) signatures in Sui's **real
native byte formats** (`native.go`, `native_multisig.go`), pinned to
MystenLabs/sui `mainnet-v1.85.3` (protocol 145). Verification runs
**entirely in Go**; nothing is submitted to, or depends on, a live Sui
network. An older illustrative prototype (`sui.go` `Operation` API)
is kept alongside for its domain-separation and size demonstrations.

This module has **no Sui SDK dependency** — it uses only the Go
standard library, `golang.org/x/crypto/blake2b`, and chainpq's
`signature` package.

## PQ convergence

| Chain scheme | chainpq scheme | Status |
|--------------|----------------|--------|
| **ML-DSA-65** native signature scheme (flag `0x07`) | **ML-DSA-65** | **Convergent — live on mainnet since 2026-12-09 (protocol version 145)** |

Sui accepts native ML-DSA-65 accounts (signature flag `0x07`) on
devnet, testnet, and — since 2026-12-09, protocol version 145 —
**mainnet**, standalone and as a member of Sui's upgraded multisig
format. That is the FIPS 204 parameter set chainpq emits.

**This adapter reproduces Sui's native byte formats but does NOT run
Sui's native verification.** It performs its own Go-side `crypto/mldsa`
check. The native digest is computed over the **caller-supplied,
already-BCS-serialized `TransactionData`** (chainpq does not implement a
BCS `TransactionData` encoder); a real interaction still needs a Sui
client to submit the native artifacts to the protocol's own verifier.

## What it provides

### Native format (`native.go`, `native_multisig.go`) — preferred

**Single-key.** `TransactionDigest` (= `Blake2b-256(intent ||
txDataBCS)`), `SignTransaction` / `VerifyTransaction` (envelope
`0x07 || sig || pub`, 5262 bytes), `SerializeSignature` /
`ParseSignature`, `Address` / `AddressHex` (`Blake2b-256(0x07 || pub)`).

**Upgraded multisig** (flag `0x03`, per-member `u8` weights, `u16`
threshold, ≤10 members). `MultisigMember`, `NewMultisigPublicKey`, and on
the key: `Bytes` (BCS `MultiSigPublicKey`), `Address` / `AddressHex`,
`AssembleSignature` (`0x03 || BCS(MultiSig)`), `VerifyTransaction`; plus
`SignTransactionMember`. Signing is hedged (never deterministic), as Sui
requires.

### Illustrative prototype (`sui.go`, `multisig.go`)

`Digest`, `SignOperation`, `VerifyOperation`, `EstimateTxnBytes`,
`FitsInMaxTxnSize`; and over the chain-agnostic `chainpq/multisig`
primitive: `NewMultisig`, `SignOperationMember`, `AssembleMultisig`,
`VerifyOperationMultisig`, `VerifyOperationMultisigParts`,
`MultisigAddress`, `EstimateMultisigTxnBytes`, `MultisigFitsInMaxTxnSize`.
These hash a fixed stand-in payload and a chainpq-domain multisig
identifier — **not** Sui's real formats; use the native API instead.

## What this adapter does NOT do

- No native-verification path. It verifies in Go, not on Sui. (Sui's own
  verifier, in the CLI 1.86.0, accepted chainpq signatures offline; see
  [`cli_acceptance_test.go`](cli_acceptance_test.go). Nothing was submitted to
  a network.)
- No BCS `TransactionData` encoder — the caller supplies those bytes.
- No Sui mnemonic derivation (that is `experimental/suiv1853`), so the
  same mnemonic yields different keys in chainpq and in a Sui wallet.
- No aggregation — every k-of-n multisig is k × 3309-byte signatures.

## See also

- [`native.go`](native.go), [`native_multisig.go`](native_multisig.go),
  [`sui.go`](sui.go), [`multisig.go`](multisig.go) — authoritative
  package godoc. Byte formats are pinned in
  [`testdata/sui-mainnet-v1.85.3/PROVENANCE.json`](testdata/sui-mainnet-v1.85.3/PROVENANCE.json).
- [`../../docs/COMPATIBILITY.md#sui`](../../docs/COMPATIBILITY.md#sui)
  — tested facts, native-format details, size budget, vulnerabilities.
- [`../../docs/ROADMAP.md`](../../docs/ROADMAP.md) — Sui is one of
  three convergent targets (Cosmos / NEAR / Sui).
