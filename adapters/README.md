# chainpq adapters

Each directory below is a **separate Go module** (`adapters/<chain>/go.mod`),
isolated from the core `chainpq` module so a chain's heavy SDK (or an exotic
hash like keccak256 or blake2b) never leaks into callers of the library. A
root `go build ./...` does not walk into them; each adapter is built, tested,
and vulnerability-scanned inside its own directory, and `make gates-all`
sweeps the root plus every adapter in one command.

> **Status: EXPERIMENTAL.** PQHD v0.1.0 is a draft, the implementation is
> unaudited, and keys produced here must not protect real funds. See
> [`../docs/SECURITY.md`](../docs/SECURITY.md) and
> [`../docs/ROADMAP.md`](../docs/ROADMAP.md) for the hard gate.

## At a glance

| Adapter | Kind | Chain's PQ direction | On-chain today |
|---------|------|----------------------|----------------|
| [`cosmos/`](cosmos/README.md)           | **Real signature + key-format bridge** (uses the SDK's own `crypto/keys/mldsa65`) | **ML-DSA-65** (convergent) | **No** — bridge, not activation |
| [`cosmos-next/`](cosmos-next/README.md) | Version-pinned sibling of `cosmos/` for CI matrix across SDK releases | ML-DSA-65 | — |
| [`near/`](near/README.md)               | Verifier-contract **prototype** + `ml_dsa_verify` host-function model (verify-in-Go)    | **ML-DSA-65** mainnet (NEP-645 Final, nearcore v2.13) | Native on mainnet, but **not via this adapter** |
| [`sui/`](sui/README.md)                 | Verifier-module **prototype** (verify-in-Go)      | **ML-DSA-65** mainnet since 2026-12-09 (flag `0x07`, protocol version 145) | Native on mainnet; this adapter emits Sui's native envelope, address, and multisig formats but verifies only in Go |
| [`stellar/`](stellar/README.md)         | Contract-verifier **model** (verify-in-Go) | **ML-DSA-44/65/87** host functions on mainnet (CAP-0087, protocol 30) | Verifiable by a Soroban contract, but **not via this adapter**; accounts stay ed25519 |
| [`aptos/`](aptos/README.md)             | Verifier-module **prototype** (verify-in-Go)      | AIP-137 → **SLH-DSA** (hash-based, not ML-DSA) | No |
| [`solana/`](solana/README.md)           | Verifier-program **prototype** (verify-in-Go)    | Solana recovery keys → **ML-DSA-44** (different param set) | No |
| [`ethereum/`](ethereum/README.md)       | Smart-account **prototype** (verify-in-Go)        | EIP-8051 Draft → **ML-DSA-65/87** (chainpq's ML-DSA-65 matches the param set + encoding; not deployed) | No |
| [`substrate/`](substrate/README.md)     | Signed-extrinsic **prototype** (verify-in-Go)    | Falcon / FN-DSA track (not ML-DSA) | No |
| [`bitcoin/`](bitcoin/README.md)         | **Purely illustrative** — Bitcoin Script has no ML-DSA path | BIP-360 / BIP-361 are Draft; no PQ scheme chosen | No |

For the fully-sourced parity details per adapter (byte sizes, digest
encoding, limits, vulnerability status) see
[`../docs/COMPATIBILITY.md`](../docs/COMPATIBILITY.md).

## Why each adapter is its own module

A single `go.mod` pins exactly one version of every transitive dependency,
and some of those dependencies are large and chain-specific:
`cosmos-sdk`, `cometbft`, keccak256, blake2b, and so on. Keeping them in
sibling modules means importing `github.com/Pantani/chainpq` pulls in
**only** the standard library and a small, reviewed set
(`decred/dcrd/dcrec/secp256k1/v4`, `golang.org/x/crypto`,
`golang.org/x/text`) — the heavy SDKs stay optional per chain. It also
lets `adapters/cosmos` and `adapters/cosmos-next` test the signature /
key / address parity across two independent module graphs. Both currently
pin cosmos-sdk v0.55.2; they can hold different releases when a newer one
ships.

## Shared non-negotiables

- **No secret in any output.** No adapter ever logs, formats, or embeds a
  mnemonic, passphrase, seed, `xi`, or private key in an error or
  `String()`. Test fixtures hold only published upstream test keys (for
  example Sui's own CLI vectors), never a real one. Public keys, signatures, and digests are not secret and
  are safe to publish.
- **No hand-rolled crypto.** Every primitive comes from the Go standard
  library (`crypto/mldsa`, `crypto/sha256`, `crypto/sha3`,
  `golang.org/x/crypto/blake2b` under its reviewed interface) or chainpq's
  own `signature` package — never from a bespoke implementation.
- **Domain-separated operation signatures.** Every prototype `SignOperation` /
  `VerifyOperation` binds a per-adapter FIPS 204 context string
  `OperationContext = "chainpq/<chain>/op/v1"`, so an operation signature from
  one adapter never verifies under the empty context, as a bare digest
  signature, or as another adapter's operation. The chain-faithful paths that
  must reproduce a real on-chain scheme keep the empty context the chain
  requires: `sui` native `SignTransaction`/`VerifyTransaction`, `near`'s
  `SignMessage`/`MLDSAVerify` host-function model, `stellar` (which carries its
  own per-operation context), and the `cosmos` SDK bridge. The `sui` prototype
  additionally prefixes its BLAKE2b preimage with the same tag, so its digest
  can never coincide with a native Sui `TransactionDigest`.
- **One derived key per chain and per purpose.** Derive a distinct key for each
  chain via the SLIP-44 `CoinType` in `derivation.Params`. The raw-message
  signers — `stellar`, NEAR's `ml_dsa_verify` host function, and the `cosmos`
  SDK bridge — sign whatever bytes they are given with no adapter-imposed domain
  separation, so a key used with one of them must not be reused with another
  signer or chain. See [`../docs/SECURITY.md`](../docs/SECURITY.md) ("Threat
  model notes").
- **Verify-in-Go bridges prove nothing on-chain.** Every prototype runs the
  signature check in Go and simulates what an on-chain verifier *would*
  do; none of them submits anything to, or depends on, a live network.
  The `cosmos` adapter is the exception: it exercises the SDK's own
  verifier code end-to-end, but still at the library level — it does not
  broadcast transactions.
- **No aggregation.** ML-DSA (FIPS 204) has no native signature
  aggregation, so every k-of-n multisig is a *collection* of independent
  signatures whose combined size grows linearly with the number of
  signers. Each adapter's multisig helper documents the resulting byte
  budget relative to the chain's native signature.
