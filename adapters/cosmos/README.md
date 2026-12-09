# chainpq — Cosmos adapter

**Status: real signature + key-format bridge.** This adapter uses the Cosmos
SDK's **own** `crypto/keys/mldsa65` and `crypto/keys/multisig` types, so a
chainpq ML-DSA-65 key or signature can be verified by the SDK and vice
versa.

It is pinned to [`cosmos-sdk v0.55.2`][sdk] — the latest release that exposes
`crypto/keys/mldsa65`. A sibling module, [`adapters/cosmos-next`](../cosmos-next/README.md),
holds a *second* independently-pinned copy so the API / release matrix can
be exercised across two module graphs; when a newer SDK release lands,
`adapters/cosmos` moves first and `cosmos-next` holds the previous release
to rebuild the matrix.

[sdk]: https://github.com/cosmos/cosmos-sdk/releases/tag/v0.55.2

## PQ convergence

| Chain scheme | chainpq scheme | Status |
|--------------|----------------|--------|
| **ML-DSA-65** (`crypto/keys/mldsa65`) | **ML-DSA-65** | **Convergent** — same FIPS 204 parameter set |

Signature and key byte formats are byte-identical across the boundary: a
1952-byte public key and a 3309-byte signature, both in the FIPS 204 packed
encoding.

**Caveat — derivation is NOT bridged.** chainpq derives the 32-byte `xi`
seed via PQHD v0.1.0 (BIP-85 over hardened BIP-32); Cosmos SDK v0.55 by
default derives ML-DSA account keys along the shared secp256k1 BIP-32
path. The same mnemonic therefore yields **different** keys in chainpq vs
the SDK default. This adapter does not claim mnemonic-level
interoperability.

## What it provides

**Keys and signatures.**
- `ToCosmosPubKey` / `FromCosmosPubKey` — convert `[]byte` ↔ `*mldsa65.PubKey`
- `PubKeyFromKey` — convert a chainpq `*signature.MLDSA65Key` → `*mldsa65.PubKey`
- `SignFromSeed(xi, msg)` — sign with a chainpq seed, get a signature the SDK verifies
- `VerifyWithCosmos(pub, msg, sig)` — verify through the SDK's own code path;
  error-only (`nil` = valid, `ErrVerification` = rejected), matching chainpq's
  core `signature.Verify` convention

**Addresses.**
- `AccountAddress(pub)` — `SHA256(pub)[:20]` via `mldsa65.PubKey.Address()`
  (the SDK's ed25519-style scheme, NOT ADR-028 double-hash)
- `Bech32Address(pub, hrp)` — Bech32 wrap for any HRP

**Native threshold multisig** (`multisig.go`).
Pure wiring over `cosmos.crypto.multisig.LegacyAminoPubKey`, which v0.55.2
already registers for `*mldsa65.PubKey` in its codecs and the ante-handler
gas consumer:
- `NewMultisigPubKey(threshold, memberPubs)` — build the `LegacyAminoPubKey`
- `AssembleMultisig` / `VerifyMultisig` / `VerifyMultisigParts`
- `MultisigAccountAddress(mpk)` — `SHA256(amino-bytes)[:20]`
- `MultisigBech32Address(mpk, hrp)` — Bech32 wrap for any HRP

## What this adapter does NOT do

- No on-chain activation. It is a library bridge, not a transaction
  broadcaster. The SDK's own tests exercise consensus; chainpq does not.
- No mnemonic-level parity (see caveat above).
- No ADR-028 address derivation (uses the ed25519-style legacy scheme the
  SDK itself wires for ML-DSA keys).

## See also

- [`cosmos.go`](cosmos.go), [`multisig.go`](multisig.go) — authoritative
  package godoc.
- [`../../docs/COMPATIBILITY.md#cosmos-sdk-v055`](../../docs/COMPATIBILITY.md#cosmos-sdk-v055)
  — tested facts (exact SDK pin, mldsa65 versions, independent
  `circl` vs stdlib cross-check).
- [`../../docs/ROADMAP.md`](../../docs/ROADMAP.md) — where Cosmos sits in
  the PQ-convergence picture.
- [`../cosmos-next/README.md`](../cosmos-next/README.md) — the paired
  module that holds a different SDK pin.
