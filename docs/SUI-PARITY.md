# Sui mnemonic-level derivation parity

This document pins the ML-DSA-65 key derivation chainpq implements from a BIP-39
mnemonic for **Sui**, and the upstream vectors it is tested against. The
implementation is `experimental/suiv1853` (root module), which shares its
SLIP-0010 walk with `experimental/nearnep649` through `internal/slip10mldsa`.

> **Experimental.** Sui enabled native ML-DSA-65 verification in its
> `mainnet-v1.85.x` line, but this package is **derivation and address
> computation only** — **not** a transaction builder, **not** on-chain
> activation tracking, and it implies **no real-funds readiness**. The evidence
> is **upstream vector agreement**, not a verified cross-check against a live
> Sui wallet or RPC. Everything here stays **EXPERIMENTAL** and under chainpq's
> hard gate (stable PQHD v1.0 + independent audit + dropping EXPERIMENTAL).

## Why the pinned revision is in the name

Sui's ML-DSA-65 derivation follows the SLIP-0010 ML-DSA extension, which is an
**unmerged draft** (`satoshilabs/slips` PR #1968). Rather than name the package
after an unstable SLIP number, it carries the pinned upstream revision:
`experimental/suiv1853` = MystenLabs/sui release **`mainnet-v1.85.3`** and the
MystenLabs/fastcrypto revision that release pins. Keys are **not guaranteed
stable** if a later Sui release changes the scheme — the same caveat the PQHD
pin carries.

## A separate capability from PQHD and NEAR

This is an **independent derivation path** that sits beside PQHD
(`experimental/pqhdv010`) and NEAR (`experimental/nearnep649`) and never alters
either. All three end by feeding a 32-byte `xi` to ML-DSA.KeyGen (FIPS 204), so
a key cross-verifies once its `xi` is fixed, but the derivations differ:

| | PQHD v0.1.0 | NEAR (NEP-649) | Sui (`mainnet-v1.85.3`) |
|--|--|--|--|
| KDF | BIP-32 → BIP-85 → SHAKE256 | SLIP-0010 HMAC-SHA512 | SLIP-0010 HMAC-SHA512 |
| HMAC key string | — (BIP-85 app) | `"ML-DSA-65 seed"` | `"ML-DSA-65 seed"` |
| Default path | `m/83696968'/505153'/…` | `m/44'/397'/<account>'` | `m/94'/784'/<account>'/<change>'/<index>'` |
| Address / handle | — | `ml-dsa-65:` / `ml-dsa-65-hash:` | `Blake2b-256(0x07 ‖ pubkey)` |

NEAR and Sui share the SLIP-0010 walk and the `"ML-DSA-65 seed"` master key, so
they agree on the `xi` for an identical path; they differ in which path they
build (purpose `44'`/coin `397'` vs purpose `94'`/coin `784'`) and in how the
public key becomes an on-chain identifier.

## Pinned sources

| Spec | What it fixes | Where |
|------|---------------|-------|
| MystenLabs/sui `mainnet-v1.85.3` | purpose `94'`, coin `784'`, five hardened levels, default `m/94'/784'/0'/0'/0'`, empty-passphrase mnemonic, scheme flag `0x07`, address `Blake2b-256(flag ‖ pubkey)`, `suiprivkey` = `flag ‖ seed` | commit `f396059cfb6f6515a7c11bba22166d1fe233f28b` (`crates/sui-keys`, `crates/sui-types`) |
| MystenLabs/fastcrypto (pinned by that Sui release) | the hardened-only HMAC-SHA512 walk, the `"ML-DSA-65 seed"` master key, and that the node secret is the FIPS 204 keygen seed | commit `a58b2984d6ac827b40c48fc0f2478a46569b5b17` (`fastcrypto/src/slip10.rs`, `fastcrypto-pq`) |
| SLIP-0010 ML-DSA extension | the generic SLIP-0010 rules for ML-DSA (hardened-only, `I_L` → FIPS 204 seed) | `satoshilabs/slips` PR #1968 (**unmerged draft**) |
| ML-DSA primitive | FIPS 204 key generation from the 32-byte seed | Go stdlib `crypto/mldsa`, not hand-rolled |

Full file paths, line ranges, and per-file SHA-256 digests are recorded in
`experimental/suiv1853/testdata/sui-mainnet-v1.85.3/PROVENANCE.json` and
`internal/slip10mldsa/testdata/PROVENANCE.json`.

## Procedure (normative)

1. Require a valid BIP-39 mnemonic (12, 15, 18, 21, or 24 words).
2. Derive the 64-byte BIP-39 seed `S` (PBKDF2-HMAC-SHA512, 2048 iterations) via
   chainpq's `mnemonic` package. The Sui CLI always uses an **empty passphrase**.
3. Validate the path: exactly five levels, purpose `94'`, coin type `784'`, all
   hardened (`ValidatePath`, mirroring Sui's own check).
4. Master node: `I = HMAC-SHA512(key = "ML-DSA-65 seed", data = S)`; left 32
   bytes are the node key, right 32 bytes the chain code
   (`internal/slip10mldsa`).
5. Walk each hardened level of `m/94'/784'/account'/change'/index'`.
6. The leaf's 32-byte key is `xi`, fed directly to ML-DSA.KeyGen (FIPS 204).
7. Address: `Blake2b-256(0x07 ‖ pubkey)`, rendered as `0x`-prefixed lowercase
   hex by `AddressHex`.

## No private-key serialization

chainpq never serializes secret key material, so this package has **no**
`suiprivkey` bech32 encoder — that string embeds the 32-byte seed. The vector
test decodes the upstream `suiprivkey` itself and compares its payload to the
derived `xi`, rather than chainpq producing one.

## Vectors reproduced

- **Sui CLI keystore vectors** (`experimental/suiv1853/testdata/sui-mainnet-v1.85.3/vectors.json`):
  three mnemonic → `suiprivkey` → address rows from Sui's own
  `crates/sui-keys/tests/tests.rs`, plus that test's default-path, sibling-account,
  and rejected-path checks. For each row chainpq reproduces the 32-byte seed
  inside the `suiprivkey` and the address.
- **SLIP-0010 shared-core vectors** (`internal/slip10mldsa/testdata/slip10_mldsa65_vectors.json`):
  the 12 fastcrypto `slip10_slips1968_vectors` rows — chain code and the
  SHA-256 of the 1952-byte public key for each seed/path.

The upstream stacks share no code with chainpq's `crypto/mldsa`-based
`signature` package, so a match is independent evidence of parity.

## Not verified

- No cross-check against a live Sui wallet or RPC.
- No upstream vector uses a non-empty BIP-39 passphrase.
- The SLIP-0010 ML-DSA extension is an unmerged draft; a later revision could
  change the keys.
