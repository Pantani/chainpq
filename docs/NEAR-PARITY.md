# NEAR mnemonic-level derivation parity

This document pins the ML-DSA-65 key derivation chainpq implements from a BIP-39
mnemonic per NEP-649 — the wallet standard NEAR adopted — and the official
vectors it is tested against. The implementation is `experimental/nearnep649`
(root module, standard-library only).

> **Experimental.** This tracks NEAR's wallet standard **NEP-649** (Final),
> which adopts the SLIP-0010 extension to ML-DSA and **NEP-645**'s on-chain key
> representation (also Final). It is **derivation only** — implementing the
> NEP-649 scheme and checking it against the official vectors — **not on-chain
> activation**, and it implies **no real-funds readiness**. The evidence is
> NEP-649 vector agreement, **not a verified cross-check against a live NEAR
> wallet** (no published wallet mnemonic vector exists yet). The upstream NEP
> being Final does not change chainpq's status: everything here stays
> **EXPERIMENTAL** and under chainpq's hard gate (stable PQHD v1.0 + independent
> audit + dropping EXPERIMENTAL).

## A separate capability from PQHD

This is a **second, independent derivation path** that sits beside PQHD
(`experimental/pqhdv010`) and never alters it. The two schemes differ:

| | PQHD v0.1.0 | NEAR (NEP-649) |
|--|--|--|
| KDF | BIP-32 → BIP-85 → SHAKE256 | SLIP-0010 HMAC-SHA512 |
| Curve/key string | — (BIP-85 app `505153'`) | `"ML-DSA-65 seed"` |
| Default path | `m/83696968'/505153'/<coin>'/<scheme>'/<account>'/<index>'` | `m/44'/397'/<account>'` |
| Output | 32-byte `xi` | 32-byte `xi` |

Because the KDFs differ, **the same BIP-39 mnemonic yields different ML-DSA-65
keys on the two paths.** They coincide only in the final step — each feeds a
32-byte `xi` to ML-DSA.KeyGen (FIPS 204) — so a key from either path
cross-verifies once its `xi` is fixed. `TestDiffersFromPQHD` asserts the
inequality for a random 24-word mnemonic.

## Pinned sources

| Spec | What it fixes | Where |
|------|---------------|-------|
| NEAR **NEP-649** (Wallet Standard; Requires NEP-645) | the mnemonic → ML-DSA-65 derivation (SLIP-0010, key string `"ML-DSA-65 seed"`, path `m/44'/397'/index'`) — **Final** | `near/NEPs` (`nep-0649.md`) |
| SLIP-0010 ML-DSA extension (**open upstream pull request, not a merged SLIP**) | the generic SLIP-0010 rules for ML-DSA (hardened-only, `I_L` → FIPS 204 seed) and the keyGen-ACVP-checked vectors; the text may still change before or instead of merging, so NEP-649 (Final) is the normative source here | `satoshilabs/slips` (pull request, unmerged as of 2026-12-09) |
| `near/near-slip10` | NEAR's own reference tool; `tests/data/slip10_ml_dsa_65_vectors.json` mirrors the NEP-649 vectors | pinned commit in `PROVENANCE.json`; that commit is the head of an open, unmerged upstream pull request and the file is not on the upstream default branch (checked 2026-12-09), so the in-repo copy and its recorded digest are the durable record |
| NEP-645 (on-chain representation) | the `ml-dsa-65:` / `ml-dsa-65-hash:` string forms and the SHA3-256 domain tag | NEAR protocol docs (access keys) |
| ML-DSA primitive | FIPS 204 key generation from the 32-byte seed | Go stdlib `crypto/mldsa`, not hand-rolled |

> **Status caveat.** A competing wallet rule (hashing the ed25519 seed with a
> vendor tag) produces *different* keys; chainpq implements the NEP-649 /
> SLIP-0010 scheme and names it explicitly. No published NEAR-*wallet*
> mnemonic → ML-DSA-65 vector exists yet; the official NEP-649 vectors are
> raw-seed (see below), so the end-to-end mnemonic vector is a chainpq
> regression vector built from independently verifiable parts, not a wallet
> cross-check.

## Procedure (normative)

1. Require a valid BIP-39 mnemonic (12, 15, 18, 21, or 24 words).
2. Derive the 64-byte BIP-39 seed `S` (PBKDF2-HMAC-SHA512, 2048 iterations),
   via chainpq's `mnemonic` package.
3. Master node: `I = HMAC-SHA512(key = "ML-DSA-65 seed", data = S)`; the left
   32 bytes are the key, the right 32 bytes are the chain code.
4. For each level of `m/44'/397'/account'` (hardened; ML-DSA has no unhardened
   derivation): `I = HMAC-SHA512(key = c_par, data = 0x00 || k_par || ser32(i + 2^31))`,
   left half → child key, right half → child chain code. Every 32-byte value is
   a valid ML-DSA seed, so no step can fail or needs a retry.
5. The leaf's 32-byte key is `xi`, passed directly to ML-DSA.KeyGen (FIPS 204)
   through the `signature` backend.

## NEAR key representation (NEP-645)

- **Full public key:** `"ml-dsa-65:"` + base58(public key). The ML-DSA-65 public
  key is **1952 bytes**.
- **On-chain handle (key listings):** `"ml-dsa-65-hash:"` + base58(SHA3-256(
  `"near:ml-dsa-65-pubkey-hash:v1"` || public key)). NEAR stores this 32-byte
  hash on-chain instead of the full key; hashing the key *without* the domain
  tag will not match.

`PublicKeyString` and `AccountKeyHash` render these; base58 is a local,
non-cryptographic encoder (no third-party dependency), SHA3-256 is
`crypto/sha3`.

## Vectors and independent reproduction

`experimental/nearnep649/testdata/nep-649/` holds the vectors and their
`PROVENANCE.json`:

- **`official_mldsa65_vectors.json`** — the official NEP-649 / SLIP-0010
  ML-DSA-65 vectors (2 seeds × 6 hardened paths), taken from `near/near-slip10`
  PR #22, whose fixture header states it mirrors the NEP-649 vectors and whose
  keyGen is checked against the NIST ACVP ML-DSA-keyGen-FIPS204 known-answer
  tests. For every row, `TestOfficialVectors` reproduces the `node_secret`
  (`xi`), the `chain_code`, and the raw 1952-byte public key. These sources
  share no code with chainpq, so a match is **independent** evidence of parity.
- **`account_mldsa65.json`** — the full BIP-39 mnemonic → NEAR account flow for
  the standard `"abandon … about"` mnemonic at `m/44'/397'/0'` (the same
  mnemonic and path NEAR's own tool tests). Its BIP-39 seed is the well-known
  BIP-39 constant; its `xi`, chain code, and both NEAR string forms were
  reproduced by an independent pure-Python SLIP-0010 + base58 + SHA3-256
  reference; the public key's correctness is inherited transitively from the
  official raw-seed vectors (which fix the `xi` → public-key map byte-for-byte).

Fuzzing (`FuzzDeriveSeed`, `FuzzParsePath`) carries a persisted corpus under
`experimental/nearnep649/testdata/fuzz/`.
