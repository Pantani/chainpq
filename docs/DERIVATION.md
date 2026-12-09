# Derivation

This document pins the exact specifications and derivation procedure chainpq
reproduces. It is the ground truth the implementer and test-engineer build
against. **Pinned, not paraphrased** — if a source moves, update this file and
the vectors together, never the code alone.

> **Experimental.** PQHD is a **draft, v0.1.0**. Keys derived under a draft must
> not protect real assets before the spec stabilizes and the implementation is
> independently audited.

## Pinned sources

| Spec | Pin | Where |
|------|-----|-------|
| PQHD v0.1.0 draft + vectors | repo `github.com/pqdh/pqhd`, commit **`c98c9389875e280a6726edb57a62b8b58859bd18`** (no release tags exist; commit hash is the only pin) | `spec/README.md`, `registry/registry.json`, `test-vectors/201.json` |
| PQHD registry version | **`0.1.0`** (`registry.json: version`), app `505153'` | live registry <https://pqhd.projecteleven.com/> confirms the same |
| BIP-39 spec | <https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki> | — |
| BIP-39 English wordlist | SHA-256 **`2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`** | bitcoin/bips `bip-0039/english.txt`; PQHD pins the identical hash |
| BIP-39 test vectors | canonical Trezor `vectors.json`, commit **`b57a5ad77a981e743f4167ab2f7927a55c1e82a8`** | `testdata/bip39/` |
| ML-DSA primitive | Go stdlib `crypto/mldsa` (Go 1.27+), FIPS 204 | not hand-rolled |

Vectors and provenance (source URLs, commits, SHA-256) live in
`testdata/bip39/PROVENANCE.json` and `testdata/pqhd-v0.1.0/PROVENANCE.json`.

### Independent reproduction of the pinned vectors

As of 2026-12-04, a **from-spec, independent implementation** of PQHD v0.1.0
has reported reproducing all 162 cases across the 18 vector files at the same
pinned commit `c98c938` byte-exact (see PQHD issue #7 at
<https://github.com/pqdh/pqhd/issues/7>). This is external evidence that the
pinned vectors are faithfully derivable from the spec by a second code path;
it is **not** a substitute for the independent third-party security audit the
hard gate still requires before any real-funds use (see
[`SECURITY.md`](SECURITY.md)).

## Scheme index — ML-DSA-65 is `201`, status `active`

Confirmed in three places at the pinned snapshot:

- `registry/registry.json` @ `c98c938`: `{ "index": 201, "name": "ML-DSA-65",
  "status": "active", "output_bytes": 32, "inputs": [{ "name": "xi", "bytes": 32 }],
  "oid": "2.16.840.1.101.3.4.3.18", "security_category": 3 }`
- `registry/README.md` @ `c98c938`: row `201 | ML-DSA-65 | ... | active | 32 | xi (32)`
- Live registry <https://pqhd.projecteleven.com/>: row `201 ML-DSA-65 ML-DSA Signature 3 active`

The MVP uses scheme index `201` **because it is active** in the adopted
snapshot. If a future snapshot changes the index, status, or the layout below,
STOP and re-pin before touching the KDF — do not invent an index.

## Path template

```text
m / 83696968' / 505153' / coin_type' / 201' / account' / index'
```

| Level | Value | Meaning |
|-------|-------|---------|
| Purpose | `83696968'` | BIP-85 |
| Application | `505153'` | pqhd — ASCII `PQS` as hex bytes |
| Chain | `coin_type'` | SLIP-44 coin type |
| Scheme | `201'` | ML-DSA-65 |
| Account | `account'` | BIP-44 account |
| Key | `index'` | key index |

The application number `505153'` is **self-assigned by the PQHD draft**. It is
not one of the applications BIP-85 itself lists (checked 2026-12-09 against
BIP-85 version 2.1.1, whose text mentions neither the number nor PQHD), so
nothing outside the draft reserves it, and avoiding a collision with another
BIP-85 application is the draft's to manage. chainpq uses the number because
the pinned draft does; that is not a claim of registration.

Every level is hardened. `coin_type`, `scheme`, `account`, `index` MUST each be
in `[0, 2^31)`. If BIP-32 reports an invalid master/child key (`parse256(IL) >= n`
or a zero key), derivation MUST fail — MUST NOT skip to the next index.

## Procedure (normative, per the draft)

1. **Validate** the mnemonic against the BIP-39 English wordlist, including
   checksum; reject anything that is not exactly 24 words.
2. **Seed** (64 bytes): PBKDF2-HMAC-SHA512, 2048 iterations, password =
   canonical mnemonic sentence, salt = `"mnemonic" || NFKD(passphrase)`.
   Canonical sentence = NFKD-normalize input, split on whitespace, join with a
   single U+0020. Passphrase whitespace is significant (only NFKD-normalized).
3. **BIP-32 path**: derive the secp256k1 master key from `seed`, then the
   hardened path above. `k` = resulting 32-byte private key, big-endian. The
   path is hardened at every level, so CKDpriv is HMAC-SHA512 plus one scalar
   addition mod the group order — no curve point math. chainpq implements it
   over the standard library and delegates the scalar arithmetic to the reviewed
   `decred/dcrd/dcrec/secp256k1/v4` — never hand-rolled curve/field math.
4. **BIP-85 entropy** (64 bytes): `entropy = HMAC-SHA512(key = "bip-entropy-from-k", message = k)`.
5. **Expansion**: `output = SHAKE256(entropy)[0 .. L]`, with `L = output_bytes`
   from the registry. For ML-DSA-65, `L = 32`. (BIP-85-DRNG-SHAKE256 is used for
   every scheme, so there is a single procedure.)
6. **Key generation (ML-DSA-65)**: `xi = output[0..32]` (exactly 32 bytes), then
   `ML-DSA.KeyGen_internal(xi)` (FIPS 204) via `mldsa.NewPrivateKey(mldsa.MLDSA65(), xi)`.
   Do **not** derive a key directly from the phrase and do **not** truncate the
   BIP-39 seed.

Intermediate secrets (`seed`, BIP-32 keys/chain codes, `entropy`, `output`,
`xi`) are secret and SHOULD be erased after use (best-effort in Go).

Never expose xpub/xprv at any PQHD node — the draft warns it can compromise
derivation.

## Intermediates the vectors expose

Each `testdata/pqhd-v0.1.0/201.json` case gives, so a test can localize a
mismatch: `seed` → `path` → `bip85_entropy` → `output` → `inputs.xi` →
`public_key_sha256`. The vectors give **public_key_sha256 only** — the SHA-256
of the FIPS-204-encoded public key — **not** the full public-key bytes and **no
signature vectors**. See `testdata/pqhd-v0.1.0/PROVENANCE.json` gaps.

## Three post-quantum families — ML-DSA vs ML-KEM vs SLH-DSA

These are distinct NIST post-quantum primitives. Confusing them is a security
error, so chainpq names exactly which one it uses and which it does not.

| Family | What it does | FIPS | In chainpq? |
|--------|--------------|------|-------------|
| **ML-DSA** (Dilithium) | **Digital signatures** — sign a message, verify with a public key | FIPS 204 | **Yes.** chainpq supports all three parameter sets — **ML-DSA-44** (index `200`, cat 2), **ML-DSA-65** (`201`, cat 3, the default), and **ML-DSA-87** (`202`, cat 5) — for signing and verification. |
| **ML-KEM** (Kyber) | **Key encapsulation** — establish a shared secret for encryption, *not* signing | FIPS 203 | **No.** Key encapsulation is out of scope for the MVP. chainpq neither derives nor exposes ML-KEM keys. |
| **SLH-DSA** (SPHINCS+) | **Hash-based digital signatures** — a different signature construction | FIPS 205 | **No.** chainpq does not implement SLH-DSA. It is the family targeted by **ERC-8499**, a *separate* derivation scheme (see below). |

chainpq is a **signature** library built on **ML-DSA**. It provides no
encryption/KEM functionality (ML-KEM) and does not implement the hash-based
SLH-DSA scheme. The PQHD registry marks three ML-DSA signature indices
**active** — `200` (ML-DSA-44), `201` (ML-DSA-65), and `202` (ML-DSA-87) — and
all three are derivable in this build; `201` (ML-DSA-65) is the default. The
seed (`xi`) is 32 bytes for every parameter set, so they differ only in security
category and the resulting key/signature sizes.

## PQHD ≠ ERC-8499 — different schemes, no interop

These are separate specifications. Never merge them or claim interoperability.

| | **PQHD v0.1.0** (this project) | **ERC-8499** (not used here) |
|---|---|---|
| Target scheme | ML-DSA / ML-KEM / SLH-DSA (we use ML-DSA-44/65/87) | SLH-DSA / hash-based keys |
| Derivation | hardened **BIP-32** path under **BIP-85**, then **SHAKE256** expansion | **HKDF-SHA512**, avoids BIP-32 |
| Path | `m/83696968'/505153'/coin_type'/scheme'/account'/index'` | its own scheme (not a BIP-85 path) |
| Reference | <https://github.com/pqdh/pqhd> | <https://ercs.ethereum.org/ERCS/erc-8499> |

Two wallets with the same signature algorithm but different derivation produce
**different** keys. chainpq implements **PQHD** only.

## NEAR (NEP-649) derivation — a separate path

chainpq also ships a **second, independent** ML-DSA-65 derivation that
implements **NEP-649**, the wallet standard NEAR adopted, from a BIP-39 mnemonic
(SLIP-0010 HMAC-SHA512, key string `"ML-DSA-65 seed"`, path `m/44'/397'/account'`).
It is a distinct capability (`experimental/nearnep649`), parallel to PQHD and
never altering it; the **same mnemonic yields different keys** on the two paths.
It is derivation only — tested against the official NEP-649 vectors, not
cross-checked against a live NEAR wallet — not on-chain activation, under the
same hard gate. See **[NEAR-PARITY.md](NEAR-PARITY.md)** for the pinned sources,
procedure, NEAR key representation, and the independently reproduced vectors.

## Sui derivation — a third path, sharing NEAR's core

chainpq also ships Sui's native ML-DSA-65 derivation (`experimental/suiv1853`),
which uses the **same** SLIP-0010 HMAC-SHA512 walk and `"ML-DSA-65 seed"` master
key as NEAR but on Sui's path `m/94'/784'/account'/change'/index'`, and computes
the Sui address `Blake2b-256(0x07 ‖ pubkey)`. NEAR and Sui share one implementation
of the walk in `internal/slip10mldsa`; they differ only in the path they build and
in how the public key becomes an identifier. It is pinned to the Sui release
`mainnet-v1.85.3` (hence the package name) and is **derivation and address
computation only**, under the same hard gate. See **[SUI-PARITY.md](SUI-PARITY.md)**
for the pinned sources, procedure, and the reproduced upstream vectors.
