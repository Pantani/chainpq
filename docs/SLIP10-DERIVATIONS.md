# SLIP-0010 ML-DSA-65 derivations — NEAR and Sui

chainpq ships two **alternate** ML-DSA-65 key derivations beside its default
PQHD path: **NEAR's NEP-649** (`experimental/nearnep649`) and **Sui's**
(`experimental/suiv1853`). Both derive from a BIP-39 mnemonic through the
SLIP-0010 HMAC-SHA512 walk with the master key string `"ML-DSA-65 seed"`, and
they share one implementation of that walk in `internal/slip10mldsa`. This
document pins the sources and procedure each reproduces, and the upstream
vectors each is tested against.

> **Experimental.** Both are **derivation (and, for Sui, address) computation
> only** — not transaction builders, not on-chain activation tracking, and they
> imply **no real-funds readiness**. The evidence is **upstream vector
> agreement**, not a verified cross-check against a live wallet or RPC. The
> SLIP-0010 ML-DSA extension they follow is a **contested draft** (see the
> upstream-status note below), so a later revision could change the keys.
> Everything here stays **EXPERIMENTAL** and under
> chainpq's hard gate (stable PQHD v1.0 + independent audit + dropping
> EXPERIMENTAL); see [ROADMAP.md](ROADMAP.md).

## Separate capabilities from PQHD

Each path sits **beside** PQHD (`experimental/pqhdv010`) and never alters it,
and NEAR and Sui never alter each other. All three end by feeding a 32-byte `xi`
to ML-DSA.KeyGen (FIPS 204), so a key from any path cross-verifies once its `xi`
is fixed — but the derivations differ, so **the same BIP-39 mnemonic yields
different ML-DSA-65 keys on each path.**

| | PQHD v0.1.0 | NEAR (NEP-649) | Sui (`mainnet-v1.85.3`) |
|--|--|--|--|
| KDF | BIP-32 → BIP-85 → SHAKE256 | SLIP-0010 HMAC-SHA512 | SLIP-0010 HMAC-SHA512 |
| HMAC key string | — (BIP-85 app `505153'`) | `"ML-DSA-65 seed"` | `"ML-DSA-65 seed"` |
| Default path | `m/83696968'/505153'/<coin>'/<scheme>'/<account>'/<index>'` | `m/44'/397'/<account>'` | `m/94'/784'/<account>'/<change>'/<index>'` |
| Address / handle | — | `ml-dsa-65:` / `ml-dsa-65-hash:` | `Blake2b-256(0x07 ‖ pubkey)` |
| Output | 32-byte `xi` | 32-byte `xi` | 32-byte `xi` |

NEAR and Sui agree on the `xi` for an identical path (shared walk + master key);
they differ only in which path they build and in how the public key becomes an
on-chain identifier. `nearnep649.TestDiffersFromPQHD` asserts the PQHD
inequality for a random 24-word mnemonic.

Neither path is reachable through `wallet` or the CLI — only code that imports
the package directly takes on its surface. One mnemonic now leads to several
unrelated keys (PQHD, NEP-649, Sui); record which path produced a key. Both
packages are standard-library-only aside from chainpq's own `signature` backend;
base58 is a local non-cryptographic encoder.

## Upstream status — the SLIP-0010 ML-DSA direction is contested (as of 2026-12-14)

The generic SLIP text these paths follow is **not settled**. There are now two
competing open proposals in `satoshilabs/slips`: **PR #1968** (the original
SLIP-0010 ML-DSA extension) and the newer **PR #2117** (titled *SLIP-0374*,
though the draft file it adds is `slip-0174.md` and self-identifies as
**SLIP-0174** — an ML-DSA + SLH-DSA + Falcon derivation; cite PR #2117, not a
SLIP number, to locate it), and maintainers have now **explicitly declined** to
extend SLIP-0010 for post-quantum schemes at all — the code owner states the
team deliberately chose not to and points to a SLIP-0027-style direction, and
another maintainer opposes standardizing two competing specs. The two proposals
also differ in substance: **#2117's
keygen input is no longer the node's private key**, and it accepts inputs longer
than 32 bytes. As last updated (2026-12-11), #2117 expands the seed with an
**SP 800-108** KDF (not SHAKE), and its bundled known-answer vectors are
**self-marked as unverified** — one more reason it is not a source to anchor to.

This does **not** change chainpq's NEAR or Sui keys today: both are anchored to
normative, chain-pinned sources — NEAR to **NEP-649 (Final)** and Sui to
**fastcrypto (commit `a58b2984`, as pinned by Sui `mainnet-v1.85.3`)** — not to
the generic SLIP PR. But if a future
chain release re-bases its derivation onto #2117-style keygen, the derived keys
would change. That is a concrete **re-pin trigger** for the affected package
(`experimental/nearnep649` or `experimental/suiv1853`), and each such re-pin is a
coordinated move (code + vectors + pin + PROVENANCE + CHANGELOG, one PR), never a
bare bump.

## Shared SLIP-0010 core (`internal/slip10mldsa`)

The hardened-only HMAC-SHA512 walk, the path type/parser, and the seed→`xi`
helper live in one internal package (not a public API). ML-DSA has **no
unhardened derivation**, and every 32-byte value is a valid ML-DSA seed, so no
step can fail or needs a retry.

1. Require a valid BIP-39 mnemonic; derive the 64-byte BIP-39 seed `S`
   (PBKDF2-HMAC-SHA512, 2048 iterations) via chainpq's `mnemonic` package.
2. Master node: `I = HMAC-SHA512(key = "ML-DSA-65 seed", data = S)`; left 32
   bytes = node key, right 32 bytes = chain code.
3. Each hardened level: `I = HMAC-SHA512(key = c_par, data = 0x00 ‖ k_par ‖ ser32(i + 2^31))`;
   left half → child key, right half → child chain code.
4. The leaf's 32-byte key is `xi`, fed directly to ML-DSA.KeyGen (FIPS 204)
   through the `signature` backend.

Each node key and chain code is wiped best-effort as soon as its child is
derived; the BIP-39 seed is wiped after use. An `xi` returned by `DeriveSeed` /
`DeriveMLDSA65Seed` is the caller's to protect; `DeriveKey` wipes the `xi` once
the key is built. No secret is logged, returned in an error, `String()`-ed, or
serialized. See [SECURITY.md](SECURITY.md).

Shared-core vectors (`internal/slip10mldsa/testdata/slip10_mldsa65_vectors.json`):
the 12 fastcrypto `slip10_slips1968_vectors` rows — chain code and the SHA-256 of
the 1952-byte public key for each seed/path.

---

## NEAR (NEP-649)

`experimental/nearnep649` implements **NEP-649**, the wallet standard NEAR
adopted (Final; Requires NEP-645, also Final), with NEAR's on-chain key
representation. API: `DeriveMLDSA65Seed`, `DeriveKey`, `DeriveSeed`, `Path`,
`ParsePath`, `NEARAccountPath`, plus the `ml-dsa-65:` string forms.

### Pinned sources

| Spec | What it fixes | Where |
|------|---------------|-------|
| NEAR **NEP-649** (Wallet Standard) | mnemonic → ML-DSA-65 derivation (SLIP-0010, `"ML-DSA-65 seed"`, `m/44'/397'/index'`) — **Final** | `near/NEPs` (`nep-0649.md`) |
| SLIP-0010 ML-DSA extension (**open PR, not merged**) | generic SLIP-0010 rules for ML-DSA (hardened-only, `I_L` → FIPS 204 seed) + keyGen-ACVP-checked vectors; may still change, so NEP-649 (Final) is the normative source | `satoshilabs/slips` PR #1968, now contested by PR #2117 (unmerged, updated 2026-12-11 — see the contested-status note above) |
| `near/near-slip10` | NEAR's reference tool; `tests/data/slip10_ml_dsa_65_vectors.json` mirrors the NEP-649 vectors | pinned commit in `PROVENANCE.json`; that commit is the head of an open unmerged PR and the file is not on upstream's default branch (checked 2026-12-09), so the in-repo copy + recorded digest are the durable record |
| NEP-645 (on-chain representation) | the `ml-dsa-65:` / `ml-dsa-65-hash:` forms and the SHA3-256 domain tag | NEAR protocol docs (access keys) |
| ML-DSA primitive | FIPS 204 keygen from the 32-byte seed | Go stdlib `crypto/mldsa`, not hand-rolled |

> **Status caveat.** A competing wallet rule (hashing the ed25519 seed with a
> vendor tag) produces *different* keys; chainpq implements the NEP-649 /
> SLIP-0010 scheme and names it explicitly. No published NEAR-*wallet* mnemonic →
> ML-DSA-65 vector exists yet; the official NEP-649 vectors are raw-seed, so the
> end-to-end mnemonic vector is a chainpq regression vector built from
> independently verifiable parts, not a wallet cross-check.

### Path and key representation

Path `m/44'/397'/account'` (hardened; purpose `44'`, NEAR coin `397'`).

- **Full public key:** `"ml-dsa-65:"` + base58(public key). The ML-DSA-65 public
  key is **1952 bytes**.
- **On-chain handle:** `"ml-dsa-65-hash:"` + base58(SHA3-256(`"near:ml-dsa-65-pubkey-hash:v1"` ‖ public key)).
  NEAR stores this 32-byte hash on-chain instead of the full key; hashing the key
  *without* the domain tag will not match. `PublicKeyString` and `AccountKeyHash`
  render these (base58 local; SHA3-256 is `crypto/sha3`).

### Vectors and independent reproduction

`experimental/nearnep649/testdata/nep-649/` with its `PROVENANCE.json`:

- **`official_mldsa65_vectors.json`** — the official NEP-649 / SLIP-0010 vectors
  (2 seeds × 6 hardened paths) from `near/near-slip10` PR #22 (keyGen checked
  against NIST ACVP ML-DSA-keyGen-FIPS204 KATs). `TestOfficialVectors` reproduces
  the `node_secret` (`xi`), chain code, and raw 1952-byte public key per row.
  These sources share no code with chainpq, so a match is **independent**
  evidence of parity.
- **`account_mldsa65.json`** — the full mnemonic → NEAR account flow for the
  standard `"abandon … about"` mnemonic at `m/44'/397'/0'`. Its `xi`, chain code,
  and both NEAR string forms were reproduced by an independent pure-Python
  SLIP-0010 + base58 + SHA3-256 reference; public-key correctness is inherited
  transitively from the official raw-seed vectors.

Fuzzing (`FuzzDeriveSeed`, `FuzzParsePath`) with a persisted corpus under
`experimental/nearnep649/testdata/fuzz/`.

---

## Sui (`mainnet-v1.85.3`)

`experimental/suiv1853` implements Sui's native ML-DSA-65 derivation and address
computation. API: `DeriveMLDSA65Seed`, `DeriveKey`, `DeriveSeed`, `Path`,
`ParsePath`, `ValidatePath`, `Address`, `AddressHex`.

### Why the pinned revision is in the package name

Sui's ML-DSA-65 derivation follows the SLIP-0010 ML-DSA extension, an **unmerged,
contested draft** (`satoshilabs/slips` PR #1968, now challenged by PR #2117 —
see the upstream-status note above). Rather than name the package
after an unstable SLIP number, it carries the pinned upstream revision: `suiv1853` =
MystenLabs/sui release **`mainnet-v1.85.3`** and the MystenLabs/fastcrypto
revision that release pins. Keys are **not guaranteed stable** if a later Sui
release changes the scheme — the same caveat the PQHD pin carries.

### Pinned sources

| Spec | What it fixes | Where |
|------|---------------|-------|
| MystenLabs/sui `mainnet-v1.85.3` | purpose `94'`, coin `784'`, five hardened levels, default `m/94'/784'/0'/0'/0'`, empty-passphrase mnemonic, scheme flag `0x07`, address `Blake2b-256(flag ‖ pubkey)`, `suiprivkey` = `flag ‖ seed` | commit `f396059cfb6f6515a7c11bba22166d1fe233f28b` (`crates/sui-keys`, `crates/sui-types`) |
| MystenLabs/fastcrypto (pinned by that Sui release) | the hardened-only HMAC-SHA512 walk, the `"ML-DSA-65 seed"` master key, node secret = FIPS 204 keygen seed | commit `a58b2984d6ac827b40c48fc0f2478a46569b5b17` (`fastcrypto/src/slip10.rs`, `fastcrypto-pq`) |
| SLIP-0010 ML-DSA extension | generic SLIP-0010 rules for ML-DSA (hardened-only, `I_L` → FIPS 204 seed) | `satoshilabs/slips` PR #1968 (**unmerged, contested draft** — competing PR #2117; see the note at the top) |
| ML-DSA primitive | FIPS 204 keygen from the 32-byte seed | Go stdlib `crypto/mldsa`, not hand-rolled |

Full file paths, line ranges, and per-file SHA-256 digests are in
`experimental/suiv1853/testdata/sui-mainnet-v1.85.3/PROVENANCE.json` and
`internal/slip10mldsa/testdata/PROVENANCE.json`.

### Procedure specifics

Beyond the shared walk: the Sui CLI always uses an **empty passphrase**;
`ValidatePath` mirrors Sui's own check (exactly five levels, purpose `94'`, coin
`784'`, all hardened); the address is `Blake2b-256(0x07 ‖ pubkey)`, rendered as
`0x`-prefixed lowercase hex by `AddressHex`.

**No private-key serialization.** chainpq never serializes secret key material,
so this package has **no `suiprivkey` bech32 encoder** — that string embeds the
32-byte seed. The vector test decodes the upstream `suiprivkey` itself and
compares its payload to the derived `xi`, rather than chainpq producing one.

### Vectors reproduced

- **Sui CLI keystore vectors**
  (`experimental/suiv1853/testdata/sui-mainnet-v1.85.3/vectors.json`): three
  mnemonic → `suiprivkey` → address rows from Sui's own
  `crates/sui-keys/tests/tests.rs`, plus that test's default-path,
  sibling-account, and rejected-path checks. For each row chainpq reproduces the
  32-byte seed inside the `suiprivkey` and the address.
- **SLIP-0010 shared-core vectors** — see the shared-core section above.

The upstream stacks share no code with chainpq's `crypto/mldsa`-based
`signature` package, so a match is independent evidence of parity. Fuzzing
(`FuzzParsePath`, `FuzzDeriveSeed`) with a persisted corpus.

### Not verified

- No cross-check against a live Sui wallet or RPC.
- No upstream vector uses a non-empty BIP-39 passphrase.
- The SLIP-0010 ML-DSA extension is an unmerged, **contested** draft (PR #1968
  vs PR #2117; maintainers have explicitly declined to extend SLIP-0010,
  pointing to SLIP-0027); a later revision could change the keys.
