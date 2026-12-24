# Compatibility

What has actually been tested. Do **not** claim a version works until a test
proves it. This is a skeleton pinned in Phase 0; later phases fill the result
columns with real pass/fail evidence.

> **Experimental.** chainpq wraps a draft (PQHD v0.1.0) and does not make
> Bitcoin, Ethereum, Solana, Cosmos, CometBFT, Substrate/Polkadot, NEAR, Aptos,
> Sui, or Stellar natively accept the keys it generates.

## Toolchain

| Item | Required | This environment (verified Phase 6) | Notes |
|------|----------|-------------------------------------|-------|
| Go | 1.27 (per `go.mod`) | ✅ **go1.27.4** | `crypto/mldsa` was added to the Go stdlib in **Go 1.27** (listed as a New package in the Go 1.27 release notes). `go.mod` pins the floor at `go 1.27`; the verified environment is `go1.27.4`, which brings the Go 1.27.4 toolchain's FIPS 140-3 module (v1.26.0). The *certified* toolchain floor is higher than the build floor — see the FIPS section below |
| OS / arch (dev) | — | ✅ **darwin/arm64** | macOS Apple Silicon |
| CI targets | macOS arm64, Linux amd64/arm64 | _pending_ | per plan Fase 9 |
| `crypto/mldsa` compiles & runs | yes | ✅ confirmed on go1.27.4 darwin/arm64 | both `examples/` build (`go build ./...`), vet clean, and run end to end (create + sign + verify). If unavailable under a FIPS 140-3 module build, chainpq returns `ErrMLDSAUnavailable`; **no** silent CIRCL fallback |

### FIPS 140-3 mode (primitive only)

The ML-DSA primitive chainpq calls is the Go Cryptographic Module, which is
CMVP-validated as FIPS 140-3 **certificate #5581** (covering ML-DSA and ML-KEM).
To build chainpq's core so the primitive runs inside the validated module,
select it at build time:

```bash
GOFIPS140=v1.26.0 go build ./...
GOFIPS140=v1.26.0 go test ./signature ./experimental/pqhdv010 ./wallet ./mnemonic ./derivation
```

The core module builds and passes under this selector on go1.27.4. The validated
module ships in the officially certified toolchains **Go 1.27.5 / 1.28 and
later** (chainpq requires Go 1.27+ because `crypto/mldsa` was added in
Go 1.27; Go 1.26.x cannot build chainpq even though the 1.26.12 toolchain
carries the v1.26.0 validated module); on an earlier 1.27.x the module is
selectable but listed as *in-process* rather than certified, so scope any
inheritance claim to the certified-toolchain floor.

**`GOFIPS140=v1.0.0` is NOT a valid selector for chainpq.** The Go v1.0.0
cryptographic module (certificate #4874, the one that pre-dates v1.26.0)
does not include ML-DSA, so selecting it at build time makes `crypto/mldsa`
unavailable: chainpq then returns `ErrMLDSAUnavailable` at runtime rather
than falling back to another implementation. `v1.26.0` is the floor FIPS
selector for chainpq's ML-DSA path, and `v1.0.0` is a **clean-failure
mode**, not a quieter degradation.

This covers **only** the ML-DSA primitive — chainpq's own derivation,
wallet, and secret handling are neither FIPS-validated nor audited (see
[`SECURITY.md`](SECURITY.md)). The adapter submodules (`adapters/*`) are **not**
built in FIPS mode here.

## Spec / vector versions

| Spec | Pinned version | Pin | Vectors | Status |
|------|----------------|-----|---------|--------|
| PQHD | v0.1.0 (draft) | commit `c98c9389875e280a6726edb57a62b8b58859bd18` (no tags) | `testdata/pqhd-v0.1.0/` (ML-DSA 200/201/202) | pinned; 27/27 xi + keygen oracle parity (9 cases × 3 schemes) |
| PQHD registry | 0.1.0 | same commit; live registry agrees | `registry-200.json` / `registry-201.json` / `registry-202.json` | 200/201/202 ML-DSA-44/65/87 = `active` (pinned in a regression test) |
| BIP-39 | — | wordlist SHA-256 `2f5eed53…b24dbda` | `testdata/bip39/` (Trezor `b57a5ad…`) | pinned; parity _pending impl_ |
| ML-DSA | FIPS 204 | Go stdlib `crypto/mldsa` | ML-DSA-44: pk 1312 B, sig 2420 B · ML-DSA-65: pk 1952 B, sig 3309 B · ML-DSA-87: pk 2592 B, sig 4627 B | sizes asserted in `signature`/`wallet` tests |
| ML-DSA ACVP (sigVer) | FIPS 204 | NIST `ACVP-Server` commit `c719d09b`, full-file SHA-256 `4854f792…9173a` | `signature/testdata/acvp/ml-dsa-sigver.json` (external/pure/externalMu=false subset, secret keys stripped) | pinned; `signature.Verify` matches **45/45** NIST expected results (9 valid + 36 invalid), 15 × ML-DSA-44/65/87, contexts up to 255 B — an independent FIPS 204 oracle beyond the Go stdlib's own suite |
| ML-DSA ACVP (sigGen) | FIPS 204 (`FIPS204-tr1`) | NIST `ACVP-Server` commit `c719d09b`, full-file SHA-256 `b2dc5c6a…5421e` | `signature/testdata/acvp/ml-dsa-siggen-tr1.json` (deterministic, seed-format, external/pure + external-mu subset; expanded secret keys stripped) | pinned; public key and deterministic signature byte-identical for **90/90** cases (45 message + 45 external-mu), 30 × ML-DSA-44/65/87, contexts up to 255 B; internal test, no exported deterministic API |
| ML-DSA signing KAT (seed-keyed) | FIPS 204 | C2SP Wycheproof commit `20b25694`, Apache-2.0; per-file SHA-256 of the three upstream files in the vector file's `_source` | `signature/testdata/wycheproof/ml-dsa-sign-seed.json` (documented subset; `rnd` cases excluded) | pinned; deterministic signing is byte-identical for **133/133** valid cases (91 message + 42 external-mu) and the **12** invalid cases are rejected, across ML-DSA-44/65/87 (38 / 54 / 53 cases); internal test, no exported deterministic API |

**FIPS 204 errata check (2026-12-14, item-by-item re-read 2026-12-23).** The
standards body's publication page for FIPS 204 still lists the final of
2024-08-13 as the current document, with no supersession or withdrawal
notice. It carries a planning note dated 2026-07-31 that points to an
[errata (potential updates) spreadsheet](https://csrc.nist.gov/files/pubs/fips/204/final/docs/fips-204-potential-updates.xlsx)
listing minor issues to be corrected in a future update or revision.
chainpq has now read that spreadsheet item by item (12 items through
2026-07-31). The spreadsheet's preamble itself states that potential
corrections "DO NOT introduce new technical requirements" and "ARE NOT
official changes", and the per-item classification agrees: eleven items are
editorial / notation / description-only (NTT equation typo in §2.5–7.5,
`M → M'` variable rename in §6.2–6.3, broken intra-doc links, bolding, the
`\tilde{c} = w1 ‖ μ` prose that disagrees with the already-correct
Algorithm 7 `μ ‖ w1`, `NULL → ⊥`, "polynomial" → "polynomial vector",
Algorithm 28 `w1Encode` text pointing at `*_internal`, App. A Montgomery
reduction prose vs reference implementation, Algorithm 3 step 2 `⊥ → false`,
Algorithm 40 UseHint output-bound off-by-one in a comment). The twelfth
(2026-07-31, §4 + App. C) updates the statistical Repetitions row of Table 1
to `4.36 / 5.14 / 3.91` for ML-DSA-44/65/87 and bumps the minimum allowable
loop iteration limit in Table 3 to 821 — a signing-loop-ceiling change in a
rejection-sampling algorithm whose expected iteration count is ~4–5. **None
of the twelve items touches encoding, key generation, or verification
acceptance.** chainpq's pinned ACVP sigVer (45/45), ACVP sigGen-tr1 (90/90)
and Wycheproof deterministic signing (133/133 valid + 12 invalid) KATs
remain valid without change, and the signing-loop-ceiling item cannot
affect them because every pinned signature already succeeds with a small
reps count. Nothing in the spreadsheet changes a pin above. Re-read this
check when the spreadsheet's "Last updated" date moves past 2026-07-31.

**D2 — FIPS 204 errata: read now vs explicitly accept a residual gap
(resolved 2026-12-23).** The 2026-12-23 next-steps synthesis listed **D2**
as an open decision item framed as a binary: either read the NIST errata
spreadsheet item by item now, or explicitly accept the residual gap on
ACVP + Wycheproof coverage and record it. The per-item classification
above closes D2 under **read now**, with the explicit outcome: **no
residual gap** — none of the 12 errata items touches encoding, key
generation, or verification acceptance, so the pinned ACVP sigVer
(45/45), ACVP sigGen-tr1 (90/90) and Wycheproof deterministic signing
(133/133 valid + 12 invalid) KATs cover the FIPS 204 surface the errata
can reach. Re-open D2 only if the spreadsheet's "Last updated" moves past
2026-07-31 and a future item is classified as touching encoding,
key-gen, or verification acceptance.

## ML-DSA-65 constants (FIPS 204)

| Quantity | Value | Observed Phase 6 |
|----------|-------|------------------|
| `xi` (key-gen seed) | 32 bytes | ✅ derived xi is 32 bytes (PQHD output, scheme 201) |
| Public key | 1952 bytes | ✅ `examples/sign-message` prints `public key length: 1952 bytes` |
| Signature | 3309 bytes | ✅ `examples/sign-message` prints `signature length: 3309 bytes` |
| OID | 2.16.840.1.101.3.4.3.18 | registry-pinned (see `docs/DERIVATION.md`) |
| Security category | 3 | registry-pinned |

The sign/verify round trip in `examples/sign-message` (restore a wallet from the
public BIP-39 test vector, sign a demo message, `signature.Verify`) succeeds on this
environment; the example prints `verify: true`. Byte-for-byte vector parity is
asserted in the test suite (owned by the test-engineer), not in the examples.

## Cross-library ML-DSA parity (noble-post-quantum)

An **out-of-tree manual cross-check** (2026-12-08) compared chainpq's Go stdlib
`crypto/mldsa` backend against the independent `@noble/post-quantum` **0.8.0**
(`ml_dsa65`, JS/TS) on the same 32-byte `xi`, message, and context. This is a
manual check, **not** a committed CI test (chainpq pulls in no Node toolchain);
the committed, CI-asserted NIST oracles are the ACVP **sigVer** and **sigGen**
suites in the table above (`signature/testdata/acvp/`).

- **Keygen = IDENTICAL.** The same 32-byte `xi` (noble's ML-DSA `keygen` seed is
  the FIPS 204 ξ) yields a byte-identical 1952-byte ML-DSA-65 public key under
  both libraries (`SHA-256 = 5081…710e`, matching the pinned PQHD case-0 oracle).
- **Cross-verify = HOLDS both directions.** A chainpq signature verifies under
  noble and a noble signature verifies under `signature.Verify`; both also verify
  the official NIST ACVP sigGen **deterministic** KAT.
- **Signatures are NOT byte-identical for the same input — by design.** ML-DSA
  signing is hedged (randomized) by default in both libraries, so the same
  (key, message, context) produces a different signature on every call. Signature
  validity is verifier-defined and does not require reproducible bytes.
- **Deterministic byte-identity is available from the backend, and chainpq does
  not expose it.** noble's `extraEntropy: false` sets `rnd = 0^32` and
  **reproduces the NIST deterministic KAT byte-for-byte** (the FIPS 204
  canonical deterministic signature). The Go `crypto/mldsa` backend has the same
  capability under a separate method: `PrivateKey.SignDeterministic`, plus
  external-mu signing through `crypto.MLDSAMu`. `PrivateKey.Sign` is the hedged
  method and ignores its reader argument, so it returns a fresh signature on
  every call even when handed a constant reader. chainpq's `signature.Key.Sign`
  uses the hedged method by choice and its public API has no deterministic
  signing; the deterministic method is called in tests only. See
  [SECURITY.md](SECURITY.md).

> **Correction (2026-12-09).** This section previously said the backend had no
> deterministic path and that sigGen coverage was blocked on it. The 2026-12-08
> check only gave `PrivateKey.Sign` a constant reader and did not try
> `SignDeterministic`.

### Signing known answers

Signing is checked in CI against the pinned seed-keyed vectors in the table above
(`signature/testdata/wycheproof/ml-dsa-sign-seed.json`, run by
`signature/wycheproof_sign_internal_test.go`). For each case the test builds the
key from the vector's 32-byte seed with `signature.NewFromSeed`, compares the
public key, signs with the backend's deterministic method under the vector's
context, requires a byte-identical signature, and verifies it through
`signature.Verify`. Cases that give only a pre-hashed `mu` are signed through
`crypto.MLDSAMu` and compared byte-for-byte; they cannot be verified, because
there is no message and `crypto/mldsa` does not verify against an external `mu`.
The invalid cases (a 256-byte context; seeds of 0, 31, and 33 bytes) must be
rejected.

The pin is a subset of the upstream files, 145 of 287 cases. What is left out:

- **Explicit `rnd` (3 cases, one per parameter set).** `crypto/mldsa` has no way
  to inject `rnd`: `Sign` draws its own and `SignDeterministic` fixes it to zero.
- **Thinning for size (139 cases).** Within each upstream test group, of the
  cases with no context that share the same flags, the first 2 are kept. Every
  case with a context, every invalid case, and every other test group is
  retained. The dropped test-case ids are listed per file in the vector file.

**NIST ACVP sigGen** is checked the same way by
`signature/acvp_siggen_internal_test.go`, from the `ML-DSA-sigGen-FIPS204-tr1`
set. The original `ML-DSA-sigGen-FIPS204` set carries only the expanded private
key, which `crypto/mldsa` cannot import; the tr1 set carries the 32-byte seed in
all 720 cases. The pin is 90 of them. What is left out:

- **Hedged groups (360 cases).** They fix `rnd`, which cannot be injected.
- **HashML-DSA (`preHash`) and internal-interface message groups (180 of the
  deterministic cases).** chainpq does not expose those interfaces.
- **`keyFormat=expanded` groups (90 of the remaining deterministic cases).** They
  test importing the expanded key, which the backend does not support.

## Blockchain adapters

This section records **what has been tested** per adapter (byte sizes, digest
encoding, limits, vulnerability status). For the forward-looking picture — which
chains' PQ schemes converge with chainpq's ML-DSA-65 and what to build next — see
[ROADMAP.md §3](ROADMAP.md#3-per-chain-pq-scheme-alignment-read-the-prototypes-honestly).

Cosmos SDK is **Fase 7** (implemented — signature/key-format parity **and**
ML-DSA-65 account-address derivation tested, through two independent Go module graphs;
see the section below). Ethereum is **Fase 8**: a Go-only smart-account prototype
(implemented — see the section below), **not** a protocol change. Solana
(verifier-program), Substrate / Polkadot (signed-extrinsic), NEAR
(verifier-contract), and Aptos and Sui (Move-verifier-module) are likewise
Go-only prototypes, and Bitcoin is a **purely illustrative** Go-only prototype
(its output cannot be spent on any network) — all implemented, none a protocol
change (see their sections below). chainpq does not make any of these chains
natively accept its ML-DSA-65 keys.

| Target | SDK / version | Tested? | Notes |
|--------|---------------|---------|-------|
| Cosmos SDK | v0.55.2 (`adapters/cosmos`) | ✅ signature/format parity + account-address derivation | cross-verify both directions holds; account address = `SHA256(pubkey)[:20]` via the SDK's own `mldsa65.PubKey.Address()` (see below); **mnemonic**-level derivation parity ❌ |
| Cosmos SDK | v0.55.2 (`adapters/cosmos-next`) | ✅ same parity + address, re-asserted through a second, independent Go module graph | second module currently pinning the same `cosmos-sdk v0.55.2` as `adapters/cosmos` but through its own Go module graph, so API/release stability is exercised in CI; a build-info test (`TestLinkedSDKVersion`) asserts the linked version really is v0.55.2. When a newer SDK release adds `crypto/keys/mldsa65`, `adapters/cosmos` moves first while this module holds the previous release, re-establishing the cross-SDK-version matrix |
| CometBFT | v0.40.0 (transitive, ML-DSA backend) | ✅ signature/format parity | CometBFT's ML-DSA-65 (cloudflare/circl) and Go stdlib `crypto/mldsa` produce byte-identical keys/verify each other's signatures |
| Ethereum | smart-account **prototype** (Go-only, Fase 8) | ⚠️ Go-only sign/verify over an EIP-712-style digest | EOA (secp256k1/ECDSA) does **not** accept ML-DSA; no on-chain ML-DSA verification is **deployed** (EIP-8051 proposes precompiles at `0x25`/`0x26` for **ML-DSA-65/87** in the compressed FIPS 204 `pkEncode`, excluding ML-DSA-44, but is **Draft**; the **EIP-8355** Draft proposes precompiles for all three parameter sets at `0x12`/`0x13`/`0x14`, in the standard FIPS 204 encodings, but is also still Draft and was declined for the Hegotá fork); digest is a prototype encoding, not a ratified ERC; ERC-8499 is a **separate** (SLH-DSA) scheme. See below |
| Solana | verifier-program **prototype** (Go-only) | ⚠️ Go-only sign/verify over a SHA-256 digest | Standard accounts (ed25519) do **not** accept ML-DSA; no on-chain ML-DSA verification exists (no syscall/precompile); the 5261-byte pubkey+sig does **not** fit Solana's 1232-byte transaction, so artifacts must be staged into accounts; digest is a prototype encoding, not a standard (and not Solana's off-chain message format). See below |
| Bitcoin | **purely illustrative** prototype (Go-only) | ⚠️ Go-only sign/verify over a BIP-340 tagged-hash digest | Script has **no** ML-DSA opcode and there is **no** way to verify ML-DSA on any Bitcoin network; on-chain verification would need a **new soft-fork opcode** (none exists — **BIP-360** (Pay-to-Merkle-Root; earlier drafts were named "QuBit" / P2QRH) proposes a new output type that commits only to a script-tree Merkle root and **removes Taproot's key-path spend**, but adds **no** ML-DSA verification opcode) or a nonexistent covenant; the output **cannot be spent** anywhere; digest is a prototype (reuses only the BIP-340 tagged-hash construction, **not** a real BIP-143/BIP-341 sighash); fields are opaque (no address/derivation parity). See below |
| Substrate / Polkadot | signed-extrinsic **prototype** (Go-only) | ⚠️ Go-only sign/verify over a SCALE-ordered signed payload | `MultiSignature` has only sr25519/ed25519/ecdsa — **no** ML-DSA variant, so it cannot be injected without a runtime/type change; no native on-chain ML-DSA verification (would need a pallet/runtime upgrade or a contract); payload is a prototype (fixed `CallHash`, not a real extrinsic); Signer is an opaque id (no derivation / SS58 parity). See below |
| Sui | verifier module (Go-only) with **native-format mode** | ⚠️ Go-only verify, but Sui's **real** byte formats | Sui accepts **native ML-DSA-65** account authentication (flag `0x07`) — the scheme chainpq emits — **live on mainnet since 2026-12-09** (protocol 145, standalone and in the upgraded multisig format). The adapter now emits Sui's **real** native formats (N3, pinned to `mainnet-v1.85.3`): the `0x07` single-key envelope (5262 B), the intent-prefixed digest over the caller's BCS `TransactionData`, the native address `Blake2b-256(0x07 ‖ pk)`, and the upgraded weighted multisig (flag `0x03`). It still verifies **off-chain in Go** and makes no on-chain claim; it implements no BCS `TransactionData` encoder (caller supplies those bytes) and no Sui mnemonic derivation (that is `experimental/suiv1853`). The 5261-byte pubkey+sig **fits** Sui's 128 KiB tx-size limit (like Aptos, unlike Solana) but is ~82× ed25519's 64 B. The older `Operation` prototype remains for illustration. See below |
| Aptos | Move-verifier-module **prototype** (Go-only) | ⚠️ Go-only sign/verify over a SHA3-256 digest | Accounts use ed25519/multi-ed25519/secp256k1 — ML-DSA is **not** a native key type; ML-DSA verification would only be possible **inside a Move module**, never in native tx authentication; no native on-chain ML-DSA verification exists; the 5261-byte pubkey+sig **fits** Aptos's 64 KiB tx-size limit (unlike Solana) but is ~82× ed25519's 64 B; digest is a prototype encoding (chainpq domain + outer hash), **not** Aptos's real `APTOS::RawTransaction` signing message; Sender is an opaque id (no auth-key derivation parity). See below |
| NEAR | verifier-contract **prototype** (Go-only) | ⚠️ Go-only sign/verify over a SHA-256 digest | NEAR shipped **native ML-DSA-65 access keys** on **mainnet** (v2.13 / NEP-645, mid-2026) — the scheme chainpq emits — so ML-DSA *is* a native key type there now, and contracts can verify ML-DSA-65 through the `ml_dsa_verify` host function (nearcore 2.14.0+, enabled on mainnet as of 2026-12-15), which `MLDSAVerify` models; but this adapter still verifies **off-chain in Go** and its `Operation` digest is a prototype encoding, **not** the SHA-256 of a real Borsh-serialized NEAR `Transaction` (NEAR hashes pubkeys with SHA3-256, not SHA-256); account/network ids are carried as hashes (opaque, no address/derivation parity). See below |
| Stellar | CAP-0087 host-function **model** (Go-only) | ⚠️ Go-only verify, but the host's **real** inputs and verdicts | Soroban exports `verify_sig_ml_dsa_{44,65,87}` on **mainnet** (protocol 30, observed 2026-12-15), so a **contract** can verify chainpq signatures; native accounts stay ed25519. Full message, no digest. Agrees with the host on its own 45 ACVP cases; no contract was executed. See below |

Legend: ✅ tested green · ⚠️ prototype / Go-only · ❌ not tested / not supported · _pending_ = to be filled.

**Operation-signature domain separation (A3/A4).** Every prototype
`SignOperation` / `VerifyOperation` — Ethereum, Solana, Bitcoin, Substrate,
Aptos, NEAR, and the Sui `Operation` prototype, including their multisig
wrappers — binds a per-adapter FIPS 204 signing context
`OperationContext = "chainpq/<chain>/op/v1"`. An operation signature therefore
never verifies under the empty context, never verifies as a bare digest
signature, and never verifies as another adapter's operation (each context
string is distinct). The chain-faithful paths keep the empty context their
target scheme requires: the Sui **native** `SignTransaction`/`VerifyTransaction`,
NEAR's `SignMessage`/`MLDSAVerify` host-function model, and the Cosmos SDK
bridge; Stellar carries its own per-operation context. The Sui `Operation`
prototype additionally prefixes its BLAKE2b preimage with the same tag
(`OperationContext ‖ Intent ‖ …`), so its digest can never coincide with a
native Sui `TransactionDigest` (A1); its golden digest was regenerated
accordingly. The digest **encodings** themselves are otherwise unchanged, so the
per-adapter encoding sections below still hold.

**Adapter hardening (A5–A9).** Cosmos and cosmos-next reject a signature whose
length is not 3309 bytes before calling the SDK verifier (A6), and best-effort
wipe the SDK `PrivKey.Key` bytes after signing or public-key derivation — the
SDK exposes `PrivKey.Key []byte`, so the wipe is in-place and reaches the backing
array (A5). Sui adds `VerifyTransactionFrom`, which binds the envelope's signer
to an expected sender before verifying (plain `VerifyTransaction` is
self-consistency only) (A7); its native-multisig methods guard a nil receiver
(A8); and `ParseSignature` / the native-multisig signature reader return copies
so a caller mutating the envelope cannot change a parsed value (A9).

## Cosmos SDK v0.55

The adapter lives in the **separate** Go module `adapters/cosmos`
(`github.com/Pantani/chainpq/adapters/cosmos`) so the heavy `cosmos-sdk`
dependency stays out of the core chainpq `go.mod`. The core module's `go.mod` is
unchanged by Fase 7.

**Consuming the adapter.** Neither module is published; `adapters/cosmos` and
`adapters/cosmos-next` each use a local `replace github.com/Pantani/chainpq =>
../..`. A consumer outside this repository must add its own `replace` directive
pointing at a checkout of chainpq, or wait for a published version.

**Version matrix — ML-DSA-65 parity tested across two independent Go module graphs**
(darwin/arm64, go1.27.4). Only two released cosmos-sdk versions ship
`crypto/keys/mldsa65` — v0.55.1 and v0.55.2 (v0.54.5 and earlier do not; no
release later than v0.55.2 exists yet, so the post-quantum work in cosmos-sdk
PR #26872 has not landed in a newer tag). Both adapter modules currently pin
the latest, `v0.55.2`; when a newer SDK release adds `crypto/keys/mldsa65`,
`adapters/cosmos` moves first while `adapters/cosmos-next` holds the previous
release, re-establishing the cross-SDK-version matrix:

| cosmos-sdk | Module | mldsa65 API | Result |
|------------|--------|-------------|--------|
| **v0.55.2** | `adapters/cosmos` | `GenPrivKeyFromSeed`, `PubKey.VerifySignature`, `PrivKey.Sign`, `PubKey.Address` | ✅ keygen + both-direction cross-verify + address golden |
| **v0.55.2** | `adapters/cosmos-next` | identical API | ✅ same suite re-asserted through a second, independent Go module graph; `TestLinkedSDKVersion` asserts the linked SDK is v0.55.2 |

**Honest caveat on the two modules.** v0.55.1 and v0.55.2 ship a **byte-identical**
`crypto/keys/mldsa65/key.go` and pull the **identical** backend (`cometbft`
v0.40.0 → `cloudflare/circl` v1.6.3), and both adapter modules currently pin
`v0.55.2`. So `adapters/cosmos-next` proves the adapter **builds and parity
holds through a second, independent Go module graph** — API / release
stability — and is **not** a second independent cipher implementation. The
golden address was originally established against v0.55.1 and is byte-stable
to v0.55.2, so re-pointing `adapters/cosmos-next` back to v0.55.1 (or forward
to any future `mldsa65`-exposing release) would not change the pinned golden.
The genuinely independent FIPS 204 cross-check is chainpq's Go stdlib
`crypto/mldsa` versus the SDK's `circl` backend, asserted in
`adapters/cosmos`'s keygen- and cross-verify tests.

| Backend | Pinned | Notes |
|---------|--------|-------|
| `github.com/cometbft/cometbft` | v0.40.0 (transitive, both modules) | SDK's mldsa65 wraps CometBFT's ML-DSA-65 |
| ML-DSA backend (CometBFT side) | `github.com/cloudflare/circl` v1.6.3 | FIPS 204; distinct implementation from Go stdlib `crypto/mldsa`, yet byte-compatible |

**Signature / key-format parity = TESTED (both directions).** A throwaway
self-check during implementation (xi from `testdata/pqhd-v0.1.0/201.json`, case 0)
confirmed, and the integration suite (owned by the test-engineer) asserts:

- **Key-gen parity:** the same 32-byte xi seed yields the **same** 1952-byte
  FIPS 204 public key under both chainpq (`signature.NewFromSeed`) and the
  SDK (`mldsa65.GenPrivKeyFromSeed`).
- **chainpq signs → SDK verifies:** a 3309-byte signature from `Key.Sign`
  (empty context) verifies under `mldsa65.PubKey.VerifySignature`.
- **SDK signs → chainpq verifies:** a signature from `mldsa65.PrivKey.Sign`
  verifies under `signature.Verify` with the same public key.
- **Negative control:** a tampered message is rejected by both verifiers.

Both sides use the empty FIPS 204 signing context (no domain separation).

**Derivation parity = NO.** chainpq derives xi via **PQHD v0.1.0** (BIP-85 over a
hardened BIP-32 path, scheme 201). The Cosmos SDK v0.55 **default** derives
ML-DSA account keys along the **shared secp256k1 BIP-32 path**. The **same
mnemonic therefore yields DIFFERENT keys** in chainpq versus the SDK default. The
adapter bridges keys/signatures by their raw bytes; it makes **no** claim of
mnemonic-level interoperability. Parity holds only when the **same xi seed** is
fed to both engines.

**Account addresses = SUPPORTED (derivation parity; no on-chain activation).**
`AccountAddress(pub)` and `Bech32Address(pub, hrp)` derive a Cosmos account
address from a 1952-byte ML-DSA-65 public key using the SDK's **own** code — no
hand-rolled crypto.

- **Exact formula (read off the pinned v0.55.2 source):** the address is
  `mldsa65.PubKey.Address()`, which is
  `tmhash.SumTruncated(pubKeyBytes)` = **`SHA256(pubkey)[:20]`** — the 20-byte,
  ed25519-style legacy scheme. The SDK's own source comment says it "matches the
  convention used by ed25519 keys."
- **This is NOT the ADR-028 `address.Hash(typ, key)` double-hash.** ADR-028's
  `address.Hash` (`SHA256(SHA256(typ) ‖ key)`, 32 bytes, untruncated) is used by
  newer composite/module address types; the SDK's `mldsa65.PubKey.Address` does
  **not** route through it. We document the scheme the SDK actually wires, not
  the one the task title assumed.
- **Bech32** is produced by the SDK's own `types.Bech32ifyAddressBytes(hrp, …)`
  codec (no global `sdk.Config` needed), so any HRP works: `cosmos1…`, `osmo1…`,
  etc. The only prefix rejected is the empty string.
- **Golden (xi case 0 of `testdata/pqhd-v0.1.0/201.json`):** address
  `5081640742ee9dbd3d277b107a642979fb8d251e`, bech32(`cosmos`)
  `cosmos12zqkgp6za6wm60f80vg85epf08ac6fg7l4rnn5`. The test pins this and
  independently re-derives `SHA256(pubkey)[:20]` with the Go stdlib, so the
  golden is anchored to a computation separate from the code under test. The same
  golden is re-asserted in `adapters/cosmos-next` against v0.55.2 (same
  byte-stable address derivation — the golden was originally established
  against v0.55.1 and is unchanged under v0.55.2).

**No on-chain activation.** This is **derivation parity only**: no live Cosmos
chain activates ML-DSA-65 accounts today. These are the addresses the SDK *would*
produce for such an account, not addresses observed on any running network.

**Mnemonic-level derivation parity still = NO** (see the paragraph above): the
address parity holds only when the **same xi seed** is fed to both engines.

**Threshold multisig = SUPPORTED (native SDK wiring; no on-chain activation).**
`adapters/cosmos/multisig.go` bridges chainpq ML-DSA-65 members to the SDK's
**native** threshold multisig (`crypto/keys/multisig`,
`cosmos.crypto.multisig.LegacyAminoPubKey`). The SDK multisig is generic over
`cryptotypes.PubKey`, and the pinned v0.55.2 fork already registers
`*mldsa65.PubKey` in its amino/proto codecs and in the ante-handler gas
consumer, so this is **pure wiring over the SDK's own code — no SDK change**.

- **API:** `NewMultisigPubKey(threshold, memberPubs)` composes an ordered,
  distinct member set into a `*LegacyAminoPubKey`; `AssembleMultisig` /
  `VerifyMultisig` / `VerifyMultisigParts` collect and k-of-n–verify member
  signatures (each member named by public key, supplied in any order);
  `MultisigAccountAddress` / `MultisigBech32Address` derive the address.
- **No aggregation.** ML-DSA (FIPS 204) has no native signature aggregation, so a
  k-of-n multisig is a **collection** of independent ML-DSA-65 signatures — one
  3309-byte signature per participating signer — and the assembled blob grows
  **linearly** with the number of signers.
- **Same message, empty context.** Every member signs the **same** sign-bytes
  with the empty FIPS 204 context (what `mldsa65.PubKey.VerifySignature` uses), so
  a member signature from `SignFromSeed` / `signature.Key.Sign(msg, nil)` verifies
  here. The per-part sign-mode tag is a non-semantic SDK routing detail, not a
  claim that `msg` is a `SignDoc`.
- **The multisig address is derived from a DIFFERENT preimage than the single-key
  one above — same hash family, different input.** It is
  `LegacyAminoPubKey.Address()` = `AddressHash(m.Bytes())` =
  **`SHA256(legacy-amino bytes)[:20]`** (CometBFT's `tmhash.SumTruncated`),
  computed by the SDK's own code. Both this and the single-key address are
  truncated SHA-256 — there is **no** RIPEMD160 step — but the single-key path
  hashes the raw 1952-byte ML-DSA-65 public key, whereas the multisig path hashes
  `m.Bytes()`, the legacy-amino encoding of the `LegacyAminoPubKey` (threshold +
  ordered member pubkeys). So the address depends on both the member set **and its
  order**, and `NewMultisigPubKey` preserves caller order. Bech32 uses the SDK's
  own `Bech32ifyAddressBytes`.
- **Same gate as the single-key path:** derivation parity is still NO, and **no
  on-chain activation** — no live Cosmos chain activates ML-DSA-65 (multisig or
  single) accounts today. This is format/address wiring the SDK *would* accept,
  not anything observed on a running network.

**Vulnerabilities (isolated to the adapter submodules).** `govulncheck ./...`
reports **0 vulnerabilities in called code** and 3 in required-but-uncalled
transitive modules, identically for both `adapters/cosmos` and
`adapters/cosmos-next` (both currently pinning cosmos-sdk v0.55.2):

| ID | Module | Note |
|----|--------|------|
| GO-2025-3442 | cometbft v0.40.0 | blocksync DoS; fixed in v1.0.1. Not called by the adapter |
| GO-2023-1881 | cosmos-sdk v0.55.2 | x/crisis ConstantFee; no fix published. Not called |
| GO-2023-1821 | cosmos-sdk v0.55.2 | x/crisis chain-halt; no fix published. Not called |

These are confined to the adapter submodules' dependency graphs and do **not**
affect the core chainpq module, which does not depend on cosmos-sdk.

## Ethereum (prototype)

> **This is a smart-account PROTOTYPE, verified in Go only. It is NOT an
> Ethereum protocol change and NOT an on-chain measurement.** Read every caveat
> below before citing anything from this section.

The adapter lives in the **separate** Go module `adapters/ethereum`
(`github.com/Pantani/chainpq/adapters/ethereum`) so its `golang.org/x/crypto`
(keccak256) dependency stays out of the core chainpq `go.mod`. The core module's
`go.mod` is **unchanged** by Fase 8 (verified: identical hash, empty `git diff`).

### What it does

It signs and verifies an ML-DSA-65 (FIPS 204) signature over an EIP-712-style,
domain-separated 32-byte digest built from a minimal smart-account `Operation`:

| Field | Type | Role |
|-------|------|------|
| `ChainID` | `uint64` | EIP-712 **domain** — binds to a chain |
| `VerifyingContract` | `[20]byte` | EIP-712 **domain** — binds to a contract |
| `Sender` | `[20]byte` | signed struct — the acting account |
| `Nonce` | `uint64` | signed struct — replay protection |
| `CallDataHash` | `[32]byte` | signed struct — keccak256 of the calldata |

`VerifyOperation` simulates what a smart-account contract verifier **would**
check: recompute the digest, then `signature.Verify`. Verification runs
**entirely in Go**.

### Exact digest encoding (PROTOTYPE — not a ratified ERC)

```
digest = keccak256( 0x19 || 0x01 || domainSeparator || structHash )

domainSeparator = keccak256(
      keccak256("EIP712Domain(uint256 chainId,address verifyingContract)")
   || uint256(chainId)                 // 32-byte big-endian
   || address(verifyingContract) )     // 20 bytes, left-padded to 32

structHash = keccak256(
      keccak256("Operation(address sender,uint256 nonce,bytes32 callDataHash)")
   || address(sender)                  // 20 bytes, left-padded to 32
   || uint256(nonce)                   // 32-byte big-endian
   || callDataHash )                   // 32 bytes
```

This mirrors the EIP-712 envelope (`0x1901 || domainSep || structHash`) and
Solidity's `abi.encode` word layout, but it is a **chainpq prototype encoding**:
no wallet, no contract, and no ratified ERC implements it. It exists only to
demonstrate domain separation for this prototype.

### Self-check (throwaway, xi from `testdata/pqhd-v0.1.0/201.json` case 0)

- **Verify OK:** a signature from `SignOperation` verifies under
  `VerifyOperation`. ✅
- **Tamper fails:** flipping `Nonce` (7 → 8) makes the same signature fail with
  `chainpq.ErrVerification`. ✅
- **Domain separation:** changing `ChainID` (1 → 10) or `VerifyingContract`
  yields a **different** digest. ✅
- **Gas illustration:** `EstimateCalldataGas(1952, 3309) = 84176` gas.

### Hard limits — what is NOT true

- **EOA does not accept ML-DSA.** A traditional secp256k1/ECDSA externally-owned
  account cannot verify an ML-DSA signature. Using this library does not change
  that. ML-DSA account auth needs a smart-contract account (ERC-4337 /
  EIP-7702-style) doing the verification.
- **No native on-chain ML-DSA verification is deployed.** Verifying ML-DSA
  on-chain would require a dedicated precompile or an impractically expensive
  Solidity verifier. This is no longer merely *absent*: **EIP-8051** ("Precompile
  for ML-DSA signature verification", Status **Draft**) proposes exactly such a
  precompile — and, as currently drafted, it is **favorable** to chainpq. It
  targets **ML-DSA-65 (NIST category 3) and ML-DSA-87 (category 5)** at
  provisional precompiles `0x25` (ML-DSA-65) and `0x26` (ML-DSA-87), and
  **explicitly excludes ML-DSA-44** ("Category 2 (ML-DSA-44) is left out on
  purpose"). Crucially it uses the **compressed FIPS 204 encodings** — `pkEncode`
  (Algorithm 22) and `sigEncode` (Algorithm 26) "without any expansion or
  precomputation" — i.e. the **1952-byte ML-DSA-65 public key chainpq already
  emits**, not an expanded key. It runs `ML-DSA.Verify` (FIPS 204 Algorithm 3)
  with an **empty context** over a message of **exactly 32 bytes**, which maps to
  `signature.Verify(derivation.MLDSA65, pub, msg32, sig, nil)`. Hashing a longer
  message down to 32 bytes with keccak256 is part of **EIP-7932** ("Secondary
  Signature Algorithms"), which EIP-8051 requires, not of the precompile itself.
  So chainpq's ML-DSA-65 key format already matches EIP-8051's
  encoding; the only remaining blocker is that EIP-8051 is **Draft and
  unshipped** — nothing is live on any Ethereum network today — so this adapter
  makes no on-chain claim. (A separate proposal, **EIP-8355** — "Precompiles for
  ML-DSA Verification", Draft — adds precompiles for *all three* parameter sets at
  `0x12`/`0x13`/`0x14` using the same standard FIPS 204 encodings, with vectors for
  each set. Its input order differs from EIP-8051's, and it was declined for
  inclusion in the Hegotá fork (checked 2026-12-15). **EIP-8052** is a *different*
  scheme — Falcon-512, not ML-DSA. The adapter remains tracking-only and is not
  re-pointed until an EIP reaches Review/Last Call.) See
  [EIP-8051](https://eips.ethereum.org/EIPS/eip-8051) and
  [EIP-8355](https://eips.ethereum.org/EIPS/eip-8355).
- **The gas number is calldata-ONLY.** `84176` = `(1952 + 3309) × 16` using the
  EIP-2028 nonzero-byte rate as a conservative upper bound. It is the cost of
  **carrying** the pubkey + signature as transaction input. It **excludes** the
  cost of the (undeployed) ML-DSA verification opcode/precompile and all other
  execution. It is **not** a real total gas figure and was **not** measured on
  any EVM — it only illustrates why ML-DSA's large artifacts are expensive to put
  on-chain.
- **ERC-8499 is a different scheme.** ERC-8499 defines BIP-39-based derivation for
  **SLH-DSA** (hash-based) keys via HKDF-SHA512. chainpq derives **ML-DSA** keys
  via **PQHD v0.1.0** (BIP-85 over a hardened BIP-32 path). This adapter neither
  implements nor claims interoperability with ERC-8499. (An **adjacent**
  Ethereum ERC — ERC-8517 — is also out of scope here; its precise scope is
  not re-stated here. If you need to cite it, fetch the primary spec.)
- **No consensus/validator compatibility is implied.** Nothing here touches
  Ethereum consensus, validators, or the protocol.

### Vulnerabilities

`govulncheck ./...` in the `adapters/ethereum` submodule reports **no
vulnerabilities**. The only dependencies are `golang.org/x/crypto` (keccak256)
and its transitive `golang.org/x/sys`; **go-ethereum is not pulled in**.

## Substrate / Polkadot (prototype)

> **This is a signed-extrinsic PROTOTYPE, verified in Go only. It is NOT a
> Substrate/Polkadot protocol change and NOT an on-chain measurement.** Read
> every caveat below before citing anything from this section.

The adapter lives in the **separate** Go module `adapters/substrate`
(`github.com/Pantani/chainpq/adapters/substrate`) so its `golang.org/x/crypto`
(blake2b — Substrate's native blake2-256 hash) dependency stays out of the core
chainpq `go.mod`, exactly as the Ethereum adapter isolates keccak256. The core
module's `go.mod` is **unchanged** by this adapter (verified: identical hash,
empty `git diff`).

### What it does

It signs and verifies an ML-DSA-65 (FIPS 204) signature over a Substrate-style
signed payload built from a minimal `Operation`:

| Field | Type | Role |
|-------|------|------|
| `GenesisHash` | `[32]byte` | additional-signed — binds to a chain |
| `SpecVersion` | `uint32` | additional-signed — binds to a runtime spec |
| `TransactionVersion` | `uint32` | additional-signed — binds to a tx version |
| `Signer` | `[32]byte` | opaque `AccountId32` (not derived, not SS58) |
| `Nonce` | `uint32` | signed extension — replay protection |
| `Tip` | `uint64` | signed extension — tip to the block author |
| `MortalityEra` | `[2]byte` | fixed 2-byte stand-in for the SCALE `Era` |
| `BlockHash` | `[32]byte` | signed extension — mortality checkpoint |
| `CallHash` | `[32]byte` | blake2-256 of the SCALE-encoded call |

`VerifyOperation` recomputes the digest and calls `signature.Verify`.
Verification runs **entirely in Go**.

### Exact digest encoding (PROTOTYPE — not a real extrinsic)

The payload concatenates the fields in signed-payload order, with every integer
**little-endian** per the SCALE codec (whose name is literally "Simple
Concatenated Aggregate **Little-Endian**"):

```
payload =  GenesisHash                 // 32 bytes
        || u32_le(SpecVersion)         //  4 bytes
        || u32_le(TransactionVersion)  //  4 bytes
        || Signer                      // 32 bytes (opaque AccountId32)
        || u32_le(Nonce)               //  4 bytes
        || u64_le(Tip)                 //  8 bytes
        || MortalityEra                //  2 bytes
        || BlockHash                   // 32 bytes
        || CallHash                    // 32 bytes
                                       // = 150 bytes total

digest  =  payload                     if len(payload) <= 256
        =  blake2_256(payload)         if len(payload) >  256
```

The `> 256` rule mirrors `sp_runtime`'s `SignedPayload`, which signs the raw
payload when its SCALE encoding is ≤ 256 bytes and `blake2_256(payload)` when it
is longer (confirmed against the `sp_runtime` docs and the independent
`polkadart` implementation, which uses the identical threshold). **Honesty
caveat:** because this prototype carries a fixed 32-byte `CallHash` instead of
the full call, a real `Operation`'s payload is **always 150 bytes**, so the
blake2-256 branch is **never** taken for any `Operation` — it is retained to
mirror the rule and is exercised by a test over a synthetic 257-byte payload. A
real extrinsic embeds the full call and routinely exceeds 256 bytes.

### Self-check (xi from `testdata/pqhd-v0.1.0/201.json`)

- **Golden digest:** `Digest(baseOp)` equals a 150-byte payload assembled
  **independently** (python3 `-I`, SCALE little-endian layout). ✅
- **Domain separation:** mutating **any** of the 9 fields changes the digest. ✅
- **Verify OK / tamper fails:** a signature from `SignOperation` verifies under
  `VerifyOperation`; a mutated op, signature, or public key fails with
  `chainpq.ErrVerification`. ✅ (9 xi cases)
- **>256 rule:** `blake2_256` of a 257-byte payload matches an independently
  computed `hashlib.blake2b(digest_size=32)` vector. ✅
- **Size illustration:** `EstimateExtrinsicBytes(1952, 3309) = 5261` bytes vs
  `EstimateExtrinsicBytes(32, 64) = 96` bytes for sr25519.

### Hard limits — what is NOT true

- **No ML-DSA `MultiSignature` variant.** Substrate's `MultiSignature` enum has
  exactly `Sr25519`, `Ed25519`, and `Ecdsa`. There is **no** ML-DSA variant, so
  an ML-DSA signature **cannot** be injected into an extrinsic without a runtime
  / type change (a new `MultiSignature` variant or a custom `SignedExtension`).
  Importing this library performs no such change.
- **No native on-chain ML-DSA verification.** Polkadot and Kusama have **no**
  deployed ML-DSA verification today. Verifying ML-DSA on-chain would require a
  runtime upgrade adding a pallet / host function, or a smart contract
  (pallet-contracts / ink!, or the Frontier EVM). This adapter makes **no**
  on-chain claim.
- **The payload is a prototype, not a real extrinsic.** It carries a fixed
  `CallHash` instead of the full SCALE-encoded call and a fixed 2-byte `Era`, so
  no node can decode it and no wallet produces it. It models the signed-payload
  layout; it is not interoperable with any live chain.
- **No derivation or address parity.** `Signer` is an **opaque** 32-byte id.
  This adapter does **not** derive it from a key, does **not** build an
  `AccountId32` from an ML-DSA public key, and does **not** encode/decode SS58
  addresses.
- **The size number is a byte count, not weight.** `5261` = `1952 + 3309` is the
  footprint of carrying the public key and signature; it is **not** a transaction
  weight or fee and was **not** measured on any chain. It only illustrates how
  much larger ML-DSA's artifacts are than sr25519's 96 bytes.
- **No consensus/validator compatibility is implied.** Nothing here touches
  Substrate/Polkadot consensus, validators, GRANDPA/BABE, or the runtime.

### Vulnerabilities

`govulncheck ./...` in the `adapters/substrate` submodule reports **no
vulnerabilities**. The only dependencies are `golang.org/x/crypto` (blake2b) and
its transitive `golang.org/x/sys`; **no Substrate/Polkadot SDK is pulled in**.

## Solana (prototype)

> **This is a verifier-program PROTOTYPE, verified in Go only. It is NOT a
> Solana protocol change and NOT an on-chain measurement.** Read every caveat
> below before citing anything from this section.

The adapter lives in the **separate** Go module `adapters/solana`
(`github.com/Pantani/chainpq/adapters/solana`). It depends only on the Go
standard library (`crypto/sha256`) and chainpq's own `signature` package — it
pulls in **no** Solana SDK and adds **no** third-party dependency. The core
chainpq `go.mod` is **unchanged** by this adapter.

**Consuming the adapter.** The module is not published and uses a local
`replace github.com/Pantani/chainpq => ../..`. A consumer outside this
repository must add its own `replace` directive pointing at a checkout of
chainpq, or wait for a published version.

### What it does

It signs and verifies an ML-DSA-65 (FIPS 204) signature over a SHA-256,
domain-separated 32-byte digest built from a minimal verifier-program
`Operation`:

| Field | Type | Role |
|-------|------|------|
| `GenesisHash` | `[32]byte` | **domain** — binds to a cluster (its genesis hash) |
| `Program` | `[32]byte` | **domain** — binds to the verifier program id |
| `Signer` | `[32]byte` | signed struct — the acting ML-DSA authority (opaque id) |
| `Nonce` | `uint64` | signed struct — replay protection (Borsh little-endian) |
| `MessageHash` | `[32]byte` | signed struct — SHA-256 of the message/instruction payload |

`VerifyOperation` simulates what an on-chain verifier program **would** check:
recompute the digest, then `signature.Verify`. Verification runs
**entirely in Go**.

### Exact digest encoding (PROTOTYPE — not a standard)

```
digest = sha256( 0x70 || 0x71 || domainSeparator || structHash )

domainSeparator = sha256(
      sha256("ChainpqSolanaDomain(bytes32 genesisHash,bytes32 program)")
   || genesisHash                      // 32 bytes
   || program )                        // 32 bytes

structHash = sha256(
      sha256("Operation(bytes32 signer,uint64 nonce,bytes32 messageHash)")
   || signer                           // 32 bytes
   || nonce                            // 8-byte little-endian (Borsh u64)
   || messageHash )                    // 32 bytes
```

SHA-256 is the hash exposed to Solana programs by the `sol_sha256` syscall. The
`0x70 0x71` (ASCII "pq") envelope marker is a **chainpq prototype**: no program
or wallet implements this encoding, and it is **not** Solana's off-chain message
signing format (the `\xffsolana offchain` domain, an ed25519 scheme). It exists
only to demonstrate domain separation for this prototype.

### Self-check (pinned, xi from `testdata/pqhd-v0.1.0/201.json`)

- **Golden digest:** `Digest(baseOp)` is pinned to an independently computed
  SHA-256 value (`9d03dfa9…a92358`), so the encoding cannot drift silently. ✅
- **Verify OK:** a signature from `SignOperation` verifies under
  `VerifyOperation` across all 9 pinned xi seeds. ✅
- **Tamper fails:** mutating any of the five fields makes the same signature fail
  with `chainpq.ErrVerification`; a flipped signature byte or a wrong public key
  also fails. ✅
- **Domain separation:** changing any field yields a **different** digest. ✅
- **Size illustration:** `EstimateInstructionBytes(1952, 3309) = 5261` bytes;
  `FitsInSingleTransaction(1952, 3309) = false`.

### Hard limits — what is NOT true

- **Standard accounts do not accept ML-DSA.** A Solana account is an ed25519
  public key and transactions are authenticated with ed25519 checked by the
  runtime. Using this library does not change that. ML-DSA account auth would
  need an on-chain program (and a program-derived authority) doing the
  verification.
- **No native on-chain ML-DSA verification exists.** Solana has ed25519 and
  secp256k1 verification instructions but **no** ML-DSA syscall, precompile, or
  sysvar. An on-chain check would require a BPF/SBF program performing the full
  FIPS 204 verification within the compute-unit budget; no deployed program
  provides this. This adapter makes **no** on-chain claim.
- **The artifacts do not fit in one transaction.** Solana caps a whole
  serialized transaction at ~**1232 bytes**. The ML-DSA-65 public key (1952 B)
  and signature (3309 B) total **5261 bytes** — over 4× the limit — so a real
  design must stage them into on-chain accounts (buffer accounts) across
  multiple transactions before a verifier program could read them.
  `EstimateInstructionBytes` / `FitsInSingleTransaction` illustrate this; they
  are **not** compute-unit (gas) estimates and were **not** measured on any
  cluster.
- **No derivation parity / addressing.** chainpq derives xi via **PQHD v0.1.0**;
  Solana derivation is a different scheme. The `Signer` field is an opaque
  authority identifier, **not** a derived Solana address, and no mnemonic-level
  interoperability with any Solana wallet is implied.
- **No consensus compatibility is implied.** Nothing here touches Solana
  consensus, the runtime, or the protocol.

### Threshold multisig prototype

> **Same caveat as the single-key path above: verifier-program prototype,
> verified in Go only.** Uses the chain-agnostic chainpq core primitive
> ([`multisig/`](../multisig/)), not any native Solana multisig scheme.

`adapters/solana/multisig.go` layers that primitive onto this adapter's own
`Digest(op)`: several ML-DSA-65 members jointly authorize one `Operation`, and
a threshold of their signatures is checked **entirely in Go** against the same
digest the single-key path verifies.

- **API:** `NewMultisig(threshold, memberPubs)` composes an ordered, distinct
  ML-DSA-65 member set via the core primitive (errors `ErrNoMembers`,
  `ErrInvalidThreshold`, `ErrDuplicateMember`, `ErrInvalidMember`);
  `SignOperationMember`, `AssembleMultisig`, and
  `VerifyOperationMultisig[Parts]` collect and k-of-n–verify over `Digest(op)`.
  `MultisigAuthority` returns the prototype authority id.
- **No aggregation (ML-DSA, FIPS 204).** A k-of-n multisig carries **k** full
  3309-byte signatures plus every member's 1952-byte public key in the
  descriptor; the blob grows **linearly**. A 2-of-3 is 3×1952 + 2×3309 =
  **12474 bytes**, so `EstimateMultisigInstructionBytes(3, 2) = 12474`.
- **Nothing fits in one transaction.** Even a 1-of-1 is 5261 bytes against
  Solana's ~1232-byte packet limit (`MaxTransactionBytes`), so
  `MultisigFitsInSingleTransaction` is **false** for every real
  member/signer count; `MinTransactionsForMultisig(3, 2) = 11` — a 2-of-3's
  artifacts must be staged across **11** packets (into on-chain buffer
  accounts) before a verifier program could read them. These are size
  illustrations, **not** compute-unit estimates.
- **Prototype authority id (NOT a real Solana account).** `MultisigAuthority`
  returns `SHA-256("chainpq/solana/multisig" || mpk.Bytes())`. SHA-256 is the
  hash Solana exposes to programs via the `sol_sha256` syscall; the domain
  tag makes the output deliberately non-collision with a real Solana account,
  PDA, or ed25519 key. It is order-sensitive — the member order baked into
  `mpk.Bytes()` fixes it.
- **Same gate as the single-key path:** verification happens entirely in Go.
  Solana has no native on-chain ML-DSA verification today (no syscall, no
  precompile, no sysvar). A real deployment would still need an on-chain
  BPF/SBF program performing FIPS 204 verification within the compute-unit
  budget — this adapter proves nothing about that.

### Vulnerabilities

`govulncheck ./...` in the `adapters/solana` submodule reports **no
vulnerabilities**. Its only dependency is the core chainpq module (via the local
`replace`); it adds no third-party code.

## Sui

> **This is a verifier module, verified in Go only. It is NOT a Sui protocol
> change and NOT an on-chain measurement.** The adapter now reproduces Sui's
> REAL native byte formats (native-format mode, below), but it still checks
> them off-chain; read every caveat before citing anything from this section.

The adapter lives in the **separate** Go module `adapters/sui`
(`github.com/Pantani/chainpq/adapters/sui`) so its `golang.org/x/crypto`
(BLAKE2b — Sui's native transaction-digest hash) dependency stays out of the
core chainpq `go.mod`, exactly as the Ethereum adapter isolates keccak256 and the
Substrate adapter isolates blake2b. The core chainpq `go.mod` is **unchanged** by
this adapter.

**Consuming the adapter.** The module is not published and uses a local
`replace github.com/Pantani/chainpq => ../..`. A consumer outside this
repository must add its own `replace` directive pointing at a checkout of
chainpq, or wait for a published version.

### Native format (N3) — pinned to `mainnet-v1.85.3`

`native.go` and `native_multisig.go` emit Sui's **real** native byte formats,
pinned to MystenLabs/sui `mainnet-v1.85.3` (protocol 145) with SHA-256 provenance
in [`adapters/sui/testdata/sui-mainnet-v1.85.3/PROVENANCE.json`](../adapters/sui/testdata/sui-mainnet-v1.85.3/PROVENANCE.json):

- **Single-key envelope:** `0x07 ‖ signature(3309) ‖ public_key(1952)` = **5262 bytes**
  (`SerializeSignature` / `ParseSignature`).
- **Signing digest:** `Blake2b-256(intent[0,0,0] ‖ txDataBCS)` = the real Sui
  per-signature hash, where `txDataBCS` is the **caller's already-BCS-serialized
  `TransactionData`** (chainpq implements no `TransactionData` encoder).
  `SignTransaction` signs it with hedged (randomized) ML-DSA, never deterministic.
- **Address:** `Blake2b-256(0x07 ‖ public_key)` (`Address` / `AddressHex`),
  byte-identical to `experimental/suiv1853.Address` and verified against the
  Sui-CLI keystore addresses (`TestNativeAddressVectors`).
- **Upgraded weighted multisig (flag `0x03`):** `MultiSigPublicKey`
  (`Vec<(PublicKey, u8 weight)>` + `u16` threshold), the `0x03 ‖ BCS(MultiSig)`
  wire signature (`u16` bitmap, `CompressedSignature` members), the multisig
  address `Blake2b-256(0x03 ‖ threshold_le ‖ Σ(0x07 ‖ pk ‖ weight))`, and
  ≤10 members. The generic equal-weight `chainpq/multisig` primitive is NOT used
  by this path.

Verification runs **entirely in Go**. The digest, envelope, multisig address and
`0x03` blob match bytes emitted by the official Sui CLI 1.85.3
(`TestSuiCLISingleKeyVector`, `TestSuiCLIMultisigVector`).

**Sui's own verifier accepts chainpq signatures (run 2026-12-16).** The official
Sui CLI 1.86.0 (`testnet-v1.86.0`), with network access blocked, verified a
single-key envelope and two weighted multisigs signed and assembled by chainpq
over the pinned transactions. It rejected tampered signatures, signatures over
another transaction, a signer that is not the sender, a non-empty context, and a
multisig below its threshold. Earlier CLIs, 1.85.3 included, report ML-DSA-65 as
unsupported. The check is opt-in, not part of the gates:

```bash
SUI_CLI=/path/to/sui go test -tags suicli -run TestSuiCLIAccepts ./...
```

Run it from `adapters/sui`. It shows that Sui's verifier code accepts the bytes.
**Nothing was submitted to a network**, and no validator executed a transaction.
See the PROVENANCE `cli_acceptance` and `not_verified` notes.

### Illustrative prototype — what it does

It signs and verifies an ML-DSA-65 (FIPS 204) signature over a BLAKE2b-256,
intent-prefixed 32-byte digest built from a minimal verifier-module `Operation`
whose fields mirror a subset of a Sui `TransactionData`:

| Field | Type | Role |
|-------|------|------|
| `Intent` | `[3]byte` | Sui's real intent prefix (scope, version, app); {0,0,0} = TransactionData/V0/Sui |
| `Sender` | `[32]byte` | the acting account (opaque SuiAddress, not a derived address) |
| `GasBudget` | `uint64` | max gas in MIST (BCS little-endian) |
| `GasPrice` | `uint64` | reference gas price in MIST |
| `Epoch` | `uint64` | expiration epoch (minimal stand-in for `TransactionExpiration`) |
| `PayloadHash` | `[32]byte` | BLAKE2b-256 of the programmable-transaction kind (fixed-size stand-in) |

`VerifyOperation` simulates what an on-chain Move verifier module **would**
check: recompute the digest, then `signature.Verify`. Verification runs
**entirely in Go**.

### Exact digest encoding (PROTOTYPE — real intent, prototype payload)

```
digest = blake2b_256( tag || intent || payload )

tag     = "chainpq/sui/op/v1"         // 17 bytes, == OperationContext

intent  = {0, 0, 0}                   // scope=TransactionData, version=V0, app=Sui

payload =  sender                     // 32 bytes
        || u64_le(gasBudget)          //  8 bytes
        || u64_le(gasPrice)           //  8 bytes
        || u64_le(epoch)              //  8 bytes
        || payloadHash                // 32 bytes
                                      // tag + intent + payload = 17 + 91 = 108 bytes total
```

BLAKE2b-256 is Sui's native transaction-digest hash, and the 3-byte intent
prefix (`{scope, version, app}`) **is** Sui's real intent format — `{0,0,0}` is
the documented intent for signing a `TransactionData`. Integers are little-endian
to mirror BCS. **A leading `tag` (the `OperationContext` string) now prefixes the
preimage (A1):** it makes this prototype digest structurally distinct from Sui's
native `TransactionDigest` (`blake2b_256(intent || BCS(TransactionData))`, no
tag), so the two can never coincide even for equal inputs. **The payload after
the intent is a chainpq prototype encoding, NOT Sui's real BCS
`TransactionData`:** it carries a fixed-size `PayloadHash` standing in for the
full programmable-transaction kind plus a minimal gas/epoch subset. The prototype
signs this digest under the `OperationContext` FIPS 204 context, whereas the
native path uses the empty context; no wallet, SDK, or Move module produces or
accepts the prototype, which exists only to demonstrate the tagged,
domain-separated construction.

### Self-check (pinned, xi from `testdata/pqhd-v0.1.0/201.json`)

- **Golden digest:** `Digest(baseOp)` is pinned to an independently computed
  BLAKE2b-256 value (`efb0decb…628a56a7`, over the tagged 108-byte preimage, via
  `python3 -I` / `hashlib.blake2b(digest_size=32)`), so the encoding cannot drift
  silently. ✅
- **Verify OK:** a signature from `SignOperation` verifies under
  `VerifyOperation` across all 9 pinned xi seeds. ✅
- **Tamper fails:** mutating any of the six fields makes the same signature fail
  with `chainpq.ErrVerification`; a flipped signature byte or a wrong public key
  also fails. ✅
- **Domain separation:** changing any field (the intent included) yields a
  **different** digest. ✅
- **Size illustration:** `EstimateTxnBytes(1952, 3309) = 5261` bytes;
  `FitsInMaxTxnSize(1952, 3309) = true` (fits the 128 KiB default), vs Sui's
  **64-byte** ed25519 signature — the ML-DSA-65 artifacts are ~82× larger.

### Hard limits — what is NOT true

- **This adapter does not use Sui's native ML-DSA — it verifies off-chain in
  Go.** As of late 2026 Sui *has* added **native ML-DSA-65** account
  authentication (signature flag `0x07`, standalone and as a member of the
  upgraded multisig format) on **devnet** (protocol 139), **testnet**
  (protocol 143), and **mainnet** (protocol 145, live since 2026-12-09).
  That is the same FIPS 204 parameter set chainpq emits — a genuine convergence
  point. But this adapter performs its own Go-side `crypto/mldsa` check: it does
  **not** submit to, or depend on, Sui's native verifier, and makes **no**
  on-chain claim. (Historically ML-DSA was verifiable only inside a Move module;
  that is no longer the only path, but it remains the path this adapter does
  *not* take either.)
- **Native verification is live on Sui mainnet; this adapter does not reach
  it.** Mainnet moved to protocol version 145, which enables ML-DSA-65
  account signatures, on 2026-12-09 (checked that day against Sui's own
  release notes and the live protocol configuration). Natively, Sui signs the
  BLAKE2b-256 digest of its intent message under the empty FIPS 204 context
  and wraps signature and public key in its own flagged envelope; from
  protocol 145 only the upgraded multisig format accepts an ML-DSA-65
  member. The native-format mode (N3, above) now **produces** those byte
  formats — the real intent-prefixed digest (over the caller's BCS
  `TransactionData`), the `0x07` envelope, the native address, and the `0x03`
  upgraded-multisig encoding — but this adapter still **checks them in Go** and
  never submits them to, or depends on, Sui's native verifier. Sui's
  mnemonic derivation (SLIP-0010 HMAC-SHA512, master key `"ML-DSA-65 seed"`,
  path `m/94'/784'/0'/0'/<index>'`) lives in `experimental/suiv1853`, not this
  adapter, so the same mnemonic yields different keys in chainpq (PQHD) and in a
  Sui wallet unless that package is used. Mainnet
  activation does not change chainpq's status or the hard gate. Sui's own guidance
  remains that post-quantum accounts do not keep funds safe at rest yet.
  Sui's separate high-value-vault track uses hash-based
  **SLH-DSA-SHA2-128s** inside Move — a different scheme chainpq does not
  implement. This adapter neither calls the native verifier nor a Move
  module; it is Go-only.
- **The payload is a prototype, not Sui's `TransactionData`.** The intent prefix
  is real, but the bytes after it carry a fixed `PayloadHash` and a minimal
  gas/epoch subset, not a BCS-encoded `TransactionData`. No node can decode it
  and no wallet produces it.
- **The size number is a byte count, not gas.** `5261` = `1952 + 3309` is the
  footprint of carrying the public key and signature; it is **not** a gas or
  storage figure and was **not** measured on any Sui network. `MaxTransactionBytes`
  (128 KiB) is the documented default of the **configurable** `max_tx_size_bytes`
  protocol config, not a protocol constant. It only illustrates that ML-DSA's
  artifacts fit the limit yet dwarf ed25519's 64 bytes.
- **No derivation parity / addressing in *this adapter*.** This verifier
  prototype derives xi via **PQHD v0.1.0**; its `Sender` field is an opaque
  SuiAddress identifier, **not** a derived Sui address. Mnemonic-level Sui
  derivation is a **separate capability** (`experimental/suiv1853`, see below),
  which this adapter does not use.
- **No consensus compatibility is implied.** Nothing here touches Sui consensus,
  the Move VM, or the protocol.

### Threshold multisig prototype

> **Same caveat as the single-key path above: verifier-module (Move) prototype,
> verified in Go only.** Uses the chain-agnostic chainpq core primitive
> ([`multisig/`](../multisig/)), not Sui's real weighted-multisig address
> scheme.

`adapters/sui/multisig.go` layers that primitive onto this adapter's own
`Digest(op)`: several ML-DSA-65 members jointly authorize one `Operation`, and
a threshold of their signatures is checked **entirely in Go** against the same
digest the single-key path verifies.

- **API:** `NewMultisig`, `SignOperationMember`, `AssembleMultisig`, and
  `VerifyOperationMultisig[Parts]` (same shape as the core primitive, tied to
  this adapter's `Digest(op)`); `MultisigAddress` returns the prototype
  multisig address.
- **No aggregation (ML-DSA, FIPS 204).** A k-of-n multisig carries **k** full
  3309-byte signatures plus every member's 1952-byte public key in the
  descriptor; the blob grows **linearly**. A 2-of-3 is 3×1952 + 2×3309 =
  **12474 bytes** — a vivid illustration relative to Sui's 64-byte ed25519
  signature. `EstimateMultisigTxnBytes` / `MultisigFitsInMaxTxnSize`
  illustrate the size against `MaxTransactionBytes`; they are **not** a
  gas/compute estimate.
- **Prototype multisig address (NOT Sui's weighted-multisig scheme).**
  `MultisigAddress` returns
  `BLAKE2b-256("chainpq-sui-multisig-prototype-v1" || mpk.Bytes())`.
  BLAKE2b-256 is Sui's native hash. The domain tag makes the output
  deliberately **not** a Sui 0x03-flag weighted-multisig address (which
  carries per-member weights and a u16 threshold). It is order-sensitive —
  the member order baked into `mpk.Bytes()` fixes it.
- **Same gate as the single-key path:** verification happens entirely in Go.
  Sui has native ML-DSA-65 authentication (signature flag `0x07`) on mainnet
  since 2026-12-09 (protocol version 145), standalone and as a member of
  its upgraded weighted-multisig format; this prototype is **not** that
  format (unweighted members, chainpq descriptor) — it is still
  verify-in-Go only.

### Mnemonic-level key-derivation parity (separate capability)

Distinct from this verifier-contract prototype, chainpq implements **Sui's
native ML-DSA-65 key derivation** from a BIP-39 mnemonic in the root-module
package `experimental/suiv1853` (SLIP-0010 HMAC-SHA512, key string
`"ML-DSA-65 seed"`, path `m/94'/784'/account'/change'/index'`), and computes the
Sui address `Blake2b-256(0x07 ‖ pubkey)`. It is pinned to the Sui release
**`mainnet-v1.85.3`** and the fastcrypto revision that release pins (hence the
package name), and shares its SLIP-0010 walk with `experimental/nearnep649` via
`internal/slip10mldsa`. The derivation is tested against **Sui's own CLI keystore
vectors** (mnemonic → `suiprivkey` → address) and the fastcrypto SLIP-0010
vectors — **upstream vector agreement, not a verified live-Sui cross-check**, and
no upstream vector uses a non-empty passphrase. Following chainpq's
no-secret-serialization rule there is **no `suiprivkey` encoder**; the test
decodes the upstream string and compares its payload to the derived seed. It is
a **separate scheme from PQHD** (the same mnemonic yields different keys) and is
**derivation and address computation only, no on-chain activation**, under the
hard gate; it does **not** change this adapter. See
**[SLIP10-DERIVATIONS.md](SLIP10-DERIVATIONS.md#sui-mainnet-v1853)**.

### Vulnerabilities

`govulncheck ./...` in the `adapters/sui` submodule reports **no
vulnerabilities**. The only dependencies are `golang.org/x/crypto` (blake2b) and
its transitive `golang.org/x/sys`; **no Sui SDK is pulled in**.

## Aptos (prototype)

> **This is a Move-verifier-module PROTOTYPE, verified in Go only. It is NOT an
> Aptos protocol change and NOT an on-chain measurement.** Read every caveat
> below before citing anything from this section.

The adapter lives in the **separate** Go module `adapters/aptos`
(`github.com/Pantani/chainpq/adapters/aptos`). It depends only on the Go
standard library (`crypto/sha3`, in the stdlib since Go 1.24) and chainpq's own
`signature` package — it pulls in **no** Aptos SDK and adds **no** third-party
dependency. The core chainpq `go.mod` is **unchanged** by this adapter.

**Consuming the adapter.** The module is not published and uses a local
`replace github.com/Pantani/chainpq => ../..`. A consumer outside this
repository must add its own `replace` directive pointing at a checkout of
chainpq, or wait for a published version.

### What it does

It signs and verifies an ML-DSA-65 (FIPS 204) signature over a SHA3-256,
domain-separated 32-byte digest built from a minimal verifier-module `Operation`
whose fields mirror a subset of an Aptos `RawTransaction`:

| Field | Type | Role |
|-------|------|------|
| `ChainID` | `uint8` | **domain** — binds to a network (e.g. 1 = mainnet) |
| `Sender` | `[32]byte` | the acting account (opaque id, not a derived auth key) |
| `SequenceNum` | `uint64` | replay protection (BCS little-endian) |
| `PayloadHash` | `[32]byte` | SHA3-256 of the TransactionPayload (fixed-size stand-in) |
| `MaxGasAmount` | `uint64` | max gas units |
| `GasUnitPrice` | `uint64` | price per gas unit (octas) |
| `ExpirationTimestampSecs` | `uint64` | Unix-second deadline |

`VerifyOperation` simulates what an on-chain Move verifier module **would**
check: recompute the digest, then `signature.Verify`. Verification runs
**entirely in Go**.

### Exact digest encoding (PROTOTYPE — not Aptos's signing message)

```
digest = sha3_256( domainPrefix || payload )

domainPrefix = sha3_256("chainpq/aptos/op")      // 32 bytes

payload =  sender                         // 32 bytes
        || u64_le(sequenceNum)            //  8 bytes
        || payloadHash                    // 32 bytes
        || u64_le(maxGasAmount)           //  8 bytes
        || u64_le(gasUnitPrice)           //  8 bytes
        || u64_le(expirationTimestampSecs)//  8 bytes
        || u8(chainId)                    //  1 byte
                                          // = 97 bytes total
```

SHA3-256 is the hash Aptos uses for its signing-message domain prefix; it is the
NIST FIPS 202 standard, distinct from Ethereum's legacy Keccak-256. Integers are
little-endian to mirror BCS. **This is a chainpq prototype encoding, and it
deviates from Aptos's real signing message in two deliberate ways:** (1) Aptos's
domain string is `"APTOS::RawTransaction"`, not `"chainpq/aptos/op"`; and
(2) Aptos signs the bytes `sha3_256("APTOS::RawTransaction") || BCS(RawTransaction)`
**directly** with ed25519 (which hashes internally) — it does **not** wrap that
blob in an outer SHA3-256 to a fixed 32-byte digest as this prototype does. A
real `RawTransaction` also embeds a full `TransactionPayload` (not a hash). No
wallet, SDK, or Move module implements this encoding; it exists only to
demonstrate domain separation for the prototype.

### Self-check (pinned, xi from `testdata/pqhd-v0.1.0/201.json`)

- **Golden digest:** `Digest(baseOp)` is pinned to an independently computed
  SHA3-256 value (`c54b1d68…547c03a8`, via `python3 -I` / `hashlib.sha3_256`),
  so the encoding cannot drift silently. ✅
- **Verify OK:** a signature from `SignOperation` verifies under
  `VerifyOperation` across all 9 pinned xi seeds. ✅
- **Tamper fails:** mutating any of the seven fields makes the same signature
  fail with `chainpq.ErrVerification`; a flipped signature byte or a wrong public
  key also fails. ✅
- **Domain separation:** changing any field yields a **different** digest. ✅
- **Size illustration:** `EstimateTxnBytes(1952, 3309) = 5261` bytes;
  `FitsInMaxTxnSize(1952, 3309) = true` (fits the 64 KiB default), vs Aptos's
  **64-byte** ed25519 signature — the ML-DSA-65 artifacts are ~82× larger.

### Hard limits — what is NOT true

- **Accounts do not accept ML-DSA.** An Aptos account authenticates with
  ed25519, multi-ed25519, or secp256k1 (single-key / multi-key) authentication
  keys checked by the runtime. ML-DSA is **not** a native key type, and using
  this library does not change that. ML-DSA verification would only be possible
  **inside a Move module** (a smart contract doing the check), never in native
  transaction authentication.
- **No native on-chain ML-DSA verification exists.** Aptos exposes ed25519,
  secp256k1, and BLS12-381 primitives to Move, but **no** ML-DSA (Dilithium)
  verification. An on-chain check would require a Move module performing the full
  FIPS 204 verification within the gas budget; no deployed module provides this.
  This adapter makes **no** on-chain claim.
- **The digest is a prototype, not Aptos's signing message.** See the encoding
  note above: the domain string and the outer hash both differ from Aptos's real
  `sha3_256("APTOS::RawTransaction") || BCS(RawTransaction)` construction, and the
  `PayloadHash` stands in for a real `TransactionPayload`. No node can decode it
  and no wallet produces it.
- **The size number is a byte count, not gas.** `5261` = `1952 + 3309` is the
  footprint of carrying the public key and signature; it is **not** a gas or
  storage figure and was **not** measured on any Aptos network. `MaxTransactionBytes`
  (64 KiB) is the documented default of the **configurable** on-chain
  `max_transaction_size_in_bytes` gas parameter, not a protocol constant. It only
  illustrates that ML-DSA's artifacts fit the limit yet dwarf ed25519's 64 bytes.
- **No derivation parity / addressing.** chainpq derives xi via **PQHD v0.1.0**;
  Aptos key derivation is a different scheme. The `Sender` field is an opaque
  account identifier, **not** a derived Aptos authentication key, and no
  mnemonic-level interoperability with any Aptos wallet is implied.
- **No consensus compatibility is implied.** Nothing here touches Aptos
  consensus, the Move VM, or the protocol.

### Threshold multisig prototype

> **Same caveat as the single-key path above: verifier-module (Move) prototype,
> verified in Go only.** Uses the chain-agnostic chainpq core primitive
> ([`multisig/`](../multisig/)), not Aptos's native multi-ed25519 or multisig
> authentication-key scheme.

`adapters/aptos/multisig.go` layers that primitive onto this adapter's own
`Digest(op)`: several ML-DSA-65 members jointly authorize one `Operation`, and
a threshold of their signatures is checked **entirely in Go** against the same
digest the single-key path verifies.

- **API:** `NewMultisig`, `SignOperationMember`, `AssembleMultisig`, and
  `VerifyOperationMultisig[Parts]`; `MultisigAddress` returns the prototype
  multisig address.
- **No aggregation (ML-DSA, FIPS 204).** A k-of-n multisig carries **k** full
  3309-byte signatures plus every member's 1952-byte public key in the
  descriptor; the blob grows **linearly**. A 2-of-3 is 3×1952 + 2×3309 =
  **12474 bytes** against Aptos's 64-byte ed25519 signature;
  `EstimateMultisigTxnBytes` / `MultisigFitsInMaxTxnSize` illustrate the size
  against `MaxTransactionBytes`, **not** a gas estimate.
- **Prototype multisig address (NOT an Aptos authentication key).**
  `MultisigAddress` returns
  `SHA3-256("chainpq/aptos/multisig" || mpk.Bytes())`. SHA3-256 is Aptos's
  native hash. The domain tag makes the output deliberately non-collision
  with a real Aptos multi-ed25519 or multisig authentication-key derivation.
  It is order-sensitive — the member order baked into `mpk.Bytes()` fixes it.
- **Same gate as the single-key path:** verification happens entirely in Go.
  Aptos's post-quantum track targets **SLH-DSA-SHA2-128s** (AIP-137,
  hash-based), not ML-DSA, so there is no path to native on-chain
  verification of these signatures; a real deployment would need a Move
  verifier module performing FIPS 204 verification itself.

### Vulnerabilities

`govulncheck ./...` in the `adapters/aptos` submodule reports **no
vulnerabilities**. Its only dependency is the core chainpq module (via the local
`replace`); it adds no third-party code (`crypto/sha3` is in the Go standard
library).

## NEAR (prototype)

> **This is a verifier-contract PROTOTYPE, verified in Go only. It is NOT a
> NEAR protocol change and NOT an on-chain measurement.** Read every caveat
> below before citing anything from this section.

The adapter lives in the **separate** Go module `adapters/near`
(`github.com/Pantani/chainpq/adapters/near`). It depends only on the Go
standard library (`crypto/sha256`) and chainpq's own `signature` package — it
pulls in **no** NEAR SDK and adds **no** third-party dependency. The core
chainpq `go.mod` is **unchanged** by this adapter.

**Consuming the adapter.** The module is not published and uses a local
`replace github.com/Pantani/chainpq => ../..`. A consumer outside this
repository must add its own `replace` directive pointing at a checkout of
chainpq, or wait for a published version.

### Mnemonic-level key-derivation parity (separate capability)

Distinct from this verifier-contract adapter, chainpq now implements **NEP-649**'s
ML-DSA-65 key derivation from a BIP-39 mnemonic — the wallet standard NEAR
adopted (now Final) — in the root-module package `experimental/nearnep649`
(SLIP-0010 HMAC-SHA512, key string `"ML-DSA-65 seed"`, path `m/44'/397'/account'`).
The **derivation** is tested against the official NEP-649 raw-seed vectors
(`near/near-slip10`, ACVP-checked keyGen), and it renders NEAR's `ml-dsa-65:`
and `ml-dsa-65-hash:` string forms (NEP-645). This is **NEP-649 vector
agreement, not a verified NEAR-wallet cross-check**: those vectors start from
raw seeds, no published NEAR-*wallet* mnemonic → ML-DSA-65 vector exists yet,
and the end-to-end mnemonic case is a chainpq regression vector built from
independently verifiable parts. It is a **separate scheme from PQHD**: the same
mnemonic yields different keys on the two paths. It remains **derivation only,
no on-chain activation**, under the hard gate, and does **not** change this
adapter (which stays an opaque-id Go-only
prototype). See **[SLIP10-DERIVATIONS.md](SLIP10-DERIVATIONS.md#near-nep-649)**.

### What it does

It signs and verifies an ML-DSA-65 (FIPS 204) signature over a SHA-256,
domain-separated 32-byte digest built from a minimal verifier-contract
`Operation`:

| Field | Type | Role |
|-------|------|------|
| `NetworkID` | `[32]byte` | **domain** — SHA-256 of the network id ("mainnet"/"testnet") |
| `SignerIDHash` | `[32]byte` | SHA-256 of the signer's account id (opaque, not an address) |
| `PublicKey` | `[32]byte` | opaque access-key identifier (not derived, not a NEAR key) |
| `Nonce` | `uint64` | access-key nonce — replay protection (Borsh little-endian) |
| `ReceiverIDHash` | `[32]byte` | SHA-256 of the receiver's account id (opaque, not an address) |
| `BlockHash` | `[32]byte` | recent block hash (liveness/expiry anchor; opaque here) |
| `ActionsHash` | `[32]byte` | SHA-256 of the Borsh-serialized actions |

Variable-length account ids and the network id are carried as their SHA-256
hashes so the signed preimage stays a **fixed size**; `HashAccountID` and
`HashNetworkID` build those 32-byte values. `VerifyOperation` simulates what a
WASM verifier contract **would** check: recompute the digest, then
`signature.Verify`. Verification runs **entirely in Go**.

### Exact digest encoding (PROTOTYPE — not a real Borsh Transaction hash)

The preimage concatenates a chainpq domain tag and the fields, with the nonce
little-endian per the Borsh convention, then takes a single SHA-256:

```
preimage =  "chainpq/near/op"           // 15 bytes, ASCII domain tag
         || NetworkID                   // 32 bytes (sha256 of network id)
         || SignerIDHash                // 32 bytes (sha256 of signer id)
         || PublicKey                   // 32 bytes (opaque)
         || u64_le(Nonce)               //  8 bytes little-endian (Borsh u64)
         || ReceiverIDHash              // 32 bytes (sha256 of receiver id)
         || BlockHash                   // 32 bytes
         || ActionsHash                 // 32 bytes (sha256 of Borsh actions)
                                        // = 215 bytes total

digest   =  sha256(preimage)
```

SHA-256 is the hash NEAR uses for its transaction hash and is available to WASM
contracts via the `env::sha256` host function. The `chainpq/near/op` domain tag
is a **chainpq prototype**: no wallet, contract, or node implements this
encoding, and it is emphatically **NOT** the SHA-256 of a real Borsh-serialized
NEAR `Transaction` (NEAR hashes the Borsh serialization of the full
`Transaction` struct — signer id, public key, nonce, receiver id, block hash,
and the actual action list, in the order and framing the protocol defines). This
prototype hashes a fixed chainpq concatenation of opaque/hashed fields; it exists
only to demonstrate domain separation.

### Self-check (pinned, xi from `testdata/pqhd-v0.1.0/201.json`)

- **Golden digest:** `Digest(baseOp)` is pinned to an independently computed
  SHA-256 value (`15d61014…ea2fc0`, from a 215-byte preimage assembled with
  `python3 -I`), so the encoding cannot drift silently. ✅
- **Verify OK:** a signature from `SignOperation` verifies under
  `VerifyOperation` across all 9 pinned xi seeds. ✅
- **Tamper fails:** mutating any of the seven fields makes the same signature
  fail with `chainpq.ErrVerification`; a flipped signature byte or a wrong public
  key also fails. ✅
- **Domain separation:** changing any field yields a **different** digest. ✅
- **Size illustration:** `EstimateActionBytes(1952, 3309) = 5261` bytes vs
  NEAR's 64-byte native ed25519 signature (`Ed25519SignatureSize`) — roughly
  82× larger.

### The `ml_dsa_verify` host function

Since protocol version 87 (nearcore 2.14.0) a NEAR **contract** can verify
ML-DSA-65 by calling `ml_dsa_verify`; mainnet reported protocol 89 with the
function enabled on 2026-12-15. `SignMessage` and `MLDSAVerify` model it in Go,
separately from the digest prototype above:

| Host outcome | `MLDSAVerify(sig, msg, publicKey)` |
|--------------|------------------------------------|
| returns `1` | `true, nil` |
| returns `0` (well-sized input that does not verify) | `false, nil` |
| aborts with `MlDsaVerifyInvalidInput` (signature not 3309 B, or key not 1952 B) | `false`, error wrapping `ErrHostAbort` |

The host takes the **full message** with the **empty context**; the caller must
not pre-hash. `TestHostVector` runs the known-answer vector from nearcore 2.15.1's
own host tests through eight of their nine variations and gets the same outcome
each time. The ninth passes inputs from registers, which are not modeled. Sources
and hashes are in
[`PROVENANCE.json`](../adapters/near/testdata/nearcore-2.15.1/PROVENANCE.json).
**Re-verified 2026-12-23 against nearcore 2.15.3** (released 2026-12-20;
mainnet live on 2.15.2, protocol 89 unchanged): each of the three
PROVENANCE-pinned source files has the same SHA-256 at tag `2.15.3` as at the
pinned `2.15.1`, and the surrounding `core/parameters/src/cost.rs`,
`runtime/near-vm-runner/src/logic/{errors,logic}.rs` are byte-identical across
2.15.x too — see `re_verifications` in that same `PROVENANCE.json`. The pin
stays at `nearcore-2.15.1`.

- **A contract accepts chainpq signatures (run 2026-12-16).** A minimal contract
  in NEAR's VM (`near-vm-runner` 0.39.1, the crate version of nearcore 2.15.1)
  gave the expected outcome on 12 calls, under the mainnet configuration of both
  protocol 87 and 89. The host returned 1 for fresh chainpq signatures over
  short, empty, and 10,000-byte messages and for nearcore's own vector. It
  returned 0 for a tampered signature, another message or key, a non-empty
  context, and a pre-hashed message, and aborted with `MlDsaVerifyInvalidInput`
  on wrong lengths. `MLDSAVerify` agreed on all 12. Under protocol 86 the
  contract fails to link, as expected. The check is opt-in and needs Rust; see
  [`interop/nearvm`](../interop/nearvm/README.md).
- **Gas in that run:** about 0.6 Tgas for the whole call with a short message and
  0.77 Tgas with 10,000 bytes, contract overhead included.
- **Nothing ran on a network.** Accounts and storage were mocked.
- **Gas is not modeled.** nearcore 2.15.1 lists 540 Ggas plus 11 Mgas per message
  byte, on top of the cost of reading the inputs.
- **No replay protection.** The host binds only the message, so a contract must
  put the network, its account id, and a nonce in it.

### Hard limits — what is NOT true

- **NEAR now supports native ML-DSA-65 access keys — but this adapter does not
  use them.** As of protocol **v2.13** (NEP-645, mid-2026) NEAR accepts
  **ML-DSA-65** as a native full-access-key scheme on **mainnet**, alongside
  ed25519 and secp256k1: a user can add an ML-DSA-65 key to an existing account
  (the public key is stored on-chain as a 32-byte **SHA3-256** hash; verification
  is charged roughly an extra 100 Ggas) and then revoke the older key. That is
  the same FIPS 204 parameter set chainpq emits — a genuine convergence point.
  This adapter, however, verifies **off-chain in Go** and makes **no** on-chain
  claim; it does not build, sign, or submit a real NEAR transaction.
- **Consensus/validator signatures stay classical.** NEAR's post-quantum work
  covers account (transaction) signatures; block and chunk signatures remain
  ed25519, with post-quantum consensus targeted later. This adapter exercises
  neither — it deploys no WASM contract and calls no native verifier; its digest
  is the prototype described below.
- **The digest is a prototype, not a real Borsh Transaction hash.** It hashes a
  fixed chainpq concatenation of opaque/hashed fields after a domain tag, not the
  Borsh serialization of a real NEAR `Transaction`. No node can decode it and no
  wallet produces it; it is not interoperable with any live chain.
- **No derivation or address parity.** chainpq derives xi via **PQHD v0.1.0**
  (BIP-85 over a hardened BIP-32 path, SHAKE256 output); NEAR's own
  mnemonic → ML-DSA-65 derivation under **NEP-649** (merged late 2026) is
  SLIP-10 HMAC-SHA512 under `m/44'/397'/…` with the key string
  `"ML-DSA-65 seed"` — a different scheme, so on the PQHD path (the one
  `wallet`, the CLI, and this adapter's callers use) the same BIP-39 mnemonic
  yields DIFFERENT keys in chainpq vs. a NEAR wallet. The NEP-649 path exists
  separately in `experimental/nearnep649` (see the subsection above):
  vector-checked, not cross-checked against a NEAR wallet, and not used by
  this adapter. Bytes still cross-verify
  at the shared `xi`/public-key level (FIPS 204 agreement), but mnemonic-level
  interoperability is **not** implied. Account ids and the network id are
  carried only as SHA-256 hashes, `PublicKey` is an opaque 32-byte value, and
  this adapter does **not** derive or encode NEAR account addresses or access
  keys.
- **The size number is a byte count, not gas.** `5261` = `1952 + 3309` is the
  footprint of carrying the public key and signature as action/argument data; it
  is **not** a gas figure and was **not** measured on any NEAR network. NEAR
  enforces a `max_transaction_size` protocol-config limit on the whole
  Borsh-serialized transaction (a runtime-config value, on the order of ~1.5 MiB
  in recent protocol versions and read from the chain — not pinned here); the
  artifacts fit comfortably within that envelope, unlike Solana's ~1232-byte
  packet, so the illustration contrasts them against the 64-byte ed25519
  signature rather than a transaction-size wall.
- **No consensus compatibility is implied.** Nothing here touches NEAR
  consensus, the runtime, or the protocol.

### Threshold multisig prototype

> **Same caveat as the single-key path above: verifier-contract (WASM)
> prototype, verified in Go only.** Uses the chain-agnostic chainpq core
> primitive ([`multisig/`](../multisig/)), not a NEAR account id or access
> key.

`adapters/near/multisig.go` layers that primitive onto this adapter's own
`Digest(op)`: several ML-DSA-65 members jointly authorize one `Operation`, and
a threshold of their signatures is checked **entirely in Go** against the same
digest the single-key path verifies.

- **API:** `NewMultisig`, `SignOperationMember`, `AssembleMultisig`, and
  `VerifyOperationMultisig[Parts]`; `MultisigAccountIDHash` returns the
  prototype 32-byte account-id hash (**not** a NEAR account id; NEAR account
  ids are variable-length strings, so this adapter only ever carries their
  SHA-256 hashes, in the same form as `Operation.SignerIDHash`).
- **No aggregation (ML-DSA, FIPS 204).** A k-of-n multisig carries **k** full
  3309-byte signatures plus every member's 1952-byte public key in the
  descriptor; the blob grows **linearly**. A 2-of-3 is 3×1952 + 2×3309 =
  **12474 bytes** against NEAR's 64-byte ed25519 signature.
  `EstimateMultisigActionBytes` reports that total;
  `MultisigFitsInMaxTxnSize(members, signers, maxTxnBytes)` takes NEAR's
  **runtime-config** `max_transaction_size` as a parameter (~1.5 MiB in
  recent protocol versions) rather than pinning it, because the caller reads
  the current value from the chain.
- **Prototype account-id hash (NOT a real NEAR account id).**
  `MultisigAccountIDHash` returns
  `SHA-256("chainpq/near/multisig" || mpk.Bytes())`. SHA-256 is the hash NEAR
  exposes to contracts via `env::sha256`. The domain tag makes the output
  deliberately non-collision with a real account-id hash or access-key
  derivation. It is order-sensitive — the member order baked into
  `mpk.Bytes()` fixes it.
- **Same gate as the single-key path:** verification happens entirely in Go.
  NEAR has native ML-DSA-65 **single-key** access keys on mainnet (NEP-645
  Final, nearcore 2.13), but **no** native k-of-n ML-DSA multisig scheme —
  this adapter is still verify-in-Go only.

### Vulnerabilities

`govulncheck ./...` in the `adapters/near` submodule reports **no
vulnerabilities**. Its only dependency is the core chainpq module (via the local
`replace`); it adds no third-party code.

## Bitcoin (prototype)

> **This is a PURELY ILLUSTRATIVE prototype, verified in Go only. Bitcoin has NO
> way to verify an ML-DSA signature today, so the output of this adapter CANNOT
> be spent on any Bitcoin network. It is NOT a Bitcoin protocol change and NOT an
> on-chain measurement.** Read every caveat below before citing anything from
> this section.

The adapter lives in the **separate** Go module `adapters/bitcoin`
(`github.com/Pantani/chainpq/adapters/bitcoin`). It depends only on the Go
standard library (`crypto/sha256`) and chainpq's own `signature` package — it
pulls in **no** Bitcoin library and adds **no** third-party dependency, exactly
as the Solana adapter does. The core chainpq `go.mod` is **unchanged** by this
adapter.

**Consuming the adapter.** The module is not published and uses a local
`replace github.com/Pantani/chainpq => ../..`. A consumer outside this
repository must add its own `replace` directive pointing at a checkout of
chainpq, or wait for a published version.

### What it does

It signs and verifies an ML-DSA-65 (FIPS 204) signature over a domain-separated
32-byte digest built from a minimal spend-authorization `Operation`:

| Field | Type | Role |
|-------|------|------|
| `NetworkMagic` | `[4]byte` | **domain** — binds to a network (e.g. mainnet `f9 be b4 d9`) |
| `PrevTxID` | `[32]byte` | the outpoint txid being spent (opaque, internal byte order) |
| `PrevVout` | `uint32` | the outpoint index within `PrevTxID` |
| `ScriptHash` | `[32]byte` | opaque stand-in for the authorized output script |
| `Amount` | `uint64` | value of the spent output, in satoshis |
| `Sequence` | `uint32` | input `nSequence` |
| `LockTime` | `uint32` | transaction `nLockTime` |

`VerifyOperation` simulates what a hypothetical on-chain verifier **would**
check: recompute the digest, then `signature.Verify`. Verification runs
**entirely in Go**.

### Exact digest encoding (PROTOTYPE — not a real sighash)

The one piece borrowed faithfully from Bitcoin is the **BIP-340 tagged-hash
construction** used throughout Taproot:

```
tagged(tag, m) = sha256( sha256(tag) || sha256(tag) || m )
```

The preimage concatenates the `Operation` fields in field order, with every
integer **little-endian** (Bitcoin's integer convention):

```
preimage =  NetworkMagic                 //  4 bytes (raw)
        ||  PrevTxID                      // 32 bytes (raw)
        ||  u32_le(PrevVout)              //  4 bytes
        ||  ScriptHash                    // 32 bytes (raw)
        ||  u64_le(Amount)                //  8 bytes (satoshis)
        ||  u32_le(Sequence)              //  4 bytes
        ||  u32_le(LockTime)              //  4 bytes
                                          // = 88 bytes total

digest   =  tagged("chainpq/bitcoin/op", preimage)   // 32 bytes
```

The tagged-hash **construction** is genuine BIP-340, but the tag string
`chainpq/bitcoin/op` is a **chainpq prototype** — it is **not** one of Bitcoin's
real tags (`TapSighash`, `TapLeaf`, `BIP0340/challenge`, …). The preimage is a
prototype field layout, **not** a legacy sighash, **not** a SegWit v0 BIP-143
sighash, and **not** a Taproot BIP-341 sighash. No node, wallet, or standard
produces or consumes this digest.

### Self-check (pinned, xi from `testdata/pqhd-v0.1.0/201.json`)

- **Golden digest:** `Digest(baseOp)` is pinned to an independently computed
  SHA-256 value (`1352a75b…36fabc06`, reproduced with `python3 -I` and
  `hashlib.sha256` over the documented tagged-hash layout), so the encoding
  cannot drift silently. ✅
- **Verify OK:** a signature from `SignOperation` verifies under
  `VerifyOperation` across all 9 pinned xi seeds. ✅
- **Tamper fails:** mutating any of the seven fields makes the same signature
  fail with `chainpq.ErrVerification`; a flipped signature byte or a wrong public
  key also fails. ✅
- **Domain separation:** changing any field yields a **different** digest. ✅
- **Wrong scheme rejected:** `signature.Key` is scheme-tagged, so `SignOperation` requires
  `key.Scheme() == derivation.MLDSA65` and rejects ML-DSA-44/87 keys with a
  wrapped `chainpq.ErrUnsupportedScheme`. ✅
- **Size illustration:** `EstimateWitnessBytes(1952, 3309) = 5261` bytes vs
  `EstimateWitnessBytes(0, 64) = 64` bytes for a BIP-340 Schnorr signature.

### Hard limits — what is NOT true

- **Bitcoin cannot verify ML-DSA, period.** Bitcoin Script is deliberately
  limited. It has `OP_CHECKSIG` for ECDSA (secp256k1) and, since Taproot, for
  BIP-340 Schnorr — but **no** opcode, precompile, or feature that verifies an
  ML-DSA signature. Importing this library does not change that.
- **On-chain ML-DSA would require a soft fork.** Adding on-chain ML-DSA
  verification would need a **new consensus opcode** introduced by a soft fork or
  a covenant construction that does **not** exist on mainnet, testnet, signet, or
  any other Bitcoin network. The live post-quantum effort —
  [**BIP-360**](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki)
  (Pay-to-Merkle-Root; earlier drafts carried the names "QuBit" and P2QRH, per
  the [proposal history](https://github.com/bitcoin/bips/pull/1670)), Draft and
  merged into the BIPs repository in 2026 — defines a new output type that commits
  **only** to a script-tree Merkle root and **removes Taproot's key-path spend**
  (the key path is what exposes an elliptic-curve public key on-chain, the
  quantum-vulnerable part), leaving room for future post-quantum spend scripts. It
  **does not itself add an ML-DSA signature-verification opcode** — BIP-360's
  own Security Considerations are explicit that the proposal **does not
  introduce a post-quantum signature scheme**, and the quantum-safe spend
  script would land in a separate, still-draft BIP (the companion
  migration-timeline proposal **BIP-361** is itself Draft; a BIP-360 co-author
  estimated a multi-year rollout). This adapter makes **no** on-chain claim.
- **The output cannot be spent.** There is no verifier, so there is no address,
  no `scriptPubKey`, and no wallet that accepts this adapter's output. Nothing it
  produces is spendable on any Bitcoin network.
- **The digest is a prototype, not a sighash.** It reuses only the BIP-340
  tagged-hash *construction* for domain separation. It is **not** a real Bitcoin
  sighash of any kind (legacy, BIP-143 SegWit v0, or BIP-341 Taproot), and the
  `Operation` fields are **opaque** identifiers — this adapter does **not** build
  or parse real scripts, outpoints, or transactions.
- **No derivation / address parity.** chainpq derives xi via **PQHD v0.1.0**;
  Bitcoin key derivation (BIP-32/44/84/86) is a different scheme. This adapter
  does **not** derive keys, build addresses, or encode output scripts, and no
  mnemonic-level interoperability with any Bitcoin wallet is implied.
- **The size number is a byte count, not weight.** `5261` = `1952 + 3309` is the
  footprint of carrying the public key and signature; it is **not** a transaction
  weight, virtual size, or fee and was **not** measured on any Bitcoin network.
  For context, Bitcoin Core policy caps a standard transaction at **400,000**
  weight units (`MAX_STANDARD_TX_WEIGHT`) and consensus caps a block at
  **4,000,000** weight units. The illustration only shows how much larger
  ML-DSA's artifacts are than a 64-byte Schnorr signature (or an ~71–72-byte
  ECDSA signature).
- **No consensus compatibility is implied.** Nothing here touches Bitcoin
  consensus, policy, or the protocol.

### Vulnerabilities

`govulncheck ./...` in the `adapters/bitcoin` submodule reports **no
vulnerabilities**. Its only dependency is the core chainpq module (via the local
`replace`); it adds no third-party code.

## Stellar (CAP-0087 host functions)

> **EXPERIMENTAL, verify-in-Go.** No contract was deployed or executed and
> nothing was submitted to a Stellar network.

The adapter lives in the **separate** Go module `adapters/stellar`. It depends
only on the Go standard library and the core chainpq module.

**Consuming the adapter.** The module is not published and uses a local
`replace github.com/Pantani/chainpq => ../..`. A consumer outside this
repository must add its own `replace` directives pointing at a checkout of
chainpq, or wait for a published version.

### What was tested

CAP-0087 adds three Soroban host functions implementing the FIPS 204 external,
pure `ML-DSA.Verify`:

| Function | Export | Public key | Signature |
|----------|--------|-----------:|----------:|
| `verify_sig_ml_dsa_44` | `c.A` | 1312 B | 2420 B |
| `verify_sig_ml_dsa_65` | `c.B` | 1952 B | 3309 B |
| `verify_sig_ml_dsa_87` | `c.C` | 2592 B | 4627 B |

- **Same verdict as the host on 45 cases.** `TestHostACVPVectors` runs the NIST
  ACVP sigVer cases (15 per parameter set, 9 valid in total) that the Soroban
  host runs in its own test suite, taken from the `rs-soroban-env` revision
  `stellar-core v30.0.0` ships. These cases are independent of chainpq and share
  none with `signature/testdata/acvp`.
- **Sizes match:** what chainpq emits is exactly the length each function needs.
- **Boundaries:** empty messages and 0- and 255-byte contexts verify; a 256-byte
  context is rejected when signing and verifying.
- **Every CAP-0087 error condition** (wrong lengths, long context, malformed
  hint, failed verification) maps to `ErrInvalidInput`, which models the host's
  single `Crypto/InvalidInput` trap.
- **A contract accepts chainpq signatures (run 2026-12-16).** A minimal contract
  in the local Soroban VM (`soroban-sdk` 30.0.0, `soroban-env-host` 30.0.1,
  protocol 30) gave the expected verdict on 36 calls, 12 per parameter set. It
  accepted fresh chainpq signatures with empty, short, and 255-byte contexts and
  with an empty message. It rejected tampered signatures, mismatched messages,
  contexts, and keys, wrong lengths, and a 256-byte context, all with
  `Crypto/InvalidInput`. `VerifySig` agreed on all 36. Nothing was submitted to a
  network. The check is opt-in and needs Rust; see
  [`interop/soroban`](../interop/soroban/README.md).
- **Cost in that run:** about 1.7, 2.6, and 4.2 million CPU instructions per call
  for ML-DSA-44, 65, and 87, against the 400 million mainnet limit recorded in
  that SDK. This estimate leaves out transaction-size costs.

Sources, revisions, and hashes are in
[`PROVENANCE.json`](../adapters/stellar/testdata/soroban-env-p30/PROVENANCE.json).

### Caveats

- **Contracts only.** Native Stellar accounts sign transactions with ed25519.
  ML-DSA authentication needs a contract, such as a custom account.
- **No replay protection.** The host binds neither network, contract, nor nonce;
  the signed message must.
- **No metering.** `VerifySig` does not model the host's CPU budget.
- **No mnemonic-level parity** with any Stellar wallet is implied.
- **Live status is an observation, not a test.** Mainnet reported protocol 30 on
  2026-12-15 through Horizon and a Soroban RPC endpoint.

### Vulnerabilities

`govulncheck ./...` in the `adapters/stellar` submodule reports **no
vulnerabilities** (Go 1.27.5, 2026-12-15). It adds no third-party code.
