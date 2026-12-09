# Security — chainpq

**Status: EXPERIMENTAL. Do not use chainpq to protect real funds or production
keys.** chainpq is an interoperability laboratory for post-quantum wallet
derivation. It has **not** been independently audited and is **not**
production-ready. Its ML-DSA primitive runs inside the CMVP-validated Go
Cryptographic Module (FIPS 140-3 certificate #5581, which covers ML-DSA and
ML-KEM) when built with `GOFIPS140=v1.26.0` on a toolchain carrying the
validated module — but that validation covers the primitive only. chainpq's own
derivation, wallet, and secret handling are neither FIPS-validated nor audited;
using a standard-library cryptographic primitive (`crypto/mldsa`) does not make
the surrounding system validated or audited.

The derivation scheme chainpq targets is the **PQHD v0.1.0 draft**, which the
authors state is non-final and must not protect real assets before v1.0. The
derived keys, paths, and byte layout may change between draft revisions.

## In scope

- Correct, spec-matching BIP-39 mnemonic handling and PQHD v0.1.0 derivation of
  ML-DSA-65 (FIPS 204) signing keys.
- Keeping all secret material (mnemonic, passphrase, BIP-39 seed, intermediate
  derivation bytes, private key, and the 32-byte `xi`) out of logs, error
  values, `String()`/`GoString()` renderings, struct-tag serialization, and
  examples.
- Deterministic restoration: the same inputs always reproduce the same public
  key; changing coin type, account, index, passphrase, or scheme changes it.
- Parity with the pinned official BIP-39 and PQHD v0.1.0 test vectors.

## Out of scope

- Implementing ML-DSA, ML-KEM, SLH-DSA, or any cryptographic primitive from
  scratch — chainpq delegates to vetted libraries only.
- ML-KEM / key establishment (signatures only), SLH-DSA, and native signature
  aggregation. (k-of-n threshold multisig IS wired — on Cosmos via the SDK's
  native scheme, and on Sui / Aptos / NEAR / Solana via the chainpq core
  `multisig/` primitive; see [COMPATIBILITY.md](COMPATIBILITY.md). ML-DSA
  (FIPS 204) has
  no native signature aggregation, so a k-of-n multisig is a collection of
  independent ML-DSA signatures that grows linearly with the number of
  signers — true aggregation remains out of scope.)
- A universal cross-chain address format.
- Changing or activating a post-quantum scheme inside the Ethereum, Bitcoin,
  Cosmos, or CometBFT protocols. Integration is not protocol activation: a
  network accepts a new signature only when its own consensus and verification
  rules do.
- Consensus signatures (BLS / leanXMSS).
- At-rest encryption of exported keys (chainpq performs no automatic private-key
  serialization; any future export must be explicit and encrypted, never JSON
  plaintext).

## Threat model notes

- **Trust boundary:** callers supply the mnemonic and passphrase; chainpq treats
  them as secret and never emits them. The exported API surface is deliberately
  minimal, and backend cryptographic internals stay unexported behind the
  `signature` wrapper.
- **No secret in any output:** error messages use the stable sentinels in the
  root package and carry no secret material; verification failures reveal
  nothing that could aid forgery.
- **Deterministic derivation is a double-edged property:** anyone with the
  mnemonic, passphrase, and parameters reproduces the keys. Protect those inputs
  with the same care as the private key itself.
- **Draft-derivation risk:** because PQHD v0.1.0 is a draft, two wallets that
  agree on the signature algorithm but derive differently will produce different
  keys. Interoperability depends on agreement about derivation, not just the
  scheme.
- **Alternate derivation paths (`experimental/nearnep649`, `experimental/suiv1853`)
  carry the same secret surface as PQHD.** These SLIP-0010 HMAC-SHA512
  derivations share one core (`internal/slip10mldsa`) and handle the same
  secrets — the BIP-39 seed, every SLIP-0010 node key and chain code, and the
  returned 32-byte `xi`. Each node key and chain code is wiped best-effort as
  soon as its child is derived; the BIP-39 seed is wiped after use; the returned
  `xi` and signing key are the caller's to protect. As everywhere in chainpq, no
  secret is logged, returned in an error, `String()`-formatted, or serialized —
  in particular the Sui package has **no `suiprivkey` encoder**, since that
  string embeds the 32-byte seed. The SLIP-0010 ML-DSA extension these paths
  follow is a draft, so the draft-derivation risk above applies to them too.
  Neither path is reachable through `wallet` or the CLI, so it adds no secret
  surface to the high-level handle or the keyring.
- **Large signatures:** ML-DSA-65 uses a 1952-byte public key and 3309-byte
  signature; this affects transaction size, gas, blocks, and networking in any
  integration.

## Side-channel posture

chainpq's hot-path secret arithmetic is constant-time, but its code is **not**
uniformly free of secret-dependent branching, and the exceptions are named here.
The hardened BIP-32 derivation delegates all secp256k1 scalar arithmetic to
`decred/dcrd/dcrec/secp256k1/v4` (`ModNScalar`), whose add / zero / compare
operations are constant-time by construction, and ML-DSA signing and
verification inherit whatever constant-time guarantees the standard-library
`crypto/mldsa` backend provides. The surrounding in-tree glue (HMAC-SHA512,
SHAKE256, fixed byte-layout assembly) does not branch on secret values. The
known secret-dependent paths are:

- **BIP-39 mnemonic encoding** (`mnemonic`): `readIndex` branches on entropy
  bits and `indicesToWords` indexes the word list with secret-derived indices.
  This is inherent to turning entropy into words.
- **Hardened BIP-32 derivation** (`experimental/pqhdv010/bip32.go`): `newMaster`
  and `combine` take an early error return (`errUnusableSeed` / `errInvalidChild`)
  when a derived scalar overflows the group order `n` or is zero. These are the
  standard BIP-32 reject cases; they fire only with probability below 1/2^127 for
  valid seeds, so the timing signal is confined to that negligible error path.

This posture is established by code review (see
[BIP32-REVIEW.md](BIP32-REVIEW.md)), **not** by a timing-measurement harness.
Adding statistical timing tests for the derivation path is on the pre-audit
hardening list, and no claim of resistance to a physical side-channel (power,
electromagnetic, or cache-timing) attacker is made.

## Signing randomness (hedged, non-deterministic)

chainpq always signs with fresh randomness drawn from `crypto/rand` (the FIPS 204
**hedged** default). The same key, message, and context therefore produce a
**different** signature on every call. This is expected and does not weaken the
signature: ML-DSA signature validity is defined by the verifier, not by
reproducibility of the signer's output.

The Go `crypto/mldsa` backend exposes **no deterministic signing path**:
`PrivateKey.Sign` stays randomized even when handed a fixed (all-zero) randomness
reader, so chainpq cannot produce the FIPS 204 canonical deterministic signature
(`rnd = 0^32`). A manual cross-check against an independent implementation
(noble-post-quantum), which *can* produce that canonical deterministic signature
and matches the NIST KAT, confirmed this; it is recorded in
[COMPATIBILITY.md](COMPATIBILITY.md).

Implications:

- **Interoperability is unaffected.** A signature from any conformant ML-DSA
  implementation verifies under chainpq and vice versa; byte-identical output was
  never required for interop (keys are identical and signatures cross-verify).
- **Dependence on the OS CSPRNG.** The per-signature hedge is only as good as
  `crypto/rand`. A degraded RNG weakens the hedge but does **not** expose the
  private key — ML-DSA stays secure even under the deterministic `rnd = 0^32`
  variant — so this is a defense-in-depth property, not a key-recovery risk.
- **Hedged is the conservative default.** Hedged signing is generally preferred
  over deterministic for resistance to fault and side-channel correlation, so the
  backend's randomized-only behavior fits chainpq's threat model. It only
  precludes reproducible-signature features and sigGen known-answer coverage (the
  committed NIST oracle is therefore sigVer-only; see
  [COMPATIBILITY.md](COMPATIBILITY.md)).
- **No secret leakage.** Signing emits no secret material on any path (see the
  threat-model notes above).

## Best-effort memory wiping caveat

chainpq zeroes intermediate secret buffers where it can. All packages (wallet,
derivation, BIP-32, and the BIP-39 `mnemonic` encoder) clear secrets through one
centralized helper, `internal/wipe.Bytes`, which sits behind a `//go:noinline`
boundary with a trailing `runtime.KeepAlive`, discouraging the compiler from
eliminating the zeroing stores as dead; neither directive is a language-level
guarantee that the stores are retained — so **this is still best-effort only.**
Go's garbage collector may copy or relocate values before
they are wiped, slices may be reallocated, immutable `string` inputs (phrase and
passphrase) cannot be wiped at all, and the runtime does not guarantee that a
secret is removed from all memory. Do not rely on wiping as a security
guarantee; treat the host memory as potentially compromised for anything
protecting real value.

## Reporting a vulnerability (responsible disclosure)

chainpq is experimental, but we take security reports seriously and ask that
you disclose them responsibly so we can protect anyone experimenting with the
library.

**How to report**

- Use GitHub's **private vulnerability reporting** for this repository
  (Security tab → "Report a vulnerability"), which opens a private advisory
  visible only to the maintainers.
- If private reporting is unavailable, contact the maintainers privately
  through the contact listed on the repository's GitHub profile. Ask for a
  secure channel before sending any sensitive detail.

**Please do not**

- Do **not** open a public GitHub issue, pull request, discussion, or social
  post for a suspected vulnerability. Public disclosure before a fix exposes
  everyone still experimenting with the draft derivation.
- Do **not** include real secrets in a report. Because chainpq derivation is
  deterministic, a mnemonic, passphrase, or seed fully reproduces the keys —
  never paste one. Use the pinned public test vectors or clearly-labeled
  throwaway values to demonstrate an issue.

**What to include**

- The affected module/package and version or commit, the Go toolchain version,
  and the platform.
- A minimal reproduction using non-secret inputs, the observed behavior, and
  the behavior you expected.
- Any assessment of impact (for example: incorrect derivation, secret leakage
  in an error/log/`String()`, a parsing crash, or a vector mismatch).

**What to expect**

- Acknowledgement of your report, typically within a few business days. This is
  a volunteer, pre-audit project, so response times are best-effort.
- A private discussion to confirm, reproduce, and assess the issue, and
  coordination on a fix and a disclosure timeline before anything is made
  public.
- Credit in the release notes or advisory for the fix, if you want it.

**Scope reminder.** chainpq has **not** been independently audited and must not
protect real funds. A report that the draft PQHD v0.1.0 derivation may change
is a known, documented property of the draft — see the status note above — not
a vulnerability. Secret leakage, incorrect spec-matching derivation, memory
unsafety, and parsing crashes on untrusted input are in scope.
