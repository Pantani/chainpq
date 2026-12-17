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
- **Second derivation path (`experimental/nearnep649`):** the NEP-649 package
  handles the same inputs as the PQHD path (mnemonic, passphrase, the 64-byte
  BIP-39 seed) and adds secrets of its own: the SLIP-0010 node key and chain
  code at every path level, and the 32-byte `xi` it derives. The same no-leak
  rules apply: none of them reaches an error, log, `String()`, or
  serialization; the BIP-39 seed and each intermediate node are wiped
  best-effort; `DeriveKey` wipes the `xi` once the key is built, while an
  `xi` returned by `DeriveSeed` / `DeriveMLDSA65Seed` is the caller's to
  protect and wipe. The package is **not** reachable through `wallet` or the
  CLI, so only code that imports it directly takes on this surface. One
  mnemonic now leads to two unrelated keys (PQHD and NEP-649); record which
  path produced a key. The path is unaudited and sits under the same hard
  gate.
- **Key material inside the standard library:** `Destroy` wipes what chainpq
  itself holds (the retained `xi`) and drops its reference to the backend
  key. It cannot reach inside `crypto/mldsa`: the backend private key keeps
  the seed and the expanded secret in unexported fields and exposes no wipe
  method, and open upstream Go issues (golang/go#81795, #81975) record that
  `GenerateKey` and `NewPrivateKey` currently allocate the private key twice
  and copy it. Those copies stay in process memory until the garbage
  collector reclaims them and the memory is reused. `Destroy` therefore ends
  chainpq's use of a key; it does not erase the key from the process.
- **Lattice cryptanalysis (statement of 2026-11-30):** ML-DSA rests on
  module-lattice problems. On 2026-11-30 the Cryptography Incident Review
  Group published an initial assessment of newly disclosed results whose most
  prominent claim is a quantum, quasi-polynomial-time algorithm against
  certain module-lattice problems, including some versions of Ring- and
  Module-LWE. Per that statement: no improvement was found in classical
  attacks on mainstream lattice cryptosystems; applied to ML-KEM and ML-DSA,
  the algorithm currently needs vastly more computation than the best
  previously known attacks, which are themselves far beyond practical reach;
  the speed-up is asymptotic in the ring degree, which these standards hold
  fixed at 256 while raising security through the module rank; and the
  reported attack "falls far short of compromising the current NIST
  standards". The statement also expects the attack to be improved and leaves
  open whether improvements will lower the cost of attacking the standardized
  parameter sets. It is an initial assessment of results chainpq has not
  examined and cannot evaluate (statement read 2026-12-09). For chainpq: no
  implemented parameter set is reported broken and no default changes
  (ML-DSA-65, scheme index 201, is what the convergent chains verify). The
  statement recommends the highest security level an application can
  support; ML-DSA-87 (scheme index 202) is implemented for callers who want
  it. It also recommends combining schemes built on different mathematical
  foundations and designing for replacement; chainpq cannot offer the first
  today, because the hash-based alternative, SLH-DSA (FIPS 205), is blocked
  on a standard-library `crypto/slhdsa` backend and chainpq hand-rolls no
  cryptography. Every chainpq key therefore rests on one hardness family.
  Re-read this note when the underlying results are published and reviewed.
- **One derived key per chain and per purpose (A3).** Derive a distinct key
  for each chain. The SLIP-44 `CoinType` in `derivation.Params` is the
  mechanism: a different coin type yields a different `xi` and therefore a
  different key, so nothing a caller signs for one chain is signable material
  for another. This matters most for the **raw-message signers** — Stellar's
  CAP-0087 model, NEAR's `ml_dsa_verify` host-function path, and the Cosmos SDK
  bridge — which sign whatever bytes they are handed with no adapter-imposed
  domain separation (the prototype `SignOperation` paths, by contrast, bind a
  per-adapter FIPS 204 `OperationContext`). A key used with one of those
  raw-message signers MUST NOT be reused with another signer or chain: a message
  crafted for one context could otherwise be a valid, meaningful signature in
  another. Deriving per chain keeps that cross-use impossible by construction.

## FIPS 140 modes

What chainpq supports, measured on go1.27.4:

- **Default build** and **`GODEBUG=fips140=on`**: supported.
- **`GOFIPS140=v1.26.0`** (the frozen, CMVP-validated module that includes
  ML-DSA): supported for `signature` and `wallet`. Only the ML-DSA primitive
  runs inside the validated module; nothing else here is validated.
- **`GOFIPS140=v1.0.0`**: ML-DSA is unavailable (that module predates it), so
  key construction returns `chainpq.ErrMLDSAUnavailable`.
- **`GODEBUG=fips140=only`**: **not supported.** That mode rejects every
  non-approved algorithm and parameter, and chainpq needs three:
  - BIP-39 seed derivation is PBKDF2 with the salt `"mnemonic" + passphrase`.
    The mode rejects salts shorter than 128 bits, so derivation fails for any
    passphrase under 8 bytes (including the empty one) and would succeed for a
    longer one. Wallet behavior that depends on passphrase length is not a mode
    chainpq can stand behind, and the salt is fixed by BIP-39.
  - The keyring derives its key with Argon2id and seals with
    XChaCha20-Poly1305; neither is an approved algorithm.

  chainpq does not work around these: doing so would change the derived keys
  or the keyring format.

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
- **BIP-39 mnemonic validation** (`mnemonic`): the reverse direction.
  `wordsToIndices` looks each word up in a Go map, whose hashing and probing
  depend on the word, and stops at the first unknown one; `writeIndex` branches
  on the bits of each index; and the checksum comparison returns early on a
  mismatch. It runs on every `Validate` and every wallet restore, so it handles
  valid, secret mnemonics.
- **Hardened BIP-32 derivation** (`experimental/pqhdv010/bip32.go`): `newMaster`
  and `combine` take an early error return (`errUnusableSeed` / `errInvalidChild`)
  when a derived scalar overflows the group order `n` or is zero. These are the
  standard BIP-32 reject cases; they fire only with probability below 1/2^127 for
  valid seeds, so the timing signal is confined to that negligible error path.

This posture is established by code review (see
[ASSURANCE.md §2](ASSURANCE.md#2-bip-32-focused-review-2026-12-06)) **and**, since
2026-12-09, by a dudect-style statistical timing measurement of the full
derivation path (`make test-timing`; see
[ASSURANCE.md §3](ASSURANCE.md#3-derivation-timing-measurement-2026-12-09)):
timing two distinct fixed secrets through `DeriveMLDSA65Seed` shows them
statistically indistinguishable (Welch `|t| ≈ 0.1–1.2`, well below the `|t| > 10`
leak threshold), so no secret-content-dependent timing is detectable. That
measurement is evidence against a gross data-dependent-timing bug only; no claim
of resistance to a physical side-channel (power, electromagnetic, or cache-timing)
attacker is made.

## Signing randomness (hedged, non-deterministic)

chainpq always signs with fresh per-signature randomness (the FIPS 204
**hedged** default). The same key, message, and context therefore produce a
**different** signature on every call. This is expected and does not weaken the
signature: ML-DSA signature validity is defined by the verifier, not by
reproducibility of the signer's output.

Hedged signing is chainpq's **choice**, not a backend limitation. The Go
`crypto/mldsa` backend offers three signing paths:

- `PrivateKey.Sign` — hedged. It draws its own randomness and ignores the
  reader argument, which is why handing it a fixed reader does not make it
  reproducible.
- `PrivateKey.SignDeterministic` — the FIPS 204 deterministic variant
  (`rnd = 0^32`), byte-reproducible for the same key, message, and context.
- External-mu signing — either method, given `crypto.MLDSAMu`, signs a
  pre-hashed message representative `mu` instead of the message.

`signature.Key.Sign` calls the hedged path only. chainpq's public API exposes
neither deterministic nor external-mu signing; the deterministic method is
called in tests only, to check signing against known answers.

> **Correction (2026-12-09).** Earlier revisions of this section said the
> backend had no deterministic signing path. That was wrong: the check behind it
> only passed a constant reader to `PrivateKey.Sign` and never tried
> `SignDeterministic`.

Implications:

- **Interoperability is unaffected.** A signature from any conformant ML-DSA
  implementation verifies under chainpq and vice versa; byte-identical output was
  never required for interop (keys are identical and signatures cross-verify).
- **Dependence on the system CSPRNG.** The per-signature hedge is only as good
  as the randomness source behind it. A degraded RNG weakens the hedge but does
  **not** expose the private key — ML-DSA stays secure even under the
  deterministic `rnd = 0^32` variant — so this is a defense-in-depth property,
  not a key-recovery risk.
- **Hedged is the conservative default.** Hedged signing is generally preferred
  over deterministic for resistance to fault and side-channel correlation, so it
  fits chainpq's threat model. The cost is that chainpq offers no
  reproducible-signature feature.
- **Signing is checked against known answers.** Because the hedged output is not
  reproducible, the test suite reaches the backend's deterministic method
  directly and compares it byte-for-byte with pinned third-party seed-keyed
  signing vectors for ML-DSA-44/65/87 (including the external-mu path), then
  verifies each message-based result through `signature.Verify`. The vectors come
  from C2SP Wycheproof and from NIST's seed-carrying ACVP **sigGen** set.
  See [COMPATIBILITY.md](COMPATIBILITY.md).
- **No secret leakage.** Signing emits no secret material on any path (see the
  threat-model notes above).

## Copy protection is a vet check, not a compiler guarantee

`wallet.Wallet` and `signature.Key` carry a no-copy marker that makes
`go vet -copylocks` (and the linters that run it) report a value copy such as
`fmt.Printf("%v", *w)`. `go build`, `go run`, and `go test` do **not** reject
that code, and the redacting `Format`/`String` methods have pointer receivers,
so a copied value is formatted by reflection. Both types therefore keep their
secret reachable only through a closure (`Wallet` to wipe the retained `xi`,
`Key` to reach the backend private key), never through a slice or pointer
field. `fmt` prints a func as an address under every verb; it follows a slice
always, and it follows a nested pointer under the verbs a pointer does not
support (`%s`, `%q`). Regression tests format a `Wallet` value and a `Key`
value with eight verbs and assert that neither `xi` nor the backend key
appears. Run `go vet` on code that handles these types: a copy still leaves two
handles sharing one secret, so `Destroy` on one does not retire the other.

## Best-effort memory wiping caveat

chainpq zeroes intermediate secret buffers where it can. All packages (wallet,
derivation, BIP-32, and the BIP-39 `mnemonic` encoder) clear secrets through one
centralized package, `internal/wipe` (`Bytes` for buffers, `Ints` for BIP-39
word indices), whose functions sit behind a `//go:noinline`
boundary with a trailing `runtime.KeepAlive`, discouraging the compiler from
eliminating the zeroing stores as dead; neither directive is a language-level
guarantee that the stores are retained — so **this is still best-effort only.**
Go's garbage collector may copy or relocate values before
they are wiped, slices may be reallocated, immutable `string` inputs (phrase and
passphrase) cannot be wiped at all, and the runtime does not guarantee that a
secret is removed from all memory. Do not rely on wiping as a security
guarantee; treat the host memory as potentially compromised for anything
protecting real value.

**What wiping actually covers (N4).** The `internal/wipe` calls scrub the
byte-slice copies chainpq itself allocates on the heap: the BIP-39 seed, the
BIP-32 node keys and chain codes, the intermediate `k`, the BIP-85 entropy, the
returned `xi`, the keyring DEK, and the sealed plaintext after decryption. Two
limits are worth naming explicitly:

- **Scalar stack copies are not scrubbed.** The BIP-32 child scalar
  (`secp256k1.ModNScalar`) is returned by value, so transient copies live in
  stack frames that chainpq does not zero; only the stored `extKey.key` is wiped,
  via `extKey.zero` (see `experimental/pqhdv010/bip32.go`, finding N5). The same
  caveat applies to any value-typed secret the Go runtime may copy.
- **BIP-39 word indices add no protection.** `wipe.Ints` clears the `[]int` of
  word indices for consistency, but it protects nothing on its own: the same
  information is already present in the words slice and in the immutable phrase
  `string`, neither of which can be fully wiped. It is kept so no secret-derived
  buffer is left deliberately un-zeroed, not because it closes a real exposure.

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
