# Focused review — hand-rolled BIP-32 (`experimental/pqhdv010/bip32.go`)

_Reviewed 2026-12-06 (NEXT-2 assurance). Subject: commit that replaced
`btcsuite/btcd` + `btcutil/hdkeychain` with a 135-line in-tree CKDpriv
implementation (root `govulncheck` 26 → 0). This is the **only** hand-rolled
key-combination code in chainpq, so it carries the project's whole "no
hand-rolled crypto" caveat and is the one file that materially widens the
eventual independent-audit surface._

> **Status: EXPERIMENTAL.** This review is an internal assurance artifact, not an
> independent audit. The hard gate in [ROADMAP.md](ROADMAP.md) (stable PQHD v1.0
> + third-party audit + dropping the EXPERIMENTAL marker) is unchanged; nothing
> here implies production readiness.

## 1. Scope and threat model

`bip32.go` implements exactly one BIP-32 operation: **hardened** private-child
derivation (CKDpriv with a hardened index). PQHD v0.1.0 hardens every level of
`m/83696968'/505153'/<coin>'/<scheme>'/<account>'/<index>'`, so:

- **No public-key or elliptic-curve point arithmetic is ever performed.** There
  is no CKDpub, no point addition, no base-point multiplication, no
  serialization of public keys. Hardened CKDpriv needs only HMAC-SHA512 and one
  scalar addition modulo the group order `n`.
- **All scalar arithmetic is delegated** to `decred/dcrd/dcrec/secp256k1/v4`
  (`ModNScalar`, constant-time). The in-house code contributes the BIP-32
  *wiring* (HMAC inputs, byte layout, overflow/zero rejection, index guard), not
  the field/group math.

What an attacker controls at this boundary: the BIP-39 seed (upstream of
`newMaster`) and the path levels (`coin`/`account`/`index`). The derived leaf
scalar is secret. The review therefore checks (a) correctness vs BIP-32, (b)
that no invalid/zero key can escape, (c) that no secret is leaked or left
un-wiped beyond Go's unavoidable limits.

## 2. Correctness vs BIP-32

| Step | Spec (BIP-32) | Code | Verdict |
|------|---------------|------|---------|
| Master key | `I = HMAC-SHA512("Bitcoin seed", S)`; `IL`→key, `IR`→chain code; fail if `IL ≥ n` or `IL = 0` | `newMaster`: `masterKey = "Bitcoin seed"`, `SetByteSlice(sum[:32])` returns overflow (`IL ≥ n`), `IsZero()` checks `IL = 0`; chain code = `sum[32:]` | ✅ matches |
| Seed length | 128–512 bits | `minSeedBytes=16`, `maxSeedBytes=64`; `errInvalidSeedLen` outside | ✅ matches hdkeychain's prior guard |
| Hardened data | `0x00 ‖ ser256(k_par) ‖ ser32(i)` with `i ≥ 2³¹` | `data[0]=0x00` (implicit), `data[1:33]=k_par.Bytes()`, `data[33:]=BE32(hardenedKeyStart+index)` | ✅ matches |
| Child scalar | `k_i = (parse256(IL) + k_par) mod n`; fail if `parse256(IL) ≥ n` or `k_i = 0` | `combine`: `SetByteSlice(il)` overflow ⇒ `errInvalidChild`; `ilNum.Add(kpar)`; `IsZero()` ⇒ `errInvalidChild` | ✅ matches |
| Index domain | logical hardened index must be `< 2³¹` | `deriveHardened` rejects `index ≥ hardenedKeyStart` **before** the `+hardenedKeyStart` offset, so a wrap into a *non-hardened* child number is impossible | ✅ guard is correct and ordered right |

Byte-exact confirmation: `TestIntermediatePinning` pins **every** intermediate
layer (seed → path → bip85_entropy → output → xi) against the official vectors,
and `TestVectorXi` now runs the full oracle for all three schemes — 27/27 cases
(9 × 3), asserting both `xi` byte-parity **and** `sha256(public key)` against the
pinned `public_key_sha256`. So the in-house derivation reproduces the pinned
vectors bit-for-bit, including the keygen that consumes its output.

## 3. The delegated/in-house boundary

- `ModNScalar.SetByteSlice` interprets its input big-endian and, if the slice is
  longer than 32 bytes, keeps the **first** 32 bytes (the trailing bytes are
  dropped); the returned overflow flag then reflects only that leading 32-byte
  value, so a `>32`-byte input could pass an `IL ≥ n` check even when the full
  integer is `≥ n`. This has no effect in chainpq: the *scalar* slice that
  reaches `SetByteSlice` in production is always a 32-byte HMAC-SHA512 half —
  `sum[:32]` in `newMaster`, and the `IL = sum[:32]` that `deriveHardened` passes
  to `combine` — so no truncation ever occurs and the overflow flag is an exact
  `IL ≥ n` reject. (The 16–64-byte length bound applies to the *seed*, i.e. the
  HMAC message, not to this scalar input; `FuzzCombine` deliberately feeds
  `combine` arbitrary-length `il` to exercise the truncation path directly.) The
  code uses that flag (it is not ignored) in both call sites.
- `ModNScalar.Add` and `IsZero`/`Zero` are the only group operations used; all
  are constant-time per the decred library. No field element, affine/Jacobian
  point, or modular inverse is touched in-tree. These scalar operations are
  constant-time; the one secret-dependent timing signal in the file is the early
  error return when a derived scalar overflows `n` or is zero (`newMaster` →
  `errUnusableSeed`, `combine` → `errInvalidChild`), which fires only with
  probability below 1/2^127 for valid seeds. chainpq's overall side-channel
  stance is recorded in [SECURITY.md](SECURITY.md)'s *Side-channel posture* note
  (review-established, not timing-measured).
- `k.key.Bytes()` yields the canonical 32-byte big-endian scalar, which is both
  the HMAC input `ser256(k_par)` and the leaf serialization fed to BIP-85 — one
  representation, no ad-hoc padding.

## 4. Secret handling

- `newMaster` wipes the HMAC output `sum`; chain code is **cloned**
  (`cloneBytes`) so the source buffer can be wiped independently of the retained
  node.
- `deriveHardened` wipes `sum`, the 37-byte `data` block, and the `kpar` byte
  copy via a single `defer`.
- `extKey.zero` zeroes the scalar (`ModNScalar.Zero`) and the chain code; the
  path walk (`deriveHardenedPath`) zeroes each intermediate node as soon as its
  child is derived — including the current intermediate when a *later* level
  fails, so an error unwind leaves no derived node un-wiped (only the
  caller-owned `master` is left for the caller). `combine` likewise `defer`s a
  `Zero()` of its `ilNum` scalar (which holds the `IL` half and then the child),
  and `deriveXi`/`deriveNode` wipe `k` and the BIP-85 entropy.
- No `extKey`, scalar, or chain code is logged, formatted, or returned through
  an exported type. The BIP-32 leaf never leaves the package either: `deriveNode`
  hands it to `deriveXi`, which wipes it and returns the 32-byte **xi** (the
  `SHAKE256` output) via `DeriveSeed`. That `xi` — not the BIP-32 leaf — is the
  secret the caller receives and must wipe.

**Residual limits (documented, not defects):** Go's GC may copy backing arrays
before a wipe, immutable `string` inputs (phrase/passphrase upstream) cannot be
wiped, and `ModNScalar` offers no wipe stronger than `Zero()`. These are
inherent to the runtime and already called out in the package docs; they are the
same limits the whole library operates under.

## 5. Test and fuzz coverage

- **Vectors:** `TestIntermediatePinning` (per-layer) + `TestVectorXi` (27/27 full
  oracle across schemes).
- **Error branches (unit):** `TestCombineRejectsOverflow` (`IL ≥ n`),
  `TestCombineRejectsZero` (`IL = -k_par` ⇒ child 0),
  `TestDeriveHardenedRejectsOutOfRangeIndex`, `TestDeriveHardenedPathPropagatesError`,
  `TestDeriveNodeRejectsBadSeed`.
- **Fuzzers (new, this change — `bip32_fuzz_test.go`, white-box):**
  - `FuzzDeriveNode` drives `newMaster → deriveHardened → combine` over an
    arbitrary seed and three path levels. Invariants: never panics; never
    returns bytes alongside an error; on success the leaf is exactly 32 bytes, a
    `ModNScalar` that does **not** overflow `n` and is **nonzero** (i.e. a valid
    private key), and derivation is deterministic.
  - `FuzzCombine` drives the scalar add directly: never panics for any `Il`
    length or parent scalar; only ever fails with `errInvalidChild`; on success
    the child is nonzero. The success-path cross-check re-applies the same
    `ModNScalar.SetByteSlice` + `Add` that `combine` uses — so it shares
    `combine`'s first-32-byte truncation and is a *consistency* check, not an
    independent oracle: for an `Il` longer than 32 bytes both sides drop the
    trailing bytes identically. In production `Il` is always exactly 32 bytes, so
    this limit is moot there; the byte-parity oracle that is genuinely
    independent of `combine` is `TestVectorXi` (pinned vectors).
  - Both ran clean for 20 s (6.2M and 8.3M executions, 0 crashers); a seed
    corpus is persisted under
    `experimental/pqhdv010/testdata/fuzz/FuzzDeriveNode/` and `.../FuzzCombine/`.

## 6. Verdict and audit note

The in-house CKDpriv is a faithful, minimal implementation of hardened-only
BIP-32: it matches the spec step-for-step, rejects exactly the cases BIP-32
marks unusable, delegates all arithmetic to a constant-time reviewed library,
reproduces the pinned vectors bit-for-bit, and now has both error-branch unit
tests and invariant fuzzers over the scalar path. No correctness or secret-leak
issue was found. The review did tighten two best-effort wipes it surfaced — the
`ilNum` scalar in `combine` and the current intermediate node when a path level
fails are now zeroed on the error/return paths (§4) — neither a bug, both
defense-in-depth consistent with the rest of the package.

This does **not** substitute for the independent audit the hard gate requires.
When that audit happens, `bip32.go` is the single highest-value file to put in
front of it — it is the only hand-rolled key-combination code in chainpq, and
the `btcd` removal traded a larger-but-reviewed dependency for a smaller
in-house surface. Keep this file, its vectors, and its fuzzers in lockstep with
any PQHD re-pin.
