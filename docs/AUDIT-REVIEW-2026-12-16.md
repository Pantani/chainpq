# Security review against the audit brief (2026-12-16)

An internal, AI-assisted security review of chainpq that follows
[AUDIT.md](AUDIT.md) step by step: scope, claims, open observations, fixes to
re-check, and the four questions. It is **not** the independent audit the
[hard gate](ROADMAP.md#4-hard-gate-before-any-real-use) requires. The project
reviewed its own code, with a model as the reviewer, and nothing here lifts the
EXPERIMENTAL status.

## 1. Target and method

| Item | Value |
|------|-------|
| Commit | `1049d249cb0038c095e86ab2dafdbf2b8cea8a6e` (`v0.2.0-3-g1049d24`, branch `main`, clean tree) |
| Go toolchain | Not installed on the review machine. CI ran the gates on this exact commit with Go 1.27.x on ubuntu-latest and macos-latest (workflow `CI`, push run of 2026-12-16 17:35 UTC, conclusion `success`). |
| Dependencies | Root `go.sum`: `decred/dcrd/dcrec/secp256k1/v4 v4.4.1`, `golang.org/x/crypto v0.61.0`, `golang.org/x/text v0.45.0`, `golang.org/x/sys v0.51.0` (indirect). Adapters add `cosmos-sdk v0.55.2` (cosmos, cosmos-next) and `x/crypto v0.61.0` (ethereum, substrate, sui). |
| Derivation spec | PQHD v0.1.0 draft as pinned in [DERIVATION.md](DERIVATION.md#pinned-sources). Not re-fetched; vector agreement was taken from the pinned test data and the CI run. |
| Upstream source consulted | `golang/go` at commit `632ee88eebae` (2026-12-01), `src/crypto/mldsa/mldsa_fips140v1.26.go`, for claim C7. |

**Reviewed line by line (non-test Go):** `experimental/pqhdv010`, `mnemonic`,
`keyring`, `wallet`, `signature`, `internal/cli`, `internal/wipe`,
`derivation`, `internal/slip10mldsa`, `experimental/nearnep649`,
`experimental/suiv1853`, `multisig`, and the ten `adapters/<chain>` modules.
Tests were read where the brief names them as evidence, to confirm they exist
and test what they claim.

**Left out:** `interop/`, `examples/`, `e2e/`, `.claude/`, the Cosmos SDK
internals the two cosmos adapters delegate to (source not present locally),
and the ML-DSA implementation itself.

**Method limits.** This was a static review. No test, fuzzer, race detector,
`govulncheck`, or timing harness ran locally, because the machine has no Go
toolchain. Every "holds" verdict below rests on reading the code against the
standard it implements, on the named tests existing and asserting the right
thing, and on the CI run of this commit having passed those tests. Where a
claim needs a dynamic check the brief asks for (random-input comparison
against an independent implementation, 60-second fuzz runs, parallel loads),
the verdict says so.

## 2. Verdict on each claim

| ID | Verdict | Basis | Gaps |
|----|---------|-------|------|
| **C1** Derivation matches PQHD v0.1.0 | Holds, for the vector inputs | `TestVectorXi` and `TestIntermediatePinning` exist and pass in CI; `deriveXi`, `bip85Entropy`, `expandSHAKE256` implement the documented steps (`derive.go:122-131`, `shake.go:18-37`). | No comparison against an independent implementation on random inputs was run. |
| **C2** BIP-32 hardened only, rejects unusable scalars, never skips an index | Holds | `deriveHardened` rejects index ≥ 2^31, builds `0x00‖ser256(kpar)‖ser32(2^31+i)` (`bip32.go:75-82`); `combine` rejects IL ≥ n and child = 0 (`bip32.go:105-111`); `newMaster` rejects master = 0 or ≥ n (`bip32.go:65`); `deriveHardenedPath` propagates the error (`path.go:42-51`). Matches BIP-32 CKDpriv. | None found. See N5 for stack residue. |
| **C3** BIP-39 generation, validation, seed | Holds | Bit packing and checksum lengths are correct for every word count (`mnemonic.go:144-157`: entropy bytes = words·11/33·4, checksum bits = words/3). `ToSeed` NFKD-normalizes both inputs and uses the `"mnemonic"‖passphrase` salt, 2048 iterations (`mnemonic.go:83-91`). Whitespace is canonicalized before derivation in every in-tree caller. | `Validate` accepts non-canonical whitespace while `ToSeed` does not canonicalize it (N9). |
| **C4** 256 bits from `crypto/rand` | Holds | `rand.Read` into a 32-byte buffer, SHA-256 checksum byte appended, 24 indices read, buffer wiped (`mnemonic.go:60-68`, `163-173`). | The words slice and the resulting string retain the secret (N4). |
| **C5** No secret in logs, errors, `String()`, `%v`, serialization | Holds for the library; one CLI exception | Every `Errorf` in the priority 1 packages was listed; none formats a phrase, passphrase, seed, xi, KEK, DEK, or plaintext. `Wallet` and `Key` keep their secret behind closures and redact every verb (`wallet.go:66-71`, `signer.go:67-71`). The keyring does not wrap the JSON error of the decrypted payload (`keyring.go:478-482`). | The CLI echoes leftover positional arguments in a usage error (N2). `keys new` prints the mnemonic by design. |
| **C6** Verify accepts only a valid signature for scheme, key, message, context | Holds | A public key of the wrong length or not a valid encoding becomes `ErrVerification` unless the backend probe fails (`backend.go:58-67`); a signature of the wrong length or a context mismatch fails inside `mldsa.Verify` and becomes `ErrVerification` (`signer.go:170-172`). `TestACVPSigVer`, `TestCrossSchemeDoesNotVerify`, `TestTamperRejected` exist. | None found. |
| **C7** Signing is always hedged; no public path is deterministic | Holds, confirmed against Go source | `Key.Sign` calls `PrivateKey.Sign` (`signer.go:132`). In Go, that method ignores its reader argument and calls the hedged `mldsa.Sign` under `WithDataIndependentTiming` (`mldsa_fips140v1.26.go:131-145`). `SignDeterministic` appears in test files only (`grep` over non-test Go: one doc comment in `adapters/sui/native.go:43`). | None. |
| **C8** A keyring entry cannot be opened after metadata or ciphertext changes | Holds | AAD is `json.Marshal` of the parsed `Metadata`, which covers name, scheme, coin type, account, index, fingerprint, created_at (`keyring.go:283-289`, `entry.go:53-63`). Salt, nonce, and KDF parameters are not in the AAD but any change to them changes the DEK or the nonce, so the tag fails. The file name is compared with the stored name before decryption (`keyring.go:533`). | Two on-disk encodings that parse to the same `Metadata` (whitespace, key order, duplicate keys, unknown fields) share an AAD, but every consumer uses the parsed value, so they have one meaning. Unknown fields are silently ignored (see O2). |
| **C9** A tampered entry cannot force Argon2id beyond the budget | Holds, per call | `validateBlob` bounds t ∈ [1,10], m ∈ [8 MiB, 256 MiB], p ∈ [1,32] before `argon2.IDKey` (`crypto.go:177-219`); `loadInner` applies the caller budget first (`keyring.go:449-452`); the file read is capped at 1 MiB (`keyring.go:542-556`). | Worst case per call is still 10 passes over 256 MiB on 32 lanes, about 40× the default. Concurrent loads are the caller's problem, as documented. Parallel-load test not run. |
| **C10** Store never replaces another entry and survives a crash | Holds | temp file (0600, `O_EXCL`) → write → fsync → `link(2)` → remove temp → fsync dir (`keyring.go:336-411`). `link` fails with `EEXIST` on any existing name, a symlink included. `TestStoreConcurrentSameName` runs eight racing writers. | Requires hard links; a filesystem without them fails closed. |
| **C11** The keyring refuses a directory open to, or owned by, other users | Holds, with a scope caveat | `checkDir` re-stats after `MkdirAll`, rejects any group/other bit, rejects a foreign owner (`keyring.go:194-210`). Tests cover 0755/0750/0701 and a foreign uid. | Only the leaf directory is checked, `Stat` follows a symlinked `dir`, and every later operation re-resolves the path (N3). |
| **C12** Multisig needs k distinct members with valid signatures | Holds | `New` rejects duplicate public keys (`multisig.go:126`); `validateStructure` requires strictly ascending, in-range indices (`sig.go:139-154`); `Verify` checks the count and every present signature (`sig.go:105-122`). Mixed schemes are allowed by design; a key cannot match two members because key lengths differ per scheme. | `Verify(nil, …)` dereferences `pub` without a check (caller error, info). |
| **C13** Multisig parsers are strict and bound allocations | Holds | Fixed version byte, length prefixes, `countFits` bounds the pre-allocation to `remaining/8`, trailing bytes rejected, indices must be strictly ascending, `int64` comparisons before every `int` conversion (`multisig.go:184-293`, `sig.go:176-222`). CI runs the package under `GOARCH=386`. | None found. |
| **C14** `Destroy` wipes the retained seed and stops signing | Holds within the documented limits | `wipeXi` zeroes the one retained xi buffer, `key` is set to nil, `Sign`/`Verify`/`PublicKey` check for nil (`wallet.go:124-200`). The xi slice returned by `expandSHAKE256` is the same backing array the closure wipes, so no second copy exists in chainpq. | The backend private key keeps the seed and cannot be wiped (documented). `Destroy` racing with `Sign` is documented as unsupported and has no test. |

## 3. Open observations: severity

| ID | Severity | Assessment |
|----|----------|------------|
| **O2** (remainder) Entries carry no format or derivation version | **Low** (availability, not confidentiality) | `Load` already fails closed with `ErrFingerprintMismatch` after a derivation change, so no wrong key is used. The cost is operational: an operator cannot tell which build wrote an entry, and there is no migration path. Because keys change with the draft, the only migration is "decrypt with the build that wrote it, re-store with the new one", which needs the version to pick the build. Adding the field is cheap now and hard once entries exist in the wild. The loader also accepts unknown top-level fields silently (`encoding/json` default), so a future `version` field would be ignored by today's build instead of refused. See Q4. |

## 4. Re-check of the fixes (against commit `1049d24`)

| ID | Fix | Verified at | Note |
|----|-----|-------------|------|
| O1 | `Load`, `Get`, `List` refuse a file stored under another name | `keyring.go:521-537` (`readEntry`), `TestReadsRejectCopiedEntry` | The error names only the requested entry. `Get` and `List` still return unauthenticated metadata, as the brief states. |
| O2 | `Load` compares the derived fingerprint with the stored one and destroys a mismatch | `keyring.go:493-500` (`matchFingerprint`), `TestLoadRejectsFingerprintMismatch` | The stored fingerprint is AAD-bound, so a forged fingerprint fails earlier with `ErrBadPassphrase`. |
| O3 | `Store` rejects an empty KEK | `keyring.go:267-275` (`validateStoreInput`), `TestStoreRejectsEmptyKEK` | `Load` still opens such entries, as documented. |
| O4 | `mnemonic` wipes word indices and decoded entropy | `mnemonic.go:105, 129, 143, 169, 171` | Correct as far as it goes; see N4 for what it does not cover. |
| O5 | SECURITY.md lists the secret-dependent steps of validation | [SECURITY.md § Side-channel posture](SECURITY.md#side-channel-posture) | Text matches the code (`wordsToIndices` map lookup, `writeIndex` branches, early checksum return). |
| O6 | 1 MiB file cap and directory ownership check | `keyring.go:36, 542-556` (`readCapped`), `entry.go:132-134` (`marshalEntry`), `keyring.go:206` (`ownedBy`) | The read is limited by `io.LimitReader`, not by a `Stat`, so a growing file is still bounded. |
| O7 | `multisig` compiles and parses safely on 32-bit | `multisig.go:231-233` (`countFits`), `278` (`lenPrefixed`), `sig.go:210` (`readSigners`); `.github/workflows/ci.yml` "32-bit tests — multisig (386)" | `int(idx)` in `readSigners` can go negative on 32-bit for idx ≥ 2^31, but `int(idx) <= prev` then rejects it, and `validateStructure` checks the range again. |

## 5. New findings

Severity follows the brief's scale: a secret leak or correctness bug is high,
a defense gap is medium, hardening is low, residue and documentation are info.
No high-severity finding was made. Reproductions use the public Trezor test
mnemonic (`abandon ×23 art`) or synthetic files; no real secret is involved.

### Core and CLI

**N1 — Low. `--passphrase-env` silently falls back to an empty passphrase.**
`internal/cli/params.go:74-79` reads the BIP-39 passphrase with `os.Getenv`,
which returns `""` for an unset variable. A typo in the variable name, or a
shell that did not export it, derives (and with `keyring add`, permanently
seals) a wallet under the empty passphrase. The KEK path is strict about the
same mistake (`keyring_io.go:36-45`). Impact: funds sent to an address the
operator cannot reproduce with the intended passphrase, or a keyring entry
that signs with the wrong key until the fingerprint is compared by hand.
Reproduction: `echo "$M" | chainpq keys show --passphrase-env NO_SUCH_VAR`
prints the empty-passphrase fingerprint with no warning. Fix: use
`os.LookupEnv`; reject an unset variable the same way `readKEK` does, and
treat a set-but-empty value as an explicit empty passphrase.

**N2 — Low. A CLI usage error echoes leftover positional arguments.**
`internal/cli/keyring_io.go:120` and `:130` print
`unexpected extra arguments: %v` with the unparsed tokens. The brief's C5
asks about "CLI usage errors that echo arguments": an operator who pastes a
mnemonic as positional words (`chainpq keyring add primary abandon abandon …`)
gets the words echoed to stderr, which a wrapper may log. The words are
already in the shell history at that point, so the added exposure is
marginal, but the project's rule is that no secret reaches an error. Fix:
print only the count (`unexpected %d extra arguments`). The same applies to
`keyring delete`'s `refuses to delete %q` (`keyring_delete.go:41`), which
echoes the raw name before validation.

**N3 — Low. Keyring file operations re-resolve paths after the directory
check.** `checkDir` validates the leaf directory once at `Open`
(`keyring.go:194-210`), using `Stat`, which follows a symlinked `dir`. Every
later call uses path-based syscalls that resolve the path again:
`os.Open` in `readCapped` (`:543`), `os.OpenFile(O_APPEND|O_CREATE)` in
`writeAuditLine` (`audit.go:158`), `os.Link` in `publish` (`:374`),
`os.Remove` in `deleteInner` (`:631`), `os.CreateTemp` in `writeTempFile`
(`:392`). None uses `O_NOFOLLOW` or a directory file descriptor. Within the
threat model this is bounded: only the owner or root can write inside a 0700
directory, and the owner check stops a foreign directory from being
substituted. It matters when a parent directory is writable by someone else,
or when the owner's own account is partially compromised: a symlink
`<name>.json` → FIFO blocks `Load` forever, a symlinked `audit.log` makes the
keyring append JSON lines to another file of the owner's. Fix: open the
directory once with `os.OpenRoot(dir)` (Go ≥ 1.24; `Root.Link` since 1.25)
and perform every read, create, link, and remove through the `Root`, which
refuses symlink escapes; add `O_NOFOLLOW` to the entry and audit opens.
Document that the parent directories must be owner-controlled.

**N4 — Info. The O4 wipe of word indices is partly cosmetic.** In
`entropyToMnemonic` (`mnemonic.go:163-173`) the `indices` slice is wiped, but
`indicesToWords` returns a `[]string` whose headers point into the wordlist
and therefore encode the same indices; it is not wiped. The joined phrase is
an immutable string. In `validate` (`:96-107`) the normalized phrase and its
`strings.Fields` substrings are strings too. The wipe removes one copy of the
secret among several that cannot be removed. This is not a defect, but the
docs should not count it as protection. See Q3.

**N5 — Info. Scalar stack residue in `bip32.go`.** `combine` returns the
child `ModNScalar` by value (`bip32.go:108-112`) and `deriveHardened` copies
it into a new `extKey` (`:94`); the local copies are not zeroed, and `ilNum`
is. Both are 32-byte stack values that later frames usually overwrite. Same
class as the documented "best effort" caveat; listed so the independent audit
does not rediscover it.

**N6 — Info. The audit-log lock can block a completed operation.**
`writeAuditLine` takes `flock(LOCK_EX)` without `LOCK_NB` or a timeout
(`audit.go:163`, `platform_unix.go:25`) and runs after the operation
succeeded (`keyring.go:233, 435, 621`). A process holding the lock makes
`keyring add` hang after the entry is already on disk, which an operator may
read as failure and retry. Fix: `LOCK_NB` with a short bounded retry, then
drop the record as the "best effort" policy already allows.

**N7 — Info. `Validate` and `ToSeed` disagree on whitespace.**
`mnemonic.Validate` accepts tabs and repeated spaces (`normalizeWords`,
`mnemonic.go:110`); `ToSeed` follows BIP-39 and hashes the sentence as given
after NFKD (`:84`). A library caller who validates and then calls `ToSeed`
with the raw string derives a different seed than `pqhdv010.DeriveSeed`, which
canonicalizes first (`derive.go:104-106`). All in-tree callers canonicalize.
Fix: say so in the `ToSeed` doc, or export the canonicalizer.

**N8 — Info. Loader ignores unknown JSON fields.** `unmarshalEntry`
(`entry.go:141-147`) uses plain `json.Unmarshal`, so a file with extra
top-level keys, including a future `version`, loads as if they were absent.
Part of O2; fix together with it using a `Decoder` with
`DisallowUnknownFields`.

### Chain adapters (optional scope, static review only)

These modules are prototypes and source-only. Findings are about the
constructions, not about any network.

**A1 — Medium. The Sui prototype digest can coincide with the native Sui
transaction digest.** `adapters/sui/sui.go:184-186, 262-270` computes
`blake2b(op.Intent ‖ 88 fixed bytes)` with a caller-chosen `Intent`;
`native.go:86-91` computes `blake2b(TransactionIntent ‖ txDataBCS)`. With
`Intent = {0,0,0}` and an 88-byte `txDataBCS`, the two are the same bytes,
signed by the same key under the same empty context. Whether 88 bytes can be
a harmful `TransactionData` was not verified. Fix: tag the prototype digest
(`blake2b("chainpq/sui/op" ‖ …)`) or sign it under a non-empty FIPS 204
context, and pin or reject `Intent`.

**A2 — Medium. NEAR `SignMessage` can produce operation signatures.**
`adapters/near/hostfn.go:28-37` signs any message with the empty context;
`near.go:209-219` signs `Digest(op)` with the same key and context, so
`SignMessage(key, Digest(op))` verifies under `VerifyOperation`. Fix: give
`SignOperation`/`VerifyOperation` a distinct non-empty context; the host
function path must keep the empty one.

**A3 — Medium. Raw-message signers with an empty context work across
adapters when a key is reused.** `stellar.Sign` (`stellar.go:115-127`, empty
context allowed), NEAR `SignMessage`, and the cosmos signers sign caller
bytes. If one derived key is used with two adapters, `stellar.Sign(key,
ethereum.Digest(op), nil)` passes `ethereum.VerifyOperation`. Per-chain
SLIP-44 coin types prevent this only by convention; no doc states "one key
per chain". Fix: per-adapter FIPS 204 context on every `SignOperation`, and a
one-key-per-chain rule in SECURITY.md.

**A4 — Low.** The Substrate payload carries no chainpq tag
(`substrate.go:177, 244-256`); faithful to `sp_runtime`, but exposed to A3.

**A5 — Low.** Cosmos SDK private keys built from `xi` are dropped without
zeroing (`cosmos.go:208`, `cosmosnext.go:72, 82`). Test-bridge only; document
or zero the SDK key's slice if reachable.

**A6 — Low.** The cosmos verify paths do not check the signature length
before delegating to the SDK (`cosmos.go:195`, `cosmosnext.go:103`,
`multisig.go:244-255`). Check `len(sig)` and the bit-array/signature count
locally.

**A7 — Low.** `sui/native.go:151-158` `VerifyTransaction` verifies under the
public key inside the envelope and never binds it to the sender; a nil error
means "self-consistent", not "authorized by the sender". Add a sender check
or say so in the doc.

**A8 — Info.** `(*MultisigPublicKey)(nil).VerifyTransaction` panics
(`native_multisig.go:303, 344-353`); the other multisig wrappers guard nil.

**A9 — Info.** `sui.ParseSignature` returns slices aliasing the caller's
envelope (`native.go:142`, `native_multisig.go:461`).

**A10 — Info.** In aptos, near, solana, and sui the multisig partial is the
same bytes as a single-key signature over the same op; safe only while the
sender is checked against the authorizing key, which is outside these
prototypes.

**D3 — A10 per-role domain separation: schedule now vs defer to audit
(resolved 2026-12-23).** The 2026-12-23 next-steps synthesis listed **D3**
as an open decision item: schedule a context-constant change across every
adapter (so single-key and multisig-partial signatures are domain-
separated inside the chainpq envelope rather than by the caller's sender
check) — a medium-effort code change with a per-adapter test-vector bump —
**or** keep the documented caller-responsibility limit above and let the
pre-audit independent review (hard-gate item 2) decide. The resolution is
**defer to audit**, for three reasons: (1) the adapters are opt-in,
EXPERIMENTAL prototypes and the A10 contract is already documented as a
caller requirement in §7 below, (2) a new context constant across adapter
vectors is a *vectors + pin* change scoped per adapter (not a PQHD re-pin;
adapter vectors are scoped) and would touch every prototype's signing
path and every corresponding fixture file in one coordinated move, which
is work the roadmap should not spend before the audit confirms it is
needed, and (3) no primary source in the 2026-12-23 synthesis's spec
tracking showed external pressure to pre-empt it. **Pre-registered plan,
turnkey if the audit flags A10:** add a one-byte per-role tag
(`0x01 = single-key`, `0x02 = multisig-partial`) to the adapter-specific
`OperationContext` constant at the chainpq envelope layer (not at the
chain's native layer), re-emit every affected adapter's fixture file
alongside, bump the adapter's CHANGELOG with a vectors+pin note, and keep
the PQHD pin untouched. Re-open D3 only if the independent audit flags
A10 as insufficient, or a chain upstream introduces its own per-role
domain separation that chainpq would need to mirror.

**Not assessed in the adapters:** how the Cosmos SDK handles malformed input
in `VerifySignature`, `GenPrivKeyFromSeed`, and `VerifyMultisignature`.

## 6. The four questions

**Is the in-tree BIP-32 code justified?** Yes. `bip32.go` is 140 lines, does
hardened derivation only, and delegates the one arithmetic step to
`secp256k1.ModNScalar`, whose add and compare are constant time. A general
library would add point arithmetic, serialization, and dependencies chainpq
never uses, and would still need the same review of how it is called. The
file is small enough to be audited completely, its intermediate nodes are
pinned by `TestIntermediatePinning`, and it is fuzzed. Keep it; ask the
independent audit to spend disproportionate time on it.

**Are the Argon2id defaults adequate?** Yes for a wallet backup under a
strong passphrase. `t=3, m=64 MiB, p=4` is the second recommended parameter
set of RFC 9106 §4 and exceeds the OWASP minimum (`m=19 MiB, t=2, p=1`). The
limiting factor is the passphrase: at one Argon2id evaluation per guess an
attacker with the file still breaks a dictionary passphrase. Consider raising
memory towards 128–256 MiB where the host allows (the format ceiling already
permits it), stating a minimum KEK length in the CLI, and removing the
stdin-trim versus env-verbatim asymmetry so one passphrase always means one
KEK.

**Is wiping worth its complexity?** Keep it for byte buffers, drop the
pretence elsewhere. Wiping the 64-byte seed, the BIP-32 nodes, `k`, the
BIP-85 entropy, `xi`, the DEK, and the sealed plaintext removes the only
copies of those values that chainpq itself creates, at the cost of one
`defer` per buffer behind a single helper. Wiping word indices (N4) does not
change what an attacker with a memory dump learns, because the words and the
phrase string sit next to them. The mnemonic, the passphrase, and the backend
private key are out of reach by construction. State that scope in
SECURITY.md so the guarantee is not overstated.

**Should the keyring bind the derivation version, and how do entries
migrate?** Yes, now. Add `format_version` and a `derivation` identifier (for
example `pqhd-v0.1.0` plus the pinned commit) to `Metadata`, so both are
AAD-bound, and reject unknown top-level fields (N8). On a mismatch, `Load`
should say which derivation wrote the entry. Migration cannot be automatic:
the old key is a function of the old derivation, so an entry must be
decrypted by a build that still ships that derivation and re-stored. Either
keep superseded derivations behind a `keyring migrate` command, or document
that an operator must re-add the mnemonic with the new build before
retiring the old one. Doing this before any entry exists in the field avoids
the compatibility question entirely.

## 7. Verification run

| Check | Result |
|-------|--------|
| `git rev-parse HEAD`, `git describe --tags`, `git status` | `1049d24…`, `v0.2.0-3-g1049d24`, clean |
| `go version`, `go build ./...`, `go vet ./...` | **Not run**: no Go toolchain on the review machine (`go` not in PATH, not under `/usr/local/go`, not in Homebrew). |
| `make gates`, `make gates-all`, `govulncheck`, fuzzing, `make test-timing` | **Not run locally.** CI run on commit `1049d24` (push, 2026-12-16 17:35 UTC) passed every job: gates on ubuntu and macos (fmt, vet, golangci-lint, cyclo ≤6, cognit ≤8, test, race, e2e, fuzz corpus, coverage ≥90%, govulncheck), cross-build windows/freebsd, `GOARCH=386` multisig tests, `GODEBUG=fips140=on` and `GOFIPS140=v1.26.0` runs, gates in all ten adapter modules, and the liboqs differential job. The fuzz workflow runs daily (`0 6 * * *`, 30 s per target). |
| Existence of every test the brief names as evidence | Confirmed by `grep` for each function name (section 5 of the brief). |
| `SignDeterministic` / `MLDSAMu` in non-test code | None (one doc comment in `adapters/sui/native.go:43`). |
| Format strings in priority 1 packages that mention a secret identifier | 27 lines listed; each carries a length, count, name, or wrapped non-secret error, never the value. |

## 8. Public version

Sections 1 to 7 contain no secret and no exploit beyond what the code already
documents; this file can be shared as is. Report anything that extends A1 or
N3 into a working attack through the private channel in
[SECURITY.md](SECURITY.md#reporting-a-vulnerability-responsible-disclosure).

## 9. Resolution status (2026-12-16)

Every finding above was addressed on the `audit-remediation-review` branch, per
the work order in
[AUDIT-REMEDIATION-2026-12-16.md](AUDIT-REMEDIATION-2026-12-16.md). None has had
independent review. Commits:

| Finding | Resolution |
|---------|------------|
| **N1** `--passphrase-env` empty fallback | Fixed — unset env var rejected, empty accepted only when explicitly set (PR-1, `3a0d16d`). |
| **N2** usage error echoes arguments | Fixed — errors report counts, not tokens (PR-1, `3a0d16d`). |
| **N3** keyring path re-resolution | Fixed — `os.Root` + `O_NOFOLLOW`; symlinked entry/log/dir refused (PR-2, `bf6e66f`). |
| **N4** word-index wipe is cosmetic | Documented — `docs/SECURITY.md` now states what wiping covers and that the index wipe adds no protection (PR-6). |
| **N5** scalar stack residue | Documented — `combine`/`deriveHardened` comments and `docs/SECURITY.md` (PR-6). |
| **N6** audit-log lock blocks | Fixed — non-blocking lock with a bounded retry; write dropped on contention (PR-2, `bf6e66f`). |
| **N7** `Validate`/`ToSeed` whitespace | Documented — `ToSeed` whitespace contract spelled out (PR-6). |
| **N8** loader ignores unknown fields | Fixed — `DisallowUnknownFields` + trailing-data rejection (PR-3, `910683f`). |
| **A1** Sui prototype/native digest collision | Fixed — tagged prototype preimage; golden regenerated (PR-4, `ec82dfb`). |
| **A2** NEAR `SignMessage` ↔ operation | Fixed — operation context vs empty host context; never cross (PR-4, `ec82dfb`). |
| **A3** raw-message cross-use / no separation | Fixed + documented — per-adapter `OperationContext`; one-key-per-chain rule (PR-4 `ec82dfb`, PR-6). |
| **A4** Substrate payload carries no tag | Fixed — `OperationContext` binds the Substrate operation path (PR-4, `ec82dfb`). |
| **A5** Cosmos SDK key not wiped | Fixed — best-effort wipe of `PrivKey.Key` (PR-5, `53b1434`). |
| **A6** cosmos verify skips length check | Partially fixed — the single-key verifiers (`VerifyWithCosmos`, cosmos-next `Verify`) reject non-3309-byte signatures (PR-5, `53b1434`). `VerifyMultisig` still hands `sigData` to the SDK's `VerifyMultisignature` without checking the signature count or element types/lengths: with SDK v0.55.2 a count that exceeds the set bits still verifies if the bit-indexed members verify (no forgery — the threshold still needs valid member signatures — but malformed data is accepted). Callers verifying untrusted parts must use `AssembleMultisig` / `VerifyMultisigParts`, which validate each part's length before assembly; `VerifyMultisig` alone does not. |
| **A7** Sui verify lacks sender binding | Fixed — `VerifyTransactionFrom` (PR-5, `53b1434`). |
| **A8** nil-receiver panic in Sui multisig | Fixed — `ErrNilMultisig` guards (PR-5, `53b1434`). |
| **A9** `ParseSignature` aliases envelope | Fixed — returns copies (PR-5, `53b1434`). |
| **A10** multisig partial == single-key sig | No code change, and the requirement stands. Per-adapter domain separation (A3/A4) does not separate the single-key and multisig-partial roles: Aptos still produces a multisig partial with `SignOperation` directly (`adapters/aptos/multisig.go`), so both roles share the digest and the same `OperationContext`. A7's sender binding covers only native Sui single-key envelopes, not the prototype multisig operations. Callers must therefore bind the operation's sender to the authorizing single-key or multisig identity themselves; this holds for every prototype named in A10 (aptos, near, solana, sui). |

The hard gate (stable PQHD v1.0 + an independent audit + dropping EXPERIMENTAL)
is unchanged: this internal review is not that audit.
