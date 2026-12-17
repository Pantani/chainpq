# Remediation plan for the 2026-12-16 security review

This is a self-contained work order for an engineering agent. It turns every
finding of [AUDIT-REVIEW-2026-12-16.md](AUDIT-REVIEW-2026-12-16.md) into a
concrete change with files, tests, docs, and acceptance criteria. Read this
whole file before touching code. Where this file and the code disagree, trust
the code and update this file's line numbers; where this file and the review
disagree, this file wins because it is the later, more specific document.

Baseline: commit `1049d249cb0038c095e86ab2dafdbf2b8cea8a6e` on `main`
(`v0.2.0-3-g1049d24`). Everything below assumes that tree.

---

## 0. Rules you must not break

These come from `CLAUDE.md`, `docs/SECURITY.md`, `.golangci.yml`,
`scripts/gates.sh`, and the CI workflows. They are checked by CI and a
violation fails the PR.

1. **No secret in any output.** No mnemonic, passphrase, BIP-39 seed, BIP-32
   node, `k`, BIP-85 entropy, `xi`, KEK, DEK, sealed plaintext, or private key
   may reach a log, an `error`, a `String()`, a `%v`/`%+v`/`%#v` rendering, a
   panic message, or any serialization. Error messages may carry lengths,
   counts, names, scheme names, and wrapped non-secret errors only.
2. **No hand-rolled crypto.** Primitives come from the standard library,
   `golang.org/x/crypto`, or `decred/secp256k1`. Do not add a dependency to
   the root module. Adapters may use only what the root exports plus their
   pinned chain SDK.
3. **The derivation does not change.** Do not touch `experimental/pqhdv010`,
   `internal/slip10mldsa`, `mnemonic.ToSeed`, or any `testdata/` vector unless
   an item below names the file explicitly. The PQHD pin moves only as a unit
   (code + vectors + pin + CHANGELOG) and no item here requires that.
4. **Quality gates, per module** (root and each `adapters/<chain>`):
   `gofmt`, `go vet`, `golangci-lint` (config in `.golangci.yml`, includes
   `gosec`, `revive`, `unparam`), cyclomatic complexity ≤ 6 and cognitive
   complexity ≤ 8 per non-test function, `go test ./...`, `go test -race ./...`,
   `go test -race -tags=e2e ./e2e/` (root only), a persisted seed corpus under
   `testdata/fuzz/<Target>/` for every `Fuzz*` function, statement coverage
   ≥ 90 % per library package, `govulncheck ./...`. Run `make gates` in the
   root and `make gates-all` for everything. Do not silence a complexity
   finding with `//nolint`; extract a helper.
5. **CHANGELOG.** Every behavior change gets an entry under `## [Unreleased]`
   in `CHANGELOG.md` (Keep a Changelog sections: Added / Changed / Fixed /
   Security). CI runs a changelog enforcer on pull requests.
6. **PR titles are semantic** (`fix(keyring): …`, `feat(adapters/sui): …`,
   `docs: …`). CI checks them.
7. **Docs are the source of truth and must match the code** in the same PR:
   `docs/KEYRING.md`, `docs/CLI.md`, `docs/SECURITY.md`, `docs/COMPATIBILITY.md`,
   `docs/AUDIT.md` (its "Fixed since this brief was written" table),
   `adapters/README.md`, and the per-package doc comments.
8. **Tests use throwaway secrets only.** The public Trezor vector
   `abandon ×23 art` (`keyring/keyring_test.go:66`, `testMnemonic`) is the
   standard. Never generate and print a real-looking mnemonic in test output.
9. **Keep existing keyring entries loadable** unless the item says otherwise.
   The AEAD additional data is `json.Marshal(Metadata)`; any change to
   `Metadata`'s JSON shape changes the AAD of every existing entry and makes
   them fail with `ErrBadPassphrase`. Item 3.1 explains how to add fields
   without that.
10. **Commit only what the item asks.** Do not reformat unrelated files, do
    not bump dependencies, do not touch `.claude/`, `interop/`, or `examples/`
    unless an item says so.

### How to run the checks

```bash
make tools tools-lint          # pinned gate tools, once
make gates                     # root module
make gates-all                 # root + every adapter
go test -race ./keyring ./internal/cli ./multisig   # quick loop while editing
go test -run '^$' -fuzz '^FuzzLoadEntry$' -fuzztime 60s ./keyring
GOARCH=386 go test ./multisig  # Linux only
```

---

## 1. Work breakdown and order

Six pull requests, in this order. Each is independently mergeable. The
numbers refer to the sections below.

| PR | Title | Items | Risk |
|----|-------|-------|------|
| PR-1 | `fix(cli): reject an unset passphrase variable and stop echoing stray arguments` | 2.1, 2.2 | Low. CLI only. |
| PR-2 | `fix(keyring): perform file operations through an os.Root and bound the audit lock` | 2.3, 2.4 | Medium. Touches every keyring syscall; the test seams change. |
| PR-3 | `feat(keyring): record the format and derivation version in each entry` | 3.1 (O2), 3.2 (N8) | Medium. Changes the on-disk shape; legacy entries must still load. |
| PR-4 | `fix(adapters): domain-separate every prototype SignOperation with a FIPS 204 context` | 4.1, 4.2, 4.3, 4.4 | Medium. Changes signature bytes of the prototype paths; pinned adapter test vectors move. |
| PR-5 | `fix(adapters): length checks, sender binding, nil guards, and key wiping` | 4.5, 4.6, 4.7, 4.8, 4.9 | Low. |
| PR-6 | `docs: state the scope of wiping, the whitespace contract of ToSeed, and the one-key-per-chain rule` | 5.1, 5.2, 5.3, 5.4, 5.5 | None. Docs and doc comments only. |

After PR-6, update the "Fixed since this brief was written" table in
`docs/AUDIT.md` with one row per finding (ID, was, now), and add a short
"Resolution" column to the findings in `docs/AUDIT-REVIEW-2026-12-16.md`.

---

## 2. Core and CLI fixes

### 2.1 N1 — `--passphrase-env` must fail on an unset variable

**Severity:** Low. **Package:** `internal/cli`.

**Problem.** `derivFlags.passphrase()` at `internal/cli/params.go:74-79` uses
`os.Getenv`, so an unset or misspelled variable yields the empty passphrase
with no error. `keys new`, `keys show`, `keys sign`, and `keyring add` then
derive, or permanently seal, a wallet under the wrong passphrase. The KEK path
(`internal/cli/keyring_io.go:36-45`) already rejects an unset variable.

**Change.**

- Make `passphrase()` return `(string, error)`. Use `os.LookupEnv`. An unset
  variable returns an error of the form
  `BIP-39 passphrase environment variable %q is not set`. A variable that is
  set to the empty string is accepted as an explicit empty passphrase (do not
  copy the KEK rule here: an empty BIP-39 passphrase is legitimate). Never
  include the value in the error.
- Update the five call sites: `keys_new.go:35`, `keys_show.go:33`,
  `keys_sign.go:62`, `keyring_add.go:87`, and any other `.passphrase()` call
  `grep` finds. On error print `chainpq <cmd>: %v` to stderr and return
  `ExitUsage`.
- Keep every function at cyclomatic ≤ 6; if a `run*` function overflows, move
  the passphrase resolution into the existing `params()` step by having
  `params()` return a small struct `{params derivation.Params; passphrase string}`,
  or add a `resolveDerivation(f *derivFlags) (derivation.Params, string, error)`
  helper.

**Tests** (`internal/cli/*_test.go`, table-driven, `t.Parallel()` where the
environment is not touched; use `t.Setenv` otherwise, which disables
parallelism for that test):

- `TestPassphraseEnvUnsetIsRejected`: for each of `keys show`, `keys sign`,
  `keyring add`, with `--passphrase-env CHAINPQ_TEST_UNSET_VAR` and the
  variable unset, exit code is `ExitUsage`, stderr contains `is not set`,
  stdout is empty, and for `keyring add` no `*.json` file exists afterwards.
- `TestPassphraseEnvEmptyIsAccepted`: `t.Setenv("CHAINPQ_TEST_PASS", "")`;
  `keys show` succeeds and prints the same fingerprint as with no
  `--passphrase-env` flag at all.
- `TestPassphraseEnvValueNotEchoed`: set the variable to a marker string;
  force any error path; assert stderr and stdout do not contain the marker.

**Docs.** `docs/CLI.md` (passphrase flag description: "the variable must be
set; an empty value means an empty passphrase"), the `keysHelp` and
`keyringHelp` strings in `internal/cli/keys.go:129` and
`internal/cli/keyring.go:42`, CHANGELOG `### Fixed`.

**Acceptance.** All three tests pass; `go test -cover ./internal/cli` ≥ 90 %;
`make gates` green.

### 2.2 N2 — Usage errors must not echo stray arguments

**Severity:** Low. **Package:** `internal/cli`.

**Problem.** `resolveName` at `internal/cli/keyring_io.go:117-131` formats
`fs.Args()` into `unexpected extra arguments: %v` (lines 120 and 130). An
operator who pastes a mnemonic as positional words sees the words echoed on
stderr. `runKeyringDelete` at `internal/cli/keyring_delete.go:41` echoes the
raw, not yet validated name in `refuses to delete %q without --yes`.
`parseKeyringListFlags` at `keyring_list.go:28` echoes positionals too.

**Change.**

- `resolveName`: replace both messages with
  `unexpected %d extra argument(s); NAME is the only positional` using
  `fs.NArg()` (minus one for the trailing-name form). Do not print the
  tokens.
- `parseKeyringListFlags`: same, `unexpected %d positional argument(s)`.
- `runKeyringDelete`: validate the name first by letting `deleteEntry` run
  the keyring's `validateName` path, or call a small exported-in-package
  check; print the name only after it passed `[A-Za-z0-9_-]{1,64}`. Simplest:
  move the `--yes` check after `openKeyring`+`validate` or print
  `refuses to delete without --yes` without the name.
- Grep the whole `internal/cli` for `fs.Args()` and `%v` applied to argument
  slices; there must be none left in an error message.

**Tests.**

- `TestUsageErrorsDoNotEchoArguments`: run `keyring add primary MARKER1 MARKER2`,
  `keyring show primary MARKER1`, `keyring list MARKER1`, and
  `keyring delete MARKER1` (no `--yes`); assert exit `ExitUsage` and that
  neither stdout nor stderr contains `MARKER`.
- Keep the existing argument-order tests green (`NAME --flag` and
  `--flag NAME` both still work).

**Docs.** `docs/CLI.md` if it quotes the old message. CHANGELOG `### Fixed`.

### 2.3 N3 — Keyring file operations through a directory handle

**Severity:** Low (hardening). **Package:** `keyring`. Go ≥ 1.27 is required
by `go.mod`, so `os.Root` with `OpenFile`, `Create`, `Remove`, `Link`, `Stat`,
`Lstat`, `Open`, `ReadDir` is available.

**Problem.** `checkDir` validates `dir` once at `Open` (`keyring/keyring.go:194-210`)
with `os.Stat`, which follows a symlinked `dir`. Afterwards every operation
re-resolves a path string: `readCapped` (`os.Open`, `:543`), `writeAuditLine`
(`os.OpenFile` with `O_CREATE`, `keyring/audit.go:158`), `publish` (`os.Link`,
`:374`), `deleteInner` (`os.Remove`, `:631`), `writeTempFile`
(`os.CreateTemp`, `:392`), `List` (`os.ReadDir`, `:565`), `syncDir`
(`os.Open`, `:417`). None uses `O_NOFOLLOW`.

**Change.**

- `File` gains an unexported `root *os.Root` opened in `OpenWithOptions`
  after `checkDir` succeeds: `root, err := os.OpenRoot(dir)`. Keep the
  exported `Dir string` field for compatibility and for messages. Add a
  `Close() error` method that closes the root; document that a `File` should
  be closed; the CLI calls it with `defer`. A nil `root` (zero `File` built by
  a direct caller) must fail closed: have a `k.r()` accessor return
  `(*os.Root, error)` with a clear error, or require `Open`. Pick one and
  test it.
- Replace the path-based calls:
  - `readCapped(path)` → `readCapped(root, name+".json")` using
    `root.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW, 0)`. Keep the
    `io.LimitReader` cap.
  - `writeTempFile` → `root.OpenFile(tmpRel, O_WRONLY|O_CREATE|O_EXCL|O_NOFOLLOW, 0o600)`
    with a random suffix from `crypto/rand` (8 bytes, hex) because `os.Root`
    has no `CreateTemp`. Keep the `.`+name+`.` prefix so `List` ignores it.
  - `publish` → `root.Link(tmpRel, nameRel)` then `root.Remove(tmpRel)`.
  - `deleteInner` → `root.Remove(nameRel)`.
  - `List` → `root.ReadDir(".")` or `fs.ReadDir(root.FS(), ".")`.
  - `syncDir` → keep a handle: `root.Open(".")` then `Sync()`, or hold one
    directory `*os.File` for the life of the `File`.
  - `writeAuditLine` → `root.OpenFile(AuditFileName, O_APPEND|O_CREATE|O_WRONLY|O_NOFOLLOW, 0o600)`.
- `checkDir`: use `os.Lstat` first and refuse a symlink at `dir` with a
  wrapped `ErrInsecureDir` ("is a symbolic link"), then `Stat` as today. If
  refusing a symlinked default directory is too strict for macOS layouts,
  instead resolve with `filepath.EvalSymlinks`, check the resolved path, and
  open the root there. State the choice in `docs/KEYRING.md`.
- The seams `osLink`, `osCreateTempFile`, `osSyncDir` in `keyring.go:22-31`
  and `auditFlockEx`/`auditFlockUn` in `audit.go:103-106` change signature.
  Update `keyring/seams_internal_test.go`, `os_errors_test.go`, and
  `audit_internal_test.go` so every failure branch keeps direct coverage.
- `O_NOFOLLOW` is `syscall.O_NOFOLLOW` on every supported Unix; put it in
  `platform_unix.go` as `const openNoFollow = syscall.O_NOFOLLOW` and `0` in
  `platform_other.go` so the package still cross-compiles for Windows (CI
  builds `GOOS=windows` and `GOOS=freebsd`).

**Tests** (`keyring`, all with a `t.TempDir()` root at 0700):

- `TestReadRefusesSymlinkedEntry`: create `victim.json` as a symlink to a
  regular file outside the root holding a valid entry; `Load`/`Get` return an
  error (`ErrCorrupt` or a wrapped `syscall.ELOOP`/`EXDEV`), never the
  entry's metadata.
- `TestAuditRefusesSymlinkedLog`: symlink `audit.log` → a file outside the
  root; after a `Store`, the outside file is unchanged and the store still
  succeeds (audit is best effort).
- `TestStoreRefusesSymlinkTarget`: pre-create `name.json` as a dangling
  symlink; `Store` returns `ErrExists`; the symlink is untouched.
- `TestOpenRefusesSymlinkedDir` or `TestOpenResolvesSymlinkedDir`, matching
  the choice above.
- `TestFileCloseIsIdempotent`.
- Re-run `FuzzLoadEntry` for 60 s locally and commit any new crasher to the
  corpus.

**Docs.** `docs/KEYRING.md` "Where entries live" (symlink policy, `Close`),
"Threat model" (what the root handle does and does not protect: parent
directories must be owner-controlled), the `keyring` package doc in
`keyring/doc.go`, CHANGELOG `### Security`.

**Acceptance.** `TestStoreConcurrentSameName`, `TestWriteTempFileFailures`,
`TestWriteEntrySyncDirFails`, `TestOpenRefusesPermissiveDir`,
`TestOpenRejectsForeignOwner`, `TestReadsRejectCopiedEntry` all still pass;
new tests pass; coverage ≥ 90 %; cross-build for windows/freebsd passes.

### 2.4 N6 — Bound the audit-log lock

**Severity:** Info. **Package:** `keyring`.

**Problem.** `writeAuditLine` (`keyring/audit.go:163`) calls
`flock(LOCK_EX)` and blocks forever if another holder never releases. The
call runs after the operation succeeded, so `keyring add` can hang with the
entry already written.

**Change.** In `platform_unix.go` make `flockExclusive` try
`LOCK_EX|LOCK_NB` up to, say, 50 times with a 20 ms sleep (1 s total), then
return a wrapped `ErrAuditLockBusy` (new unexported sentinel). `appendAudit`
already drops the record on any error, so the operation never blocks longer
than one second. Keep the seam so the test can force `EWOULDBLOCK`.

**Tests.** `TestAuditLockBusyDropsRecord`: hold the lock from the test
goroutine via a second descriptor, run `Store`, assert it returns within
~2 s, succeeds, and that no line was appended. Keep
`TestAuditLogNeverContainsSecret` green.

**Docs.** `docs/KEYRING.md` "Audit log": "a write that cannot take the lock
within one second is dropped". CHANGELOG `### Changed`.

---

## 3. Keyring format versioning (O2 remainder, N8)

### 3.1 O2 — Record the format and derivation version

**Severity:** Low. **Package:** `keyring`, plus `internal/cli` for display.

**Problem.** `entryFile` (`keyring/entry.go:110-113`) and `Metadata`
(`entry.go:15-23`) carry no format version and no derivation identifier.
After a derivation change `Load` fails safely with `ErrFingerprintMismatch`
but cannot say which build wrote the entry, and there is no migration path.

**Design constraints you must honor.**

- The AAD is `json.Marshal(Metadata)` through `Metadata.MarshalJSON`
  (`entry.go:53-63`). Entries written today have an AAD without the new
  fields. To keep them loadable, the new fields must serialize to nothing
  when absent: add them to `metadataWire` with `omitempty`, and make a legacy
  entry (fields absent on disk) round-trip to the identical byte string.
  Write a test that marshals a `Metadata` with zero-valued new fields and
  asserts byte equality with the pre-change wire form (pin the expected JSON
  in the test).
- New entries always get the fields, so they are AAD-bound: a tampered
  version fails the tag check.

**Change.**

- `Metadata` gains `FormatVersion uint32` and `Derivation string`.
  Wire: `"format_version,omitempty"` and `"derivation,omitempty"`.
- Constants in `keyring`: `FormatVersion = 1`,
  `DerivationPQHDv010 = "pqhd-v0.1.0"`. Derive the string from one place that
  `experimental/pqhdv010` can also export if it does not already (check
  `docs/DERIVATION.md` for the pinned commit; include the short commit if the
  package exposes it, otherwise the draft version alone).
- `deriveMetadata` (`keyring.go:294-309`) sets both fields.
- `loadInner`: after `readEntry`, if `FormatVersion > FormatVersion` return
  `ErrCorrupt` wrapped with `format version %d is newer than this build`. If
  `FormatVersion == 0` treat as legacy v0 and proceed (keys are unchanged).
  If `Derivation != "" && Derivation != DerivationPQHDv010` return a new
  sentinel `ErrDerivationMismatch` **before** running Argon2id (saves the
  cost; the field is public). Add it to `auditClassTable` as
  `derivation_mismatch` and to `docs/KEYRING.md`'s class list.
- `matchFingerprint` error message: when the entry carries a `Derivation`,
  include it (`written by %s, this build derives %s`). Both are public.
- CLI `metadataView` (`internal/cli/keyring_view.go:16-22`): add
  `derivation` and `format_version` to the text rows and JSON; `list` table
  may stay as is.
- Add a doc paragraph "Migration" in `docs/KEYRING.md`: an entry whose
  `derivation` differs must be opened by the build that wrote it and stored
  again with the new build; chainpq does not keep superseded derivations.
  (A `keyring migrate` command is out of scope for this PR; note it in
  `docs/ROADMAP.md` as a candidate.)

**Tests.**

- `TestLegacyEntryStillLoads`: check in a fixture under
  `keyring/testdata/legacy-v0/entry.json` written by the current build
  **before** this change (generate it with the pre-change code using
  `testMnemonic` and KEK `pw`, commit the file), and assert `Load` succeeds
  and returns `FormatVersion == 0`, `Derivation == ""`.
- `TestLegacyAADUnchanged`: the byte-equality test described above.
- `TestNewEntryCarriesVersion`: `Store` then `Get` returns
  `FormatVersion == 1` and `Derivation == DerivationPQHDv010`; the raw file
  contains both keys.
- `TestLoadRejectsNewerFormat`: edit `format_version` to 99 on disk; `Load`
  returns `ErrCorrupt` and the audit line says `corrupt`.
- `TestLoadRejectsForeignDerivation`: write an entry whose `derivation` is
  `pqhd-v9.9.9` through the internal `writeSealedEntry` helper (it seals with
  the AAD of that metadata, so the tag is valid); `Load` returns
  `ErrDerivationMismatch` without calling Argon2id (assert via the
  `restoreWallet` seam not being invoked, or by timing under 50 ms).
- `TestTamperedVersionFailsTag`: flip `format_version` from 1 to 0 in a fresh
  entry; `Load` returns `ErrBadPassphrase`.
- Add the new wire shape to `FuzzLoadEntry`'s seed corpus.

**Docs.** `docs/KEYRING.md` ("Cryptographic recipe": replace "carries no
format version" with the new fields; "Audit log": new class; new "Migration"
section), `docs/CLI.md` (show output), `docs/AUDIT.md` (remove O2 from "Open
observations", add to "Fixed"), CHANGELOG `### Added`.

### 3.2 N8 — Refuse unknown top-level fields

**Package:** `keyring`. In `unmarshalEntry` (`entry.go:141-147`) use a
`json.NewDecoder(bytes.NewReader(data))` with `DisallowUnknownFields()` and
check that the decoder is at EOF afterwards (a second `Decode` must return
`io.EOF`), so trailing JSON values are rejected too. Apply the same to the
nested `Metadata.UnmarshalJSON` (`entry.go:68-87`) with its own decoder.
Both errors wrap `ErrCorrupt`.

**Tests.** `TestUnmarshalRejectsUnknownField` (top level and inside
`metadata`), `TestUnmarshalRejectsTrailingValue`, and confirm the legacy
fixture from 3.1 still loads (it has no unknown fields). Update
`FuzzLoadEntry` seeds that rely on `"version":1` being ignored
(`keyring/fuzz_test.go:20-30`): they now land on `ErrCorrupt`, which is
fine, but keep them.

---

## 4. Adapter fixes

All adapter modules are prototypes under `adapters/<chain>` with their own
`go.mod` and `replace github.com/Pantani/chainpq => ../..`. Run the gates
inside each directory. Changing a signing context changes every signature
the prototype paths produce; any pinned adapter vector for those paths must
be regenerated and the regeneration explained in the PR. **Do not change**
the native/host paths that external verifiers check: `adapters/sui/native.go`
(Sui's own verifier uses the empty context), `adapters/near/hostfn.go`
(`ml_dsa_verify` binds nothing but the message), `adapters/stellar` (the
contract passes the context), and the two cosmos signers (the SDK defines
the sign bytes).

### 4.1 A3 and A4 — Per-adapter context on every prototype `SignOperation`

**Severity:** Medium. **Modules:** aptos, bitcoin, ethereum, near (op path),
solana, substrate, sui (prototype path).

**Change.** In each adapter add an exported constant
`OperationContext = "chainpq/<chain>/op/v1"` (bytes < 255) and pass
`&signature.Options{Context: OperationContext}` in both `SignOperation` and
`VerifyOperation` (and in the multisig wrappers that sign the same digest:
`aptos/multisig.go`, `near/multisig.go`, `solana/multisig.go`,
`sui/multisig.go` prototype path). Grep each module for `key.Sign(` and
`signature.Verify(` with a `nil` options argument and decide, case by case,
whether it is a prototype path (gets the context) or a chain-faithful path
(keeps `nil`, with a comment saying why). Substrate: the payload stays raw
for fidelity; the context alone gives the separation.

**Tests, per adapter.**

- `TestOperationSignatureNotValidUnderEmptyContext`: sign an op, then call
  `signature.Verify(MLDSA65, pub, Digest(op), sig, nil)`; expect
  `ErrVerification`.
- `TestCrossAdapterReplayRejected` (put it in one adapter, e.g. ethereum,
  importing nothing from other adapters is impossible across modules; so
  instead sign the ethereum digest with `signature.Key.Sign(digest, nil)`
  directly, emulating a raw signer, and assert `VerifyOperation` rejects it).
- Regenerate any pinned op-signature fixture; vectors that pin the **digest**
  do not change.

**Docs.** Each adapter's package doc and `adapters/README.md` ("Domain
separation" column), `docs/COMPATIBILITY.md` per-adapter rows, CHANGELOG
`### Security`.

### 4.2 A1 — Sui prototype digest must not coincide with the native digest

**Severity:** Medium. **Module:** `adapters/sui`.

**Problem.** `signingMessage` (`adapters/sui/sui.go:262-270`) is
`Intent ‖ 88 bytes` with a caller-chosen `Intent`; `TransactionDigest`
(`native.go:86-91`) is `TransactionIntent ‖ txDataBCS`. Equal inputs give
equal digests, signed by the same key under the same empty context.

**Change.** Two layers, both:

1. Prefix the prototype preimage with a tag: `blake2b("chainpq/sui/op/v1" ‖ Intent ‖ …)`.
   Update the `Digest` doc comment and the package doc (it describes the
   91-byte preimage).
2. Apply 4.1's `OperationContext` to the prototype sign/verify path. The
   native path keeps the empty context.

Also validate `Intent`: accept only `TransactionIntent` unless the operation
type explicitly allows another scope; return a wrapped `ErrInvalidIntent`
otherwise. If the prototype has no use for other intents, remove the field
from the public `Operation` or make it read-only.

**Tests.** `TestPrototypeDigestNeverEqualsNativeDigest`: for random 88-byte
payloads, `Digest(op)` with `Intent={0,0,0}` ≠ `TransactionDigest(payload)`;
`TestPrototypeSignatureRejectedByNativeVerify`: build the 0x07 envelope from
a prototype signature and assert `VerifyTransaction` returns
`ErrVerification`. Keep the `-tags suicli` test untouched (native path).

### 4.3 A2 — NEAR `SignMessage` must not yield operation signatures

**Severity:** Medium. **Module:** `adapters/near`.

**Change.** 4.1 covers it: `SignOperation`/`VerifyOperation` use
`OperationContext`; `SignMessage`/`MLDSAVerify` keep the empty context
because the host function requires it. Add to the `SignMessage` doc comment
(`hostfn.go:25-26`): "a signature from this function never verifies as an
operation signature, and vice versa". Keep the `-tags nearvm` contract test
untouched.

**Test.** `TestSignMessageOverDigestIsNotAnOperationSignature`:
`SignMessage(key, Digest(op))` then `VerifyOperation(pub, op, sig)` →
`ErrVerification`.

### 4.4 Document the key-reuse rule

Add to `docs/SECURITY.md` "Threat model notes" and to `adapters/README.md`:
one derived key per chain and per purpose; the SLIP-44 coin type in
`derivation.Params` is the mechanism; raw-message signers (Stellar, NEAR
host function, Cosmos) sign whatever bytes they are given, so a key used
with one of them must not be used anywhere else. This is item 5.4 and lands
in PR-6, but write it in PR-4 if PR-6 is far away.

### 4.5 A6 — Cosmos signature-length checks

**Severity:** Low. **Modules:** `adapters/cosmos`, `adapters/cosmos-next`.

**Change.** Before delegating to the SDK in `cosmos.go:195`,
`cosmosnext.go:103`, and `cosmos/multisig.go:244-255`: check
`len(sig) == SignatureSize` (3309) and return a wrapped
`chainpq.ErrVerification` (or the adapter's own invalid-signature sentinel)
otherwise. In `VerifyMultisig`, check that
`len(sigData.Signatures) == BitArray.NumTrueBitsBefore(BitArray.Count())`
and that every element is a `*signing.SingleSignatureData` of the right
length, or route the caller through `AssembleMultisig`. The SDK source is
`github.com/cosmos/cosmos-sdk v0.55.2`; read `crypto/keys/mldsa65` (or the
package the adapter imports) to confirm what the SDK already rejects, and
cite it in the PR.

**Tests.** Wrong-length signature (3308, 3310, 0 bytes) → error without
panic; bit array with more set bits than signatures → error.

### 4.6 A7 — Sui `VerifyTransaction` sender binding

**Severity:** Low. **Module:** `adapters/sui`.

**Change.** Add `VerifyTransactionFrom(sender [AddressLen]byte, txDataBCS, envelope []byte) error`
that parses the envelope, checks `Address(pub) == sender`, then verifies; or
add a `sender` parameter to `VerifyTransaction` if the module's API is still
considered unstable (check `docs/COMPATIBILITY.md` and the CHANGELOG for a
stability promise before breaking it). Update the doc comment of the
existing function: "verifies self-consistency only; use the sender-binding
variant to decide authorization".

**Tests.** Envelope from key A over a tx whose sender is `Address(B)` →
rejected by the binding variant, accepted by the plain one.

### 4.7 A8 — Nil receiver guard in Sui multisig

`adapters/sui/native_multisig.go:303, 344-353`: add
`if m == nil { return ErrNilMultisig }` (reuse the sentinel pattern the other
adapters use, e.g. `aptos/multisig.go:90`). Test the nil receiver.

### 4.8 A9 — Copy parsed slices in Sui `ParseSignature`

`adapters/sui/native.go:142` and `native_multisig.go:461`: return copies of
the signature and public key so a caller mutating the envelope cannot change
a parsed value. Test: mutate the envelope after parsing; the parsed values
are unchanged.

### 4.9 A5 — Zero the Cosmos SDK private key after use

`adapters/cosmos/cosmos.go:208`, `adapters/cosmos-next/cosmosnext.go:72, 82`:
after signing, zero the SDK `PrivKey`'s key bytes if the type exposes them
(`Key []byte` field or a `Bytes()` that returns the backing slice; check the
SDK source for v0.55.2). If not reachable, add a doc comment and a
`docs/COMPATIBILITY.md` note that the bridge cannot wipe the SDK key. Do not
reflect into unexported fields.

---

## 5. Documentation-only items

### 5.1 N4 — State the real scope of wiping

`docs/SECURITY.md` "Best-effort memory wiping caveat": say that wiping
removes the copies chainpq itself allocates as byte slices (BIP-39 seed,
BIP-32 nodes, `k`, BIP-85 entropy, `xi`, DEK, sealed plaintext) and that the
BIP-39 word indices are wiped for consistency but add no protection, because
the words slice and the phrase string hold the same information. Optionally
remove `wipeInts` from `indicesToWords`'s caller path and the `Ints` helper
if the project prefers less code; if you do, update `internal/wipe` tests and
CHANGELOG. Either choice is acceptable; be explicit.

### 5.2 N5 — Note the scalar stack residue

In `experimental/pqhdv010/bip32.go`, extend the comment on `combine` and
`deriveHardened` to say that the returned `ModNScalar` values are copied by
value and the source frames are not zeroed. No code change.

### 5.3 N7 — Whitespace contract of `ToSeed`

`mnemonic/mnemonic.go:78-82` doc comment: "The phrase is hashed as given
after NFKD normalization, as BIP-39 specifies; whitespace is not
canonicalized. `Validate` accepts any whitespace. Callers that want the
canonical seed must join the words with single spaces first, as
`experimental/pqhdv010` does." Optionally export
`mnemonic.Canonical(phrase string) string` and make the three in-tree
`canonicalPhrase` helpers call it (they are byte-identical today; check
`pqhdv010/derive.go:104-106`, `nearnep649/derive.go:53-55`,
`suiv1853/derive.go:71-73`; the first also applies NFKD before splitting,
the other two rely on `ToSeed`'s NFKD). If you export it, add a test that
tabs, repeated spaces, and NBSP (U+00A0) canonicalize to the same string.

### 5.4 A3 — One key per chain

See 4.4.

### 5.5 Close the loop in the audit documents

- `docs/AUDIT.md`: move O2 to "Fixed since this brief was written"; add
  rows N1, N2, N3, N6, N8, A1, A2, A3, A4, A5, A6, A7, A8, A9 with "was" and
  "now"; update the line counts in section 2 if they moved by more than a
  few percent.
- `docs/AUDIT-REVIEW-2026-12-16.md`: add a "Resolution" line under each
  finding with the PR number and commit.
- `docs/ROADMAP.md`: add "keyring migrate command" as a candidate if the
  project wants one, and record that the review happened (the hard gate is
  unchanged).
- `docs/ASSURANCE.md`: add a one-paragraph section 4 pointing to the review
  and the remediation, dated.

---

## 6. Acceptance checklist for the whole effort

- [ ] `make gates-all` passes in a clean checkout at the final commit.
- [ ] `GOARCH=386 go test ./multisig` passes on Linux.
- [ ] `GODEBUG=fips140=on go test ./...` and
      `GOFIPS140=v1.26.0 go test ./signature ./wallet` pass.
- [ ] `go test -run '^$' -fuzz '^FuzzLoadEntry$' -fuzztime 120s ./keyring`
      finds no crasher; any new seed is committed.
- [ ] The legacy keyring fixture from 3.1 loads with the final build.
- [ ] `grep -rn 'fs.Args()' internal/cli` shows no use inside an error
      message.
- [ ] `grep -rn 'Getenv' internal/cli` shows no passphrase or KEK read
      through `os.Getenv`.
- [ ] Every `key.Sign(` and `signature.Verify(` in `adapters/` either passes
      an `OperationContext` or carries a comment naming the external verifier
      that requires the empty context.
- [ ] CHANGELOG `[Unreleased]` lists every behavior change above.
- [ ] `docs/KEYRING.md`, `docs/CLI.md`, `docs/SECURITY.md`,
      `docs/COMPATIBILITY.md`, `adapters/README.md`, `docs/AUDIT.md`, and
      `docs/AUDIT-REVIEW-2026-12-16.md` match the code.
- [ ] No test prints a mnemonic, passphrase, seed, xi, KEK, or key, even on
      failure (`assertNoSecret` helpers exist in `wallet/wallet_test.go` and
      `experimental/pqhdv010/secret_test.go`; reuse the pattern).

## 7. Out of scope for this work order

- Any change to the PQHD derivation, its vectors, or the pinned draft commit.
- A `keyring migrate` command (candidate for the roadmap).
- Replacing the in-tree BIP-32 code (the review recommends keeping it).
- Raising the Argon2id defaults (the review finds them adequate; a change
  would need a decision on the loader ceiling and the memory budget docs).
- The independent audit itself and the hard gate.
