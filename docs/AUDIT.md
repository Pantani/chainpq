# External audit brief

This is the starting point for an independent security audit of chainpq: what to
review, what chainpq claims, where each claim is implemented and tested, what is
already known to be weak, and how to reproduce the existing checks.

> **No independent audit has taken place.** This brief prepares for one. The
> internal reviews it cites are in [ASSURANCE.md](ASSURANCE.md) and do not
> replace it. chainpq stays EXPERIMENTAL and must not protect real funds until
> every condition of the [hard gate](ROADMAP.md#4-hard-gate-before-any-real-use)
> holds.

## 1. Before starting

**What chainpq is.** A Go library and CLI that derives ML-DSA (FIPS 204) keys
from a BIP-39 mnemonic along the PQHD v0.1.0 draft path, signs and verifies with
them, and can store the mnemonic in an encrypted keyring. Separate adapter
modules check the resulting signatures against chain-specific rules.

**Fix the target first.** Agree on one commit, preferably a release tag, and
record:

| Item | Where it is |
|------|-------------|
| Commit and tag | `git rev-parse HEAD`, `git describe --tags` |
| Go toolchain | `go version`; the module requires Go 1.27 or later |
| Dependencies | `go.mod` and `go.sum` of each module, described in [DEPENDENCIES.md](DEPENDENCIES.md) |
| Derivation spec | PQHD v0.1.0 draft, pinned by commit in [DERIVATION.md](DERIVATION.md#pinned-sources) |
| Test vectors | [`testdata/`](../testdata) at the root and `testdata/` inside each package; sources are listed in [COMPATIBILITY.md](COMPATIBILITY.md#spec--vector-versions) |

**Timing.** PQHD is still a draft, and a new revision can change the derived
keys. An audit done now covers the v0.1.0 code only. If PQHD v1.0 changes the
derivation, `experimental/pqhdv010` and its vectors need a new review; most of
the keyring, signature wrapper, and CLI review would carry over.

## 2. Scope

Line counts are non-test Go, measured on 2026-12-16.

### Priority 1: code that handles secrets

| Package | Lines | What to look at |
|---------|------:|-----------------|
| [`experimental/pqhdv010`](../experimental/pqhdv010) | 384 | PQHD derivation. `bip32.go` is the in-tree BIP-32 hardened derivation, the only in-tree code that combines keys arithmetically. |
| [`mnemonic`](../mnemonic) | 288 | BIP-39 generation, validation, and seed. The entropy-to-words bit packing is in-tree. |
| [`keyring`](../keyring) | 1379 | Encrypted storage: Argon2id, XChaCha20-Poly1305, file handling, audit log. |
| [`wallet`](../wallet) | 223 | Public entry point. Owns the derived seed and its wiping. |
| [`signature`](../signature) | 309 | Only wrapper around `crypto/mldsa`. |
| [`internal/cli`](../internal/cli) | 1775 | Reads mnemonics and passphrases; writes mnemonic files. |
| [`internal/wipe`](../internal/wipe) | 27 | The one zeroing helper. |
| [`derivation`](../derivation) | 118 | Path parameters and their validation. |

### Priority 2: other paths

| Package | Lines | What to look at |
|---------|------:|-----------------|
| [`internal/slip10mldsa`](../internal/slip10mldsa) | 252 | SLIP-0010 derivation shared by the two packages below. |
| [`experimental/nearnep649`](../experimental/nearnep649) | 264 | NEAR derivation. Not reachable from `wallet` or the CLI. |
| [`experimental/suiv1853`](../experimental/suiv1853) | 263 | Sui derivation. Not reachable from `wallet` or the CLI. |
| [`multisig`](../multisig) | 571 | k-of-n verification and two binary parsers that read untrusted input. Holds no secrets. |

### Optional: chain adapters

The ten modules under [`adapters/`](../adapters/README.md) (4052 lines) are
prototypes. They are source-only: none can be fetched as a Go module. If they
are in scope, the questions are digest construction, domain separation, and
parsing of untrusted signatures.

### Out of scope

- The ML-DSA implementation itself (`crypto/mldsa`) and the Go runtime.
- The internals of `golang.org/x/crypto`, `golang.org/x/text`, and decred
  `secp256k1`. How chainpq **uses** them is in scope.
- The design of PQHD, SLIP-0010, and FIPS 204, except where chainpq departs from
  them.
- `interop/`, `examples/`, and `.claude/`: test or development tooling.

## 3. How secrets move

```text
mnemonic + passphrase            Go strings: cannot be wiped
  │  BIP-39: PBKDF2-HMAC-SHA512, 2048 iterations
  ▼
64-byte seed                     wiped when DeriveSeed returns
  │  BIP-32: 6 hardened levels   each node wiped once its child exists
  ▼
32-byte secp256k1 scalar k       wiped
  │  BIP-85: HMAC-SHA512
  ▼
64-byte entropy                  wiped
  │  SHAKE256, first 32 bytes
  ▼
xi (ML-DSA seed)                 kept by Wallet, wiped by Destroy
  │  ML-DSA.KeyGen
  ▼
private key                      inside crypto/mldsa: cannot be wiped
```

In the keyring, the same mnemonic and passphrase are encoded as JSON, sealed
with a key derived from the user's keyring passphrase (the KEK), and written to
`<name>.json`. [KEYRING.md](KEYRING.md#cryptographic-recipe) has the recipe.

"Wiped" always means best effort. See
[SECURITY.md](SECURITY.md#best-effort-memory-wiping-caveat).

## 4. Threat model

| Attacker | Can do | chainpq intends to |
|----------|--------|--------------------|
| Reader of logs, errors, or output | See anything the process prints or returns as an error | Reveal no secret. `keys new` printing the new mnemonic is the one intended exception. |
| Sender of untrusted input | Choose messages, signatures, public keys, and multisig encodings | Reject bad input without a crash, a false accept, or an oversized allocation |
| Thief of a keyring copy | Read every file in the keyring and guess passphrases offline | Make each guess cost one Argon2id run; a weak passphrase is still guessable |
| Writer to the keyring directory | Change, swap, delete, or add files | Detect changes to an entry. Deletion, rollback, and swapped entries are not prevented (O1). |
| Other local user | Use the same machine without the owner's permissions | Be stopped by file modes `0700` and `0600` |
| Local timing observer | Time derivation and signing | Show no large content-dependent timing difference |

**Not defended against:** a compromised host (keylogger, memory dump, swap),
physical side channels (power, electromagnetic, cache), fault injection, a
broken system random generator during mnemonic creation, and a future break of
ML-DSA. [SECURITY.md](SECURITY.md#threat-model-notes) gives the reasoning.

## 5. Claims to test

Each claim is something chainpq asserts today. The last column suggests where it
could fail.

| ID | Claim | Implemented in | Existing evidence | Try to break it by |
|----|-------|----------------|-------------------|--------------------|
| **C1** | Derivation matches PQHD v0.1.0 byte for byte for ML-DSA-44, 65, and 87 | `pqhdv010.DeriveSeed` | `TestVectorXi`, `TestIntermediatePinning` (official vectors) | Comparing against an independent implementation on random inputs, Unicode passphrases, and index limits |
| **C2** | BIP-32 derivation is hardened only, rejects unusable scalars, and never skips to another index | `pqhdv010/bip32.go` | `TestCombineRejectsOverflow`, `TestCombineRejectsZero`, `TestRejectedIndexDoesNotAdvance`, `FuzzDeriveNode`, `FuzzCombine` | Reviewing byte layout, index wrap, and the reject branches |
| **C3** | BIP-39 generation, validation, and seed follow the standard | `mnemonic` | `TestVectors`, `TestToSeedNFKD`, `FuzzValidate` | Checking bit packing, checksum lengths, and normalization of unusual whitespace |
| **C4** | New mnemonics carry 256 bits from `crypto/rand` | `mnemonic.NewMnemonic24` | `TestNewMnemonic24ManyValid` | Tracing the entropy buffer from read to words |
| **C5** | No secret reaches a log, error, `String()`, `%v`, or serialization | All priority 1 packages | `TestErrorsNoSecretLeak`, `TestValueFormatDoesNotLeakXi`, `TestValueFormatDoesNotLeakKey`, `TestAuditLogNeverContainsSecret` | Wrapped errors, reflection, copied structs, panics, and CLI usage errors that echo arguments |
| **C6** | Verification accepts only a valid signature for the given scheme, key, message, and context | `signature.Verify` | `TestACVPSigVer`, `TestCrossSchemeDoesNotVerify`, `TestTamperRejected`, liboqs differential tests | Wrong lengths, scheme mix-ups, and context handling |
| **C7** | Signing is always hedged; the public API offers no deterministic signing | `signature.Key.Sign` | `TestACVPSigGen` and `TestWycheproofSignSeed` check the backend's deterministic method, not the hedged path | Confirming no exported path reaches `SignDeterministic` |
| **C8** | A keyring entry cannot be opened after its metadata or ciphertext changes | `keyring/crypto.go`, `canonicalMetadata` | `TestLoadRejectsTamperedMetadata`, `TestLoadWrongKEK` | Finding two files with equal authenticated data but different meaning; see O1 |
| **C9** | A tampered entry cannot force Argon2id beyond the memory budget | `validateBlob`, `loadInner` | `TestLoadRejectsEntryOverBudget`, `TestValidateBlob`, `FuzzLoadEntry` | Extreme parameters, huge files, and parallel loads |
| **C10** | Storing an entry never replaces another and survives a crash | `writeEntry`, `publish` | `TestStoreConcurrentSameName`, `TestWriteTempFileFailures`, `TestWriteEntrySyncDirFails` | Races, symlinks, and unusual filesystems |
| **C11** | The keyring refuses a directory open to other users | `checkDir` | `TestOpenRefusesPermissiveDir` | Symlinks, ACLs, directory ownership, and changes after the check |
| **C12** | Multisig needs at least k distinct members, each with a valid signature | `multisig.Verify` | `TestThresholdMatrix`, `TestVerifyRejectsOutOfRangeSigner` | Duplicate keys, index tricks, and mixed schemes |
| **C13** | Multisig parsers are strict and bound their allocations | `ParsePubKey`, `ParseSignature` | `FuzzParsePubKey`, `FuzzParseSignature`, `TestParsePubKeyRejectsHugeMemberCount` | Finding two encodings for one value; see O7 for 32-bit builds |
| **C14** | `Destroy` wipes the seed chainpq holds and stops further signing | `wallet.Destroy` | `TestDestroy` | Finding copies that survive, and use during a concurrent `Destroy` |

## 6. Open observations

Found while writing this brief on 2026-12-16. None is fixed. O1 to O3 were
reproduced with a throwaway test; O4 to O7 come from reading the code and were
not reproduced. Please assess their severity rather than rediscover them.

| ID | Observation | Consequence |
|----|-------------|-------------|
| **O1** | `keyring.Load(name)` does not check that the entry's authenticated name equals `name`. Copying `a.json` over `b.json` makes `Load("b")` succeed and return wallet `a`. | Someone who can write to the directory can make the user sign with a different wallet of theirs, if both entries use the same passphrase. The returned metadata does show the name `a`. |
| **O2** | `Load` does not compare the restored wallet's fingerprint with the stored one. | If derivation changes, for example after a PQHD re-pin, an old entry opens without an error as a different key. Entries also carry no format version. |
| **O3** | The `keyring` library accepts an empty KEK. Only the CLI rejects it. | A library caller with an unset variable stores an entry that anyone who can read the file can open. |
| **O4** | `mnemonic` validation does not wipe the word indices or the buffer holding the decoded entropy (`verifyChecksum`). Generation wipes its byte buffers but not its indices. | An extra copy of the mnemonic's entropy stays in memory until it is reused. |
| **O5** | Mnemonic validation looks words up in a map and branches on their index bits. [SECURITY.md](SECURITY.md#side-channel-posture) lists only the generation side of this. | The documented list of secret-dependent paths is incomplete. The timing test includes this step and found no difference between the mnemonics it compared. |
| **O6** | The keyring reads entry files with no size limit, and checks the directory's mode but not its owner. | A writer to the directory can make a read use excessive memory. A directory owned by someone else is accepted if its mode is `0700` and it is readable, as when running as root. |
| **O7** | The multisig parsers convert a `uint32` count to `int` before the bounds check. On 32-bit targets a large count becomes negative and passes it. | A crafted input could cause a panic on 32-bit builds. The code comments assume 64-bit targets, but nothing enforces that. |

Known limits that are documented and accepted:

- Go strings and the `crypto/mldsa` private key cannot be wiped
  ([SECURITY.md](SECURITY.md#threat-model-notes)).
- Protection against copying a `Wallet` or `Key` is a `go vet` check, not a
  compiler error
  ([SECURITY.md](SECURITY.md#copy-protection-is-a-vet-check-not-a-compiler-guarantee)).
- `GODEBUG=fips140=only` is not supported, and the keyring is outside any FIPS
  validation ([SECURITY.md](SECURITY.md#fips-140-modes)).
- The audit log is best effort: a failed write is dropped, and anyone who can
  write to the directory can edit it ([KEYRING.md](KEYRING.md#audit-log)).
- The keyring does not run on Windows
  ([KEYRING.md](KEYRING.md#where-entries-live)).

## 7. Existing evidence

| Evidence | What it shows | What it does not show |
|----------|---------------|-----------------------|
| Official PQHD and BIP-39 vectors | Derivation matches the pinned sources | Behavior outside the vector inputs |
| NIST ACVP and Wycheproof vectors | The `crypto/mldsa` backend signs and verifies as expected | Anything about chainpq's derivation |
| [liboqs differential tests](LIBOQS-INTEROP.md) | Two ML-DSA implementations agree | That either is free of side channels |
| [BIP-32 review](ASSURANCE.md#2-bip-32-focused-review-2026-12-06) | `bip32.go` was checked against the standard, step by step | Independence: the project reviewed its own code |
| [Timing measurement](ASSURANCE.md#3-derivation-timing-measurement-2026-12-09) | No gross timing difference between two mnemonics per run | Resistance to cache, power, or other physical attacks |
| [Clean-code review](ASSURANCE.md#1-clean-code-audit-2026-12-07) | Structure and style of the core | Security; it also predates later packages and changes |
| Chain verifiers (Sui CLI, Soroban VM, NEAR VM) | The chains' own code accepts chainpq signatures | That any network executed a transaction |

## 8. Reproduce the checks

Run from the repository root unless the table says otherwise. `make tools
tools-lint` installs the pinned gate tools.

| Check | Command | Needs |
|-------|---------|-------|
| All gates, root module | `make gates` | Gate tools |
| All gates, root and adapters | `make gates-all` | Gate tools |
| End-to-end tests | `make test-e2e` | Go |
| Derivation timing | `make test-timing` | Go and a quiet machine |
| One fuzz target | `go test -run '^$' -fuzz '^FuzzCombine$' -fuzztime 60s ./experimental/pqhdv010` | Go |
| Official derivation vectors | `go test -run 'TestVectorXi\|TestIntermediatePinning' -v ./experimental/pqhdv010` | Go |
| NIST and Wycheproof vectors | `go test -run 'ACVP\|Wycheproof' -v ./signature` | Go |
| Validated FIPS module | `GOFIPS140=v1.26.0 go test ./signature ./wallet` | Go |
| liboqs differential tests | See [LIBOQS-INTEROP.md](LIBOQS-INTEROP.md#reproduce-locally) | liboqs, C compiler |
| Sui verifier | In `adapters/sui`: `SUI_CLI=/path/to/sui go test -tags suicli -run TestSuiCLIAccepts ./...` | Sui CLI 1.86.0 or later |
| Soroban contract | In `adapters/stellar`: `go test -tags soroban -run TestSorobanContract -v .` | Rust 1.91 or later |
| NEAR contract | In `adapters/near`: `go test -tags nearvm -run TestNearVMContract -v .` | Rust 1.95 or later |

The gates run `gofmt`, `go vet`, `golangci-lint`, complexity limits, tests, the
race detector, coverage of at least 90% per package, and `govulncheck`. The
coverage rule excludes `examples/` and `cmd/`. CI runs the gates on every push,
fuzzing daily, and the two contract checks weekly.

## 9. What the audit should deliver

1. The exact commit, toolchain, and packages reviewed, and what was left out.
2. A verdict on each claim in section 5: holds, fails, or not assessed.
3. A severity for each observation in section 6.
4. New findings, each with impact, a reproduction using throwaway secrets, and a
   suggested fix.
5. A re-check of the fixes, against a named commit.
6. A public version of the report.

Questions on which a second opinion matters most:

- Is the in-tree BIP-32 code justified, or should a reviewed library replace it?
- Are the default Argon2id parameters (3 passes, 64 MiB, 4 threads) adequate for
  protecting a wallet mnemonic?
- Is wiping worth its complexity, given that the mnemonic and the backend key
  cannot be wiped?
- Should the keyring bind an entry to its file name and to the derivation
  version, and how should existing entries migrate?

**Reporting.** Send findings through the private channel in
[SECURITY.md](SECURITY.md#reporting-a-vulnerability-responsible-disclosure), not
a public issue. Never include a real mnemonic, passphrase, or seed.
