# Contributing to chainpq

Thanks for your interest in chainpq. It is an **experimental, pre-audit**
post-quantum HD-wallet laboratory — please read the
[security status](../docs/SECURITY.md) before you start, and never use keys it
produces to protect real funds.

By participating you agree to abide by our
[Code of Conduct](CODE_OF_CONDUCT.md).

## Ways to contribute

- **Report a bug** — open a [Bug report](https://github.com/Pantani/chainpq/issues/new?template=bug_report.yml).
- **Propose a feature or chain adapter** — open a
  [Feature request](https://github.com/Pantani/chainpq/issues/new?template=feature_request.yml).
- **Report a vulnerability** — do **not** open a public issue; follow
  [responsible disclosure](../docs/SECURITY.md#reporting-a-vulnerability-responsible-disclosure).
- **Send a pull request** — see below.

## Development setup

| Requirement | Detail |
|-------------|--------|
| Go | **1.27+** (`crypto/mldsa` must ship with the toolchain) |
| Lint | `golangci-lint` **v2.15.0** (pinned in CI; `brew install golangci-lint` on macOS) |
| Gate tools | `make tools` installs `gocyclo`, `gocognit`, and `govulncheck` |

chainpq is a **multi-module** repository: the root library plus one Go module
per chain under `adapters/*` (each with its own `go.mod`). Run the gates from
the module directory whose code you changed.

## Quality gates (run before every PR)

CI runs the same gate suite the `Makefile` exposes, on Linux and macOS, for the
root module **and** every adapter module. Reproduce it locally:

```bash
make gates          # fmt, vet, lint, gocyclo<=6, gocognit<=8, test -race, coverage>=90%, govulncheck
```

Or the individual targets while iterating:

```bash
make fmt vet lint   # formatting + static analysis
make test-race      # tests with the race detector
make cover          # fails if any library package is below 90% coverage
make vuln           # govulncheck
```

For an adapter, `cd` into its module first (the gate script path is relative to
the repo root):

```bash
cd adapters/cosmos && bash ../../scripts/gates.sh 90.0
```

The build-tagged end-to-end tests are not part of the default `./...` run:

```bash
go test -race -tags=e2e ./e2e/
```

### Hard rules

- **No hand-rolled cryptography.** ML-DSA is `crypto/mldsa`; BIP-39/PQHD use the
  standard library; secp256k1 scalar math is delegated to the reviewed
  `decred/dcrd` package. Do not add a new crypto primitive from scratch.
- **No secrets in output.** Mnemonic, passphrase, seed, intermediate bytes,
  private key, and the 32-byte `xi` must never appear in logs, error values,
  `String()`/`GoString()`, struct-tag serialization, or examples.
- **Keep the pin and the vectors together.** If PQHD v0.1.0 changes, the upstream
  commit pin, the test vectors, and the code move in the same PR — never the
  code alone.
- **Coverage ≥ 90%** per library package; new code ships with tests.

## Commit messages and PR titles

chainpq follows [Conventional Commits](https://www.conventionalcommits.org/).
Both your commits and your **PR title** must start with a type, optionally
scoped, for example:

```
feat(adapters/cosmos): add Bech32 address derivation
fix(signature): reject non-ML-DSA-65 keys in Sign
docs(roadmap): record Ethereum adapter as tracking-only
```

Allowed types: `feat`, `fix`, `docs`, `chore`, `refactor`, `test`, `build`,
`ci`, `perf`, `style`, `revert`. A CI check (**Semantic PR title**) enforces
this on the PR title.

## Changelog

Every PR that changes behavior must add an entry under the `[Unreleased]`
section of [`CHANGELOG.md`](../CHANGELOG.md), following
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
(`Added` / `Changed` / `Fixed` / `Removed` / `Security`). A CI check
(**Changelog Enforcer**) fails the PR if `CHANGELOG.md` is untouched. For a PR
that genuinely needs no entry (pure CI tweaks, typo fixes), apply the
**`skip-changelog`** label.

## Pull request checklist

1. Branch off `main`.
2. `make gates` passes in every module you touched (plus the `e2e` tests if
   relevant).
3. PR title is a valid Conventional Commit.
4. `CHANGELOG.md` updated (or the `skip-changelog` label applied).
5. Fill in the PR template and link any related issue.

Maintainers review via [CODEOWNERS](CODEOWNERS). Thank you for helping keep the
post-quantum wallet experiments honest.
