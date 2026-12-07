---
name: chainpq-code-audit
description: Audit the chainpq Go implementation across every module (root plus each adapters/<chain>, plus examples/ and e2e/) for correctness and secret-handling bugs, documentation drift, test and coverage holes, technical debt, and supply-chain surface — producing concrete, evidence-backed fix and hardening candidates. Use when analyzing what chainpq should fix or harden next, checking whether code matches its docs and CHANGELOG, or running the internal-signal pass of the next-steps harness.
---

# chainpq code audit

How the code-auditor turns the Go implementation into grounded fix and hardening
candidates. The rule is evidence over assertion: cite `file:line`, and run cheap
deterministic checks rather than guessing.

## Modules

```
.                    root module: mnemonic, derivation, experimental/pqhdv010,
                     signature, wallet, errors.go, doc.go, examples/, e2e/
adapters/<chain>     one submodule per chain, each a separate go.mod
```

List the submodules with `ls adapters/`; do not assume a fixed set. Build, test,
and `govulncheck` run inside each module directory — root commands do not reach
the submodules.

## Cross the boundaries

Bugs hide at the seams. Prioritize comparisons over single-file reads:

- **Code vs docs.** Does the implementation match `docs/COMPATIBILITY.md`,
  `docs/DERIVATION.md`, and `docs/SECURITY.md`? Are the asserted ML-DSA-65
  constants (xi 32 B, pubkey 1952 B, sig 3309 B, OID, security category 3)
  actually checked in tests?
- **Code vs CHANGELOG/README.** Do these describe dependencies or behavior the
  code no longer has? Dependency prose drifts fast — verify the real
  `go.mod`/`go.sum` and `git log` against it.
- **Adapter vs core.** Do the adapters use only what the core exports? Do their
  caveats (derivation parity, Go-only verification, which scheme each chain
  actually verifies) still hold against upstream reality?

## Secret handling (top severity)

Verify chainpq's core claim directly in code: no mnemonic, passphrase, seed,
`xi`, or private key reaches any log, `error` string, `String()`, `%v`
formatter, or serialization, and `Destroy` wipes retained buffers best-effort. A
leak path is a high-severity finding. Check the `fmt.Formatter` and redaction
code paths specifically.

## Quality gates to measure against

≥90% per-package coverage (examples excluded), cyclomatic ≤6, cognitive ≤8,
race-clean tests, fuzzing with persisted corpus, and `govulncheck` across every
module. Flag packages near the coverage floor and any finding whose fix would
strain a gate. Confirm the real gate definitions in `.golangci.yml` and the
`Makefile` rather than trusting this list.

## Checks to run (quote the output)

Per module: `go build ./...`, `go vet ./...`, `go test ./... -race`, coverage
(`-cover`), `govulncheck ./...`. Across the repo: `git log --oneline -15`,
`git status`, and targeted `git diff` to spot drift and unmerged work. Record
every command and its pass/fail in the output's `Verification run` section.

## Guardrails

- Rate severity honestly: a correctness or secret-leak bug is high, debt is
  medium, style is a nit. Do not inflate to pad the report.
- Propose the least-risk fix that holds the gates, and note where a fix needs new
  pinned vectors or coordinated doc updates.
