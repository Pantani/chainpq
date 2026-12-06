---
name: chainpq-code-audit
description: Audit the chainpq Go implementation across all three modules (root, adapters/cosmos, adapters/ethereum) plus examples/ and e2e/ for gaps, technical debt, documentation drift, test/coverage holes, correctness and secret-handling bugs, and supply-chain surface — producing concrete, evidence-backed fix/hardening candidates. Use whenever analyzing what chainpq should fix or harden next, checking whether code matches its docs/CHANGELOG, or when the next-steps/roadmap harness needs the internal-signal pass. Pushy: invoke for any "what's wrong / what should we fix or harden in chainpq" question.
---

# chainpq code audit

This skill is how the code-auditor turns the actual Go implementation into
grounded fix/hardening candidates. The rule is evidence over assertion: cite
`file:line`, and run cheap deterministic checks rather than guessing.

## The modules (don't forget the submodules)

```
.                       root module (mnemonic, derivation, experimental/pqhdv010,
                        signature, wallet, errors.go, doc.go, examples/, e2e/)
adapters/cosmos         separate go.mod — cosmos-sdk interop
adapters/ethereum       separate go.mod — EIP-712-style smart-account prototype
```

Build/test/govulncheck must be run **inside each module directory**; root
commands do not cover the adapter submodules.

## Highest-value audits: cross the boundaries

Bugs hide at the seams. Prioritize comparisons over single-file reads:

- **Code vs docs.** Does the implementation match `docs/COMPATIBILITY.md`,
  `docs/DERIVATION.md`, `docs/SECURITY.md`? Are the asserted ML-DSA-65 constants
  (xi 32 B, pubkey 1952 B, sig 3309 B, OID, security category 3) actually
  asserted in tests?
- **Code vs CHANGELOG/README.** Do these describe dependencies/behavior the code
  no longer has (or never had)? Dependency descriptions drift fast — verify the
  real `go.mod`/`go.sum` and `git log` against the prose. (Known suspect: btcd
  may be described as present while removed on an unmerged branch.)
- **Adapter vs core.** Do the adapters use only what the core actually exports?
  Do their caveats (derivation parity = NO, Go-only verification) still hold?

## Secret handling (top severity)

Verify chainpq's core claim directly in code: no mnemonic, passphrase, seed,
`xi`, or private key reaches any log, `error` string, `String()`, `%v`
formatter, or serialization; `Destroy` wipes retained buffers best-effort. A
leak path is a high-severity finding. Check the `fmt.Formatter`/redaction code
paths specifically.

## Quality gates to measure against

≥90% per-package coverage (examples/* excluded), cyclomatic ≤6, cognitive ≤8,
race-clean, fuzzing with persisted corpus, govulncheck across all three modules.
Flag packages near the coverage floor and any finding whose fix would strain a
gate.

## Deterministic checks to run (quote the output)

- `go build ./...`, `go vet ./...` (per module)
- `go test ./... -race` and coverage (`-cover`) per module
- `govulncheck ./...` per module
- `git log --oneline -15`, `git status`, targeted `git diff` to spot drift and
  unmerged work
- `.golangci.yml` / `Makefile` targets for the real gate definitions

Record every command and its pass/fail in the output's **Verification run**
section. Never claim a check passed without having run it.

## Guardrails

- Severity honestly: correctness/secret-leak = high; debt = medium; style = nit.
  Do not inflate to pad the report.
- Propose the least-risk fix that holds the gates; note where a fix needs new
  pinned vectors or coordinated doc updates.
