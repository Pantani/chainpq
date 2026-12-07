# CLAUDE.md

## What chainpq is

A post-quantum HD wallet interoperability laboratory. It derives keys with the
**PQHD v0.1.0 draft** path, signs with **ML-DSA** (FIPS 204, via stdlib
`crypto/mldsa`, Go 1.27+), and bridges the result to blockchains through isolated
adapter submodules. Status: **v0.1.0-alpha, EXPERIMENTAL** — not audited, not
FIPS-certified, must not protect real funds.

## Layout

- Root module (`.`): `mnemonic`, `derivation`, `experimental/pqhdv010`,
  `signature`, `wallet`, `errors.go`, `doc.go`, plus `examples/` and `e2e/`.
- `adapters/<chain>`: one submodule per chain, each its own `go.mod`. Build, test,
  and `govulncheck` run inside each module directory; root commands do not reach
  the submodules.
- `docs/`: the living reference — `ROADMAP.md`, `DERIVATION.md`,
  `COMPATIBILITY.md`, `SECURITY.md`, `DEPENDENCIES.md`, `BIP32-REVIEW.md`. Treat
  these as the source of truth and keep them current with the code.

## Non-negotiables

- **No secret leaks.** No mnemonic, passphrase, seed, `xi`, or private key may
  reach a log, `error`, `String()`, `%v`, or serialization. `Destroy` wipes
  best-effort.
- **Quality gates** (see `.golangci.yml` and `Makefile`): ≥90% per-package
  coverage, cyclomatic ≤6, cognitive ≤8, race-clean tests, fuzzing with persisted
  corpus, `govulncheck` across every module.
- **No hand-rolled crypto.** Primitives come from the standard library or a
  reviewed dependency.
- **The PQHD pin moves as a unit:** code + vectors + pin + CHANGELOG together,
  never a bare commit bump. Keys are not stable across draft revisions.
- **The hard gate** stands above every feature: stable PQHD v1.0 + independent
  audit + dropping EXPERIMENTAL, before any real use.

## Next-steps harness

For any request to plan, audit, or decide chainpq's next steps or roadmap
("what should we do next?", "próximos passos", "analyze and give me a plan",
"re-run / refresh the plan", "just re-audit the code"), use the
`chainpq-next-steps` skill. Answer trivial one-off questions directly.

It runs two collectors in parallel — `spec-tracker` (external specs and upstream)
and `code-auditor` (internal Go across all modules) — then `roadmap-synthesizer`
merges them into one plan reconciled with `docs/ROADMAP.md`. Agents live in
`.claude/agents/`, skills in `.claude/skills/`. Intermediate artifacts go to a
transient scratch directory outside the repo tree, never committed; durable
output lands in `docs/ROADMAP.md`.
