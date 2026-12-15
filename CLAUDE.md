# CLAUDE.md

## What chainpq is

A post-quantum HD wallet interoperability laboratory. It derives keys with the
**PQHD v0.1.0 draft** path, signs with **ML-DSA** (FIPS 204, via stdlib
`crypto/mldsa`, Go 1.27+), and bridges the result to blockchains through isolated
adapter submodules. Status: **alpha (`v0.x`), EXPERIMENTAL** — not audited, not
FIPS-certified, must not protect real funds.

## Layout

- Root module (`.`): `mnemonic`, `derivation`, `experimental/pqhdv010`,
  `signature`, `wallet`, `errors.go`, `doc.go`, plus `examples/` and `e2e/`.
- `adapters/<chain>`: one submodule per chain, each its own `go.mod`. Build, test,
  and `govulncheck` run inside each module directory; root commands do not reach
  the submodules.
- `docs/`: the living reference, indexed by `docs/README.md` — `ROADMAP.md`
  (status + prioritized next steps + per-chain convergence + hard gate),
  `DERIVATION.md`, `SLIP10-DERIVATIONS.md` (the NEAR + Sui alternate paths),
  `COMPATIBILITY.md`, `KEYRING.md`, `CLI.md`, `SECURITY.md`, `DEPENDENCIES.md`,
  `ASSURANCE.md` (pre-audit internal reviews: clean-code + BIP-32), and
  `LIBOQS-INTEROP.md`. Treat these as the source of truth and keep them current
  with the code.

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
("what should we do next?", "analyze and give me a plan",
"re-run / refresh the plan", "just re-audit the code"), use the
`chainpq-next-steps` skill. Answer trivial one-off questions directly.

It runs two collectors in parallel — `spec-tracker` (external specs and upstream)
and `code-auditor` (internal Go across all modules) — then `roadmap-synthesizer`
merges them into one plan reconciled with `docs/ROADMAP.md`. Agents live in
`.claude/agents/`, skills in `.claude/skills/`. Intermediate artifacts go to a
transient scratch directory outside the repo tree, never committed; durable
output lands in `docs/ROADMAP.md`.

## Harness: liboqs interop

**Goal:** Prove chainpq's ML-DSA backend (stdlib `crypto/mldsa`) interoperates
with an external reference implementation (Open Quantum Safe **liboqs**), compare
their performance, and decide what — if anything — chainpq should adopt, borrow,
or ignore. liboqs stays a **test-only oracle**, never a runtime dependency.

**Trigger:** For any request to analyze, differential-test, benchmark, or
evaluate liboqs (or another external PQ crypto library) for chainpq — or
follow-ups like "re-run the interop tests", "re-benchmark against liboqs",
"did liboqs move?", "rebuild the bridge" — use the `liboqs-interop-analysis`
skill. Trivial one-off questions: answer directly.

It runs (sub-agent fan-out, team tooling is unavailable in Claude Code): build
liboqs + cgo bridge (`liboqs-interop-tester`), then in parallel differential
tests, benchmarks, and a feature survey (`pqc-benchmark-analyst`,
`liboqs-feature-scout`), merged by `interop-report-synthesizer` into one report
reconciled with `docs/`. The liboqs build, cgo bridge, and all artifacts live in
a transient scratch dir, never committed.

**Change log:**
| Date | Change | Target | Reason |
|------|--------|--------|--------|
| 2026-12-09 | Initial build | agents + skills (liboqs-interop) | New domain: liboqs interop analysis |
