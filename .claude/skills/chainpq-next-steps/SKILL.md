---
name: chainpq-next-steps
description: Orchestrate the chainpq next-steps harness — study the project (spec + code) and produce a prioritized plan of new features, steps, and fixes. Fans out a spec-tracker (external specs/upstream) and a code-auditor (internal Go across all modules) in parallel, then a roadmap-synthesizer merges them into one plan reconciled with docs/ROADMAP.md. Use when asked what chainpq should do next, to build/analyze a next-steps plan or roadmap, to study new post-quantum functionality, to audit for fixes/hardening, OR for any follow-up: "run it again", "re-run", "update the plan", "revise", "refresh", "just the spec part again", "only re-audit the code", "improve the plan from last time", "próximos passos", "o que fazer agora". Pushy: invoke for any chainpq roadmap / next-steps / "analyze and give me a plan" request; answer trivial one-off questions directly without it.
---

# chainpq next-steps orchestrator

Turns "what should chainpq do next?" into a sourced, prioritized plan by crossing
two independent signals — external specs and the internal implementation.

**Execution mode: hybrid (parallel sub-agents → lead synthesis).** The two
collectors run as parallel background sub-agents (no cross-talk needed while
collecting); the synthesizer runs last as the lead. If a true agent-team
runtime (TeamCreate/SendMessage/TaskCreate) is available in the session, the
same three roles and the same `_workspace/` file contract apply — only the
spawn mechanism changes.

## Team

| Agent | Role | Skill |
|-------|------|-------|
| `spec-tracker` | external: specs/upstream → feature/step candidates | `chainpq-spec-tracking` |
| `code-auditor` | internal: Go across 3 modules → fix/hardening candidates | `chainpq-code-audit` |
| `roadmap-synthesizer` (lead) | merge + prioritize into one plan | `chainpq-roadmap-synthesis` |

All agents use `model: "opus"`.

## Phase 0 — context check (initial vs refresh vs partial)

Before dispatching, check `_workspace/`:

- **No `_workspace/`** → initial run. Create it; run both collectors then the
  synthesizer.
- **`_workspace/` exists + user asked for a partial refresh** ("just re-run the
  spec part", "re-audit the code") → re-task only that collector, then re-run
  the synthesizer against the refreshed + retained artifact.
- **`_workspace/` exists + user gave new inputs/focus** → move the old one to
  `_workspace_prev/`, then full re-run.

## Phase 1 — parallel collection

Dispatch **in parallel**, each with `model: "opus"`:

1. `code-auditor` → `_workspace/01_code-auditor_findings.md`
2. `spec-tracker` → `_workspace/02_spec-tracker_candidates.md`

Pass each: the repo context (README, `docs/ROADMAP.md`, `docs/DERIVATION.md`,
`docs/COMPATIBILITY.md`, `CHANGELOG.md`) and any focus areas from the user. Give
each its role boundary explicitly (auditor stays in-repo; tracker stays in
specs/upstream).

## Phase 2 — synthesis

Run `roadmap-synthesizer` once both artifacts exist. It reads both +
`docs/ROADMAP.md`, writes `_workspace/03_roadmap-synthesizer_plan.md`, and
returns the plan as the deliverable.

## Data flow & workspace

File-based: `_workspace/{nn}_{agent}_{artifact}.md`. Final plan is
`_workspace/03_roadmap-synthesizer_plan.md`; present it to the user and keep the
intermediate files for audit trail. Naming is fixed so a refresh run finds prior
output.

## Error handling

- A collector that fails after one retry: proceed to synthesis with the other
  artifact, and the synthesizer states the gap and lowers confidence on the
  affected tier. Never block the whole plan on one agent.
- Conflicting signals (spec says X, code does Y): the synthesizer keeps both and
  raises a decision item; nothing is silently dropped.
- Unverifiable spec claim: carried as `Confidence: speculative`, never as fact.

## Guardrails

- The hard gate (stable PQHD v1.0 + independent audit + drop EXPERIMENTAL) sits
  above every proposed item; nothing implies real-funds readiness.
- No secret material is ever emitted into any artifact.
- Spec claims are sourced; re-pin recommendations describe the coordinated move
  (code + vectors + pin + CHANGELOG), never a bare commit bump.

## Test scenarios

**Normal flow.** User: "analyze chainpq and give me a plan for next steps."
→ Phase 0 sees no `_workspace/` → both collectors run in parallel → synthesizer
merges → user gets a Now/Next/Later plan with a reconciliation table vs
`docs/ROADMAP.md` and an open-questions section.

**Error flow.** The spec-tracker's web access fails mid-run. → After one retry it
writes a thin, speculative-labeled artifact → the synthesizer proceeds on the
code-auditor's verified findings, marks the external tier low-confidence, and the
plan explicitly flags that spec tracking needs a re-run. No crash, partial but
honest plan.

**Partial-refresh flow.** User (later): "re-audit the code, specs are fine."
→ Phase 0 sees `_workspace/`, re-tasks only `code-auditor`, retains the spec
artifact, re-runs the synthesizer → refreshed plan diffed against the prior one.
