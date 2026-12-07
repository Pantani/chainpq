---
name: chainpq-next-steps
description: Orchestrate the chainpq next-steps harness — study the project across its specs and its Go code and produce a prioritized plan of features, steps, and fixes. Runs a spec-tracker (external specs and upstream) and a code-auditor (internal Go across all modules) in parallel, then a roadmap-synthesizer merges them into one plan reconciled with docs/ROADMAP.md. Use for any request to plan, audit, or decide chainpq's next steps or roadmap, and for follow-ups like "run it again", "update the plan", "just re-audit the code", "próximos passos", "o que fazer agora". Answer trivial one-off questions directly without it.
---

# chainpq next-steps orchestrator

Turns "what should chainpq do next?" into a sourced, prioritized plan by crossing
two independent signals — external specs and the internal implementation.

## Roles

| Agent | Signal | Skill |
|-------|--------|-------|
| `spec-tracker` | external: specs and upstream → feature/step candidates | `chainpq-spec-tracking` |
| `code-auditor` | internal: Go across all modules → fix/hardening candidates | `chainpq-code-audit` |
| `roadmap-synthesizer` (lead) | merge and prioritize into one plan | `chainpq-roadmap-synthesis` |

All three run on `model: opus`. The two collectors run in parallel; the
synthesizer runs last.

## Scratch directory

The collectors hand their artifacts to the synthesizer through files, so they
need a shared directory. Create a transient one outside the repository tree
(`mktemp -d`) and pass its absolute path to every agent as `<workdir>`. Do not
write these artifacts inside the repo — they are intermediate, not deliverables,
and must never show up in `git status`.

The artifacts are:

- `<workdir>/code-auditor-findings.md`
- `<workdir>/spec-tracker-candidates.md`

## Flow

1. **Context.** Decide initial vs refresh. For a refresh, copy any retained prior
   artifact the user wants kept (e.g. "specs are fine, just re-audit the code")
   into the new `<workdir>` so the relevant agent updates it instead of starting
   blank.
2. **Collect (parallel).** Dispatch `code-auditor` and `spec-tracker` together.
   Pass each the repo context (README, `docs/ROADMAP.md`, `docs/DERIVATION.md`,
   `docs/COMPATIBILITY.md`, `CHANGELOG.md`), its `<workdir>`, and any focus the
   user gave. State each one's boundary: the auditor stays in-repo, the tracker
   stays in specs and upstream.
3. **Synthesize.** Once both artifacts exist, run `roadmap-synthesizer`. It reads
   both plus `docs/ROADMAP.md` and returns the prioritized plan.
4. **Deliver.** Present the plan to the user. When it contains durable roadmap
   changes, offer to fold them into `docs/ROADMAP.md` — the living roadmap, not a
   separate dated file.

## Guardrails

- A collector that fails after one retry does not block the plan: proceed on the
  other artifact, and the synthesizer states the gap and lowers confidence on the
  affected tier.
- On conflicting signals (spec says X, code does Y), the synthesizer keeps both
  and raises a decision item; nothing is silently dropped.
- The hard gate (stable PQHD v1.0 + independent audit + drop EXPERIMENTAL) sits
  above every proposed item; nothing implies real-funds readiness.
- No secret material is ever written to any artifact.
- A spec claim is sourced; a re-pin recommendation describes the coordinated move
  (code + vectors + pin + CHANGELOG), never a bare commit bump.
