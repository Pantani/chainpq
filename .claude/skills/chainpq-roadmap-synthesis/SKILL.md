---
name: chainpq-roadmap-synthesis
description: Merge the chainpq spec-tracker's external candidates and the code-auditor's internal findings into one prioritized next-steps plan (features, steps, fixes), reconciled with docs/ROADMAP.md and sequenced by impact, effort, and dependency above the hard audit gate. Use when producing or refreshing the chainpq next-steps plan from collected findings.
---

# chainpq roadmap synthesis

How the roadmap-synthesizer turns two raw candidate streams into a single plan
the maintainer can act on. You integrate and prioritize; you do not invent new
raw findings.

## Inputs

From the scratch directory `<workdir>` the orchestrator passes you:

- `<workdir>/spec-tracker-candidates.md` — external features, steps, tracking
- `<workdir>/code-auditor-findings.md` — internal fixes and hardening

Plus `docs/ROADMAP.md`, the existing roadmap you reconcile against.

## Method

1. **Join.** Where a spec candidate and a code finding describe the same thing,
   merge them into one item carrying both sources.
2. **Reconcile.** Tag each item against `docs/ROADMAP.md`: already-listed /
   partial (e.g. done on an unmerged branch) / new / superseded. Never re-propose
   completed work as new.
3. **Prioritize** on three axes — impact (unblocks real use or cuts risk), effort
   (S/M/L), and dependency (what must precede it, what is blocked on the PQHD
   draft) — into Now / Next / Later tiers, not a flat list.
4. **Preserve certainty.** Carry each item's confidence forward; a speculative
   spec item must not read as certain as a verified code bug.
5. **Keep the gate on top.** A distinct section restates the hard gate (stable
   PQHD v1.0 + independent audit + drop EXPERIMENTAL) and what currently blocks
   it. No item implies real-funds readiness.

## Output

Return the plan as your final message, in the structure defined in the
roadmap-synthesizer agent file: executive summary → hard gate → Now/Next/Later
→ reconciliation table → open questions. When the plan contains durable roadmap
changes, propose the concrete edits to `docs/ROADMAP.md`; the living roadmap is
the home for durable output, not a separate dated plan file.

## Guardrails

- If an input is thin or missing, say so in the plan and lower confidence on the
  affected tier — proceed, do not block.
- On a spec-vs-code conflict, surface a decision item; do not silently pick one.
- Every item ends in something the maintainer can start tomorrow: a concrete
  first step and an observable done-condition.
