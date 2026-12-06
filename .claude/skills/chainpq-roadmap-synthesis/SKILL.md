---
name: chainpq-roadmap-synthesis
description: Merge the chainpq spec-tracker's external candidates and the code-auditor's internal findings into one prioritized next-steps plan (features, steps, fixes), reconciled with docs/ROADMAP.md and sequenced by impact/effort/dependency above the immovable audit gate. Use whenever producing or refreshing the chainpq next-steps plan from collected findings. Pushy: invoke for any "give me the prioritized chainpq plan / roadmap" synthesis step.
---

# chainpq roadmap synthesis

This skill is how the roadmap-synthesizer turns two raw candidate streams into a
single plan the maintainer can act on. You integrate and prioritize; you do not
invent new raw findings.

## Inputs

- `_workspace/02_spec-tracker_candidates.md` — external (features/steps/tracking)
- `_workspace/01_code-auditor_findings.md` — internal (fixes/hardening)
- `docs/ROADMAP.md` — the existing roadmap you must reconcile against

## Method

1. **Join.** Where a spec candidate and a code finding describe the same thing,
   merge into one item carrying both sources.
2. **Reconcile.** Tag each item against `docs/ROADMAP.md`: already-listed /
   partial (e.g. done on an unmerged branch) / new / superseded. Never
   re-propose completed work as new.
3. **Prioritize on three axes:** impact (unblocks real use or cuts risk),
   effort (S/M/L), dependency/risk (what must precede it; what is blocked on the
   PQHD draft). Produce **Now / Next / Later** tiers, not a flat list.
4. **Preserve certainty.** Carry each item's confidence/evidence forward; a
   speculative spec item must not read as certain as a verified code bug.
5. **Keep the gate on top.** A distinct section restates the hard gate (stable
   PQHD v1.0 + independent third-party audit + drop EXPERIMENTAL) and what
   currently blocks it. No item implies real-funds readiness.

## Output shape

Follow the structure in the roadmap-synthesizer agent file: executive summary →
hard gate → Now/Next/Later (each item: Type, Impact, Effort, Depends-on,
Confidence, first step, Done-when, Sources) → reconciliation table → open
questions/decisions. Write to `_workspace/03_roadmap-synthesizer_plan.md` and
return it as the final message.

## Guardrails

- If an input is thin or missing, say so in the plan and lower confidence on the
  affected tier — proceed, do not block.
- On spec-vs-code conflicts, surface a decision item; do not silently pick one.
- Every item ends in something the maintainer can start tomorrow: a concrete
  first step and an observable done-condition.
