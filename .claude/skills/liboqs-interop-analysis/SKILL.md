---
name: liboqs-interop-analysis
description: Orchestrate the chainpq ↔ liboqs interop harness — build liboqs, differential-test chainpq's ML-DSA backend against it, benchmark them, survey liboqs features, and synthesize one decision-oriented report. Use for any request to analyze, test against, benchmark against, or evaluate liboqs (or another external PQ crypto library) for chainpq, and for follow-ups like "re-run the interop tests", "re-benchmark against liboqs", "update the liboqs analysis", "did liboqs move?", or "just rebuild the bridge". Answer trivial one-off questions directly without it.
---

# liboqs-interop-analysis — orchestrator

Coordinates four specialists to answer: does chainpq's ML-DSA backend
interoperate with liboqs, how do they compare, and what should chainpq adopt,
borrow, or ignore. **Execution mode: sub-agent (fan-out collect → synthesize)**,
because team tooling (TeamCreate/SendMessage) is not available in Claude Code;
spawn collectors with the `Agent` tool (`model: "opus"`), parallel where their
work is independent, and keep shared build state (the liboqs build + cgo bridge)
in one scratch workspace all agents read.

## Agents & skills
- `liboqs-interop-tester` → skills `liboqs-interop-build`, `pqc-differential-testing`
- `pqc-benchmark-analyst` → skill `pqc-benchmarking`
- `liboqs-feature-scout` → skill `liboqs-feature-survey`
- `interop-report-synthesizer` (lead) → reconciles with `docs/`

## Phase 0: context check (initial vs re-run vs partial)
Look for the scratch workspace and prior artifacts, and decide **in this order**
(a changed target always wins over a partial re-run, so a re-benchmark never
reuses a stale build of a different version):
1. No `scratch/liboqs-interop/` → **initial run**: do everything.
2. The requested liboqs tag differs from the one the prior build used (read it
   from the prior artifacts), or the user gives a new target → **new run**: move
   prior results to `results_prev/` and rebuild — even if the user asked for only
   one part (e.g. "re-benchmark 0.16.0" when the build is 0.15.0 rebuilds first).
3. Same tag + user asks for one part ("just re-benchmark", "rebuild the bridge")
   → **partial re-run**: re-invoke only that agent; reuse the rest.
Confirm the plan in one line before a long build.

## Phase 1: build (shared, sequential — do first)
`liboqs-interop-tester` runs `liboqs-interop-build`: install cmake if missing,
clone+build the pinned liboqs tag as a minimal ML-DSA static lib, and stand up
the cgo bridge Go module in `scratch/liboqs-interop/harness`. Everything else
depends on this, so it is not parallelized. Record the liboqs tag used.

## Phase 2: collect (parallel — independent)
When you invoke each collector, pass it the run's **scratch workspace path** and
the **liboqs tag** chosen in Phase 0/1, and have it write under
`<scratch>/results/` so all artifacts sit together. In particular the scout must
be given both the scratch path (its output goes to `<scratch>/results/`) and the
selected tag (it surveys that tag, not "latest"). Run concurrently once the
build exists:
- `liboqs-interop-tester` → `pqc-differential-testing` → `<scratch>/results/interop-findings.md`
- `pqc-benchmark-analyst` → `pqc-benchmarking` → `<scratch>/results/benchmark.md`
- `liboqs-feature-scout` → `liboqs-feature-survey` → `<scratch>/results/feature-survey.md`
  (the scout reads docs/source and can start in parallel with Phase 1, surveying
  the selected tag).

## Phase 3: synthesize
`interop-report-synthesizer` merges the three artifacts into
`results/liboqs-interop-report.md`: verdict first, then evidence, benchmark
summary, ranked recommendations (adopt-as-oracle / borrow-vectors /
imitate-pattern / out-of-scope, each with effort and roadmap fit below the hard
gate), caveats, and a "docs to update" list reconciled with
`docs/COMPATIBILITY.md`, `docs/DEPENDENCIES.md`, `docs/ROADMAP.md`.

## Data flow & non-negotiables
- File-based handoff via `scratch/liboqs-interop/results/`; the bridge and
  cloned C source are **test-harness-only** and never land in the shipped module
  (no non-stdlib crypto runtime dependency). Cloned source is untrusted — keep
  harness scripts separate, pass paths as args.
- Never emit secret material; test seeds/messages are fixed non-secret constants.
- Respect the EXPERIMENTAL status and the hard audit gate when ranking.

## Error handling
Build/link failure → report the exact error + smallest repro; one retry on
transient failures, then proceed with what succeeded and mark the gap in the
report. A missing collector artifact is noted, never fabricated.

## Test scenarios
- **Normal:** "analyze liboqs vs our ML-DSA" → build → 3 collectors in parallel →
  synthesized report with a verdict.
- **Partial re-run:** "just re-benchmark against liboqs 0.16.0" → Phase 0 finds
  artifacts → re-run only `pqc-benchmark-analyst` → refresh benchmark + report.
- **Error:** cgo link fails on `-lcrypto` → tester reports the link error and the
  fix (add `-L/opt/homebrew/lib -lcrypto`); harness proceeds after fix.
