# CLAUDE.md

## Harness: chainpq next-steps (spec + code → prioritized plan)

**Goal:** study chainpq across its specs and its Go implementation and produce a
sourced, prioritized plan of new features, steps, and fixes.

**Trigger:** for any request to plan, audit, or decide chainpq's next steps /
roadmap (e.g. "what should we do next?", "próximos passos", "analyze and give me
a plan", "re-run / update / refresh the plan", "just re-audit the code"), use the
`chainpq-next-steps` skill. Trivial one-off questions can be answered directly.

The orchestrator fans out `spec-tracker` (external specs/upstream) and
`code-auditor` (internal Go, all three modules) in parallel, then
`roadmap-synthesizer` merges them. Agents live in `.claude/agents/`, skills in
`.claude/skills/`; intermediate artifacts land in `_workspace/`.

**Change log:**
| Date | Change | Target | Reason |
|------|--------|--------|--------|
| 2026-12-06 | Initial build | whole harness (3 agents + 4 skills + pointer) | /harness: study new features, steps, and fixes for next steps |
