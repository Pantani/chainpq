---
name: chainpq-spec-tracking
description: Track the external specifications and upstream efforts chainpq depends on — the PQHD v0.1.0 draft, FIPS 203/204/205, cosmos-sdk post-quantum/BIP-85 work (PR #26872), ERC-8499, BIP-39/BIP-85/SLIP-44 — and turn their current state into sourced feature/step/fix candidates. Use whenever analyzing what new post-quantum functionality or spec alignment chainpq should pursue, when checking whether the pinned PQHD draft or any upstream has moved, or when the next-steps/roadmap harness needs the external-signal pass. Pushy: invoke this for any "what should chainpq build/track next from the specs" question.
---

# chainpq spec tracking

chainpq's roadmap is driven by specs it does not own. A feature is only worth
proposing if the spec/upstream actually supports it today. This skill is how the
spec-tracker produces grounded, sourced candidates.

## Why sourcing is non-negotiable

This is a security-critical crypto library. "The draft changed" or "FIPS allows
X" with no source can send an implementer down a path that corrupts key
derivation. Every candidate must be traceable to a primary source so the
maintainer can verify it independently. When you cannot verify, you say so — an
honest "unverified" is useful; a confident wrong claim is harmful.

## What to track (and where to look first)

Read the repo's own pins first, then check upstream for drift:

1. **PQHD v0.1.0 draft** — pinned in `docs/DERIVATION.md` and
   `testdata/pqhd-v0.1.0/PROVENANCE.json` to one commit (`github.com/pqdh/pqhd`).
   Check: has the upstream advanced? Are there release tags yet? Did the path,
   BIP-85 step, SHAKE256 expansion, `xi`, or registry indices change? Movement
   here means a coordinated re-pin (code + vectors + pin together), never a code
   bump alone.
2. **PQHD registry** — sibling indices 200 (ML-DSA-44), 201 (ML-DSA-65, active),
   202 (ML-DSA-87). Any newly-activated scheme is a feature candidate behind the
   existing `signature` wrapper with its own pinned vectors.
3. **FIPS** — 204 (ML-DSA, in use), 203 (ML-KEM, key establishment), 205
   (SLH-DSA, stateless hash). Check Go stdlib support status (`crypto/mldsa` is
   stdlib from 1.27; is `crypto/mlkem` / an SLH-DSA path available?).
4. **Cosmos SDK PQ / BIP-85** — cosmos-sdk PR #26872 and related discussion.
   chainpq's interop goal is identical keys from independently-built wallets,
   which depends on agreement about **derivation**, not just the signature
   scheme. Track where the consensus is heading vs chainpq's current BIP-85 step.
5. **Ethereum / ERC-8499** — ERC-8499 is BIP-39→HKDF-SHA512 derivation for
   **SLH-DSA**, a *different* scheme from chainpq's ML-DSA/PQHD. Track account-
   abstraction (ERC-4337 / EIP-7702) movement relevant to on-chain PQ verification.

## Method

- Use web search/fetch; prefer the actual repo/standard over summaries. Your
  training data is likely stale for drafts and open PRs — verify, do not recall.
- For each signal, write one candidate in the output shape defined in the
  spec-tracker agent file. Label `Type` (feature/step/fix/tracking) and
  `Confidence` (verified/likely/speculative) honestly.
- Keep facts and recommendations separate: first what upstream does, then what
  chainpq could do about it.

## Guardrails

- Never propose dropping the EXPERIMENTAL marker or implying real-funds
  readiness — the hard audit gate stands above all features.
- Never invent a URL, PR number, or commit. If you cannot find it, say so.
- A re-pin recommendation always describes the coordinated move (code + vectors
  + pin + CHANGELOG), never "bump the commit."
