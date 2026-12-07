---
name: chainpq-spec-tracking
description: Track the external specifications and upstream efforts chainpq depends on — the PQHD draft, the PQHD registry, FIPS 203/204/205, the Cosmos SDK post-quantum/BIP-85 work, Ethereum PQ proposals, BIP-39/BIP-85/SLIP-44, and per-chain PQ signature standardization — and turn their current state into sourced feature, step, and fix candidates. Use when analyzing what post-quantum functionality or spec alignment chainpq should pursue, checking whether the pinned PQHD draft or any upstream has moved, or running the external-signal pass of the next-steps harness.
---

# chainpq spec tracking

How the spec-tracker produces grounded, sourced candidates. chainpq's roadmap is
driven by specs it does not own, so a feature is only worth proposing if the
spec or upstream actually supports it today.

## Sourcing is non-negotiable

This is a security-critical crypto library. "The draft changed" or "FIPS allows
X" with no source can send an implementer down a path that corrupts key
derivation. Every candidate must trace to a primary source the maintainer can
verify independently. When you cannot verify, say so — an honest "unverified" is
useful; a confident wrong claim is harmful.

## What to track

Read the repo's own pins first, then check upstream for drift.

1. **PQHD draft** — pinned in `docs/DERIVATION.md` and
   `testdata/pqhd-v0.1.0/PROVENANCE.json` to one commit. Has upstream advanced?
   Are there release tags yet? Did the path, BIP-85 step, SHAKE256 expansion,
   `xi`, or registry indices change? Movement means a coordinated re-pin (code +
   vectors + pin together), never a code bump alone.
2. **PQHD registry** — sibling indices 200 (ML-DSA-44), 201 (ML-DSA-65, active),
   202 (ML-DSA-87). Any newly activated scheme is a feature candidate behind the
   existing `signature` wrapper with its own pinned vectors.
3. **FIPS** — 204 (ML-DSA, in use), 203 (ML-KEM, key establishment), 205
   (SLH-DSA, stateless hash). Check Go stdlib support: `crypto/mldsa` is stdlib
   from 1.27 — is `crypto/mlkem` or an SLH-DSA path available yet?
4. **Cosmos SDK PQ / BIP-85** — the cosmos-sdk post-quantum and BIP-85 derivation
   effort. chainpq's interop goal is identical keys from independently-built
   wallets, which depends on agreement about derivation, not just the signature
   scheme. Track where consensus is heading vs chainpq's current BIP-85 step.
5. **Ethereum PQ** — the ML-DSA account-abstraction proposals (ERC-4337 /
   EIP-7702 precompiles). Note that they target ML-DSA-44 with their own key
   encoding, a different parameter set from the ML-DSA-65 chainpq emits.
6. **Per-chain PQ** — for each chain an adapter targets, whether it has any real
   upstream PQ signature standardization, and which scheme. Convergence with
   chainpq's ML-DSA-65 is the signal that turns an illustrative adapter caveat
   into a documentation fix.

## Method

- Use web search and fetch; prefer the actual repo or standard over summaries.
  Your training data is likely stale for drafts and open PRs — verify, do not
  recall.
- Write one candidate per signal in the shape defined in the spec-tracker agent
  file, labeling `Type` and `Confidence` honestly.
- Keep facts and recommendations separate: first what upstream does, then what
  chainpq could do about it.

## Guardrails

- Never propose dropping the EXPERIMENTAL marker or implying real-funds
  readiness — the hard audit gate stands above all features.
- Never invent a URL, PR number, or commit. If you cannot find it, say so.
- A re-pin recommendation always describes the coordinated move (code + vectors +
  pin + CHANGELOG), never "bump the commit."
