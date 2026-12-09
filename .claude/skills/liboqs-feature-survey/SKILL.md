---
name: liboqs-feature-survey
description: Methodology for surveying the Open Quantum Safe liboqs C library and filtering every feature through chainpq's non-negotiables to produce ranked, sourced recommendations. Use whenever evaluating what chainpq should borrow from, imitate in, or deliberately ignore about liboqs (algorithms, APIs, test/vector infra, RNG, memory wiping, build), checking whether liboqs has moved, or running the feature-scout pass of the interop harness.
---

# liboqs-feature-survey

How to decide what chainpq should do with liboqs — not just catalogue it.

## The filter (what makes a feature "useful" for chainpq)
chainpq signs ML-DSA-44/65/87 via Go **stdlib `crypto/mldsa`**, is EXPERIMENTAL,
and forbids non-stdlib crypto at runtime without strong justification. So the
default framing is: liboqs is a **test-only oracle, a vector source, and a
pattern donor** — not a runtime dependency. Recommending runtime linkage needs a
very strong, explicit case (it brings cgo, a C toolchain, a separate supply
chain, and a non-FIPS implementation — all against chainpq's rules).

## Every finding gets one verdict
- **adopt-as-oracle** — use it in the test harness to check chainpq (e.g. liboqs
  verifying chainpq signatures).
- **borrow-vectors** — vendor a pinned, checksummed snapshot of its test vectors
  (never fetch live in CI) as an extra independent corpus.
- **imitate-pattern** — copy the discipline/idea, not the code (e.g. memory
  wipe, constant-time documentation, an enabled-algorithm registry).
- **out-of-scope (+ why)** — say why chainpq should not pursue it (ML-KEM,
  stateful-hash XMSS/LMS, runtime linkage).
Rank by value to chainpq.

## Evidence discipline
- **Fetch, don't guess.** liboqs site, GitHub `sig.h`, the ML-DSA datasheet,
  release notes, the `tests/` listing, and the Go `crypto/mldsa` docs for the
  parity counterpart. Pin facts to the liboqs **release tag**, not a loose
  backend commit (the datasheet and in-repo markdown can cite different commits).
- **Separate verified from inferred.** Quote identifiers, sizes, and API
  signatures; label reasoning as inference. Give a source URL per claim.

## What to always cover
Algorithm identifiers (`OQS_SIG_alg_ml_dsa_*`, incl. `-extmu`), backend and its
support tier, pk/sk/sig sizes vs chainpq, the FIPS 204 context API
(`*_with_ctx_str`, `OQS_SIG_supports_ctx_str`), hedged-vs-deterministic signing,
KAT/ACVP/Wycheproof infra, `OQS_randombytes`, `OQS_MEM_cleanse`, and the
cgo/build/FIPS/supply-chain caveats. Output to `results/feature-survey.md`.
