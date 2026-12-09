---
name: pqc-benchmarking
description: Methodology for fair, same-machine latency benchmarks of chainpq's crypto/mldsa backend against another ML-DSA implementation such as liboqs — keygen, sign, verify across ML-DSA-44/65/87. Use whenever benchmarking or comparing post-quantum signature performance, re-running the comparison, or interpreting ns/op ratios. Explains warm-up, fair-comparison caveats, and honest reporting.
---

# pqc-benchmarking

How to compare chainpq (Go stdlib `crypto/mldsa`) and liboqs ML-DSA speed
without lying with numbers.

## Rules for a fair comparison
- **Same machine, one run, report the platform** (e.g. darwin/arm64). Build
  liboqs in **Release** with CPU-feature selection on — that is its real speed;
  a debug or ref-only build understates it.
- **Warm up, then take a mean over enough iterations** that the mean is stable
  (Go has cache/alloc warm-up even without a JIT). For a permanent benchmark,
  prefer Go's `testing.B` on the Go side.
- **Measure keygen, sign, verify separately** for each of 44/65/87.
- **State what differs** — this is non-negotiable honesty:
  - chainpq keygen expands a fixed seed; liboqs keygen also draws its own
    randomness. Not identical work.
  - Signing is hedged (draws randomness) on both sides.
  - These are **latency microbenchmarks**, not throughput or security claims.
  Never show a ratio without this caveat attached.

## Reporting
Table: scheme × op × chainpq µs/op × liboqs µs/op × **chainpq/liboqs ratio**.
Ratios make the gap legible. Expected shape: liboqs (hand-optimized C NTT with
AVX2/NEON) leads substantially on keygen and sign; verify is usually closer and
can approach parity for ML-DSA-44. If chainpq regresses >~15% vs a prior run,
flag it.

## Interpreting the gap for chainpq
A large keygen/sign gap is expected and is **not** an argument to adopt liboqs at
runtime — chainpq's constraint (stdlib-only crypto, FIPS 140-3 module posture)
outweighs raw speed for a wallet-signing path, and the Go backend's latency is
well within interactive-use budgets. Benchmarks inform expectations, not the
dependency decision.
