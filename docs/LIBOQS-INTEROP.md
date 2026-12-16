# liboqs interoperability

What has actually been tested between chainpq's ML-DSA backend and the Open
Quantum Safe **liboqs** C library. This is a differential-testing record, not a
dependency: liboqs is used only as an **out-of-process test oracle**, never
linked into the shipped module.

> **Experimental.** This proves cross-implementation agreement for the ML-DSA
> signature primitive. It does not make any chain natively accept chainpq keys,
> and it does not change chainpq's FIPS posture, which rests on the Go stdlib
> `crypto/mldsa` (FIPS 140-3 module), not liboqs.

## Summary

| Item | Value |
|------|-------|
| liboqs version | **0.16.0** (released 2026-07-09) |
| liboqs ML-DSA backend | mldsa-native (pq-code-package), OQS Tier 2, not FIPS-certified |
| chainpq backend | Go 1.27 stdlib `crypto/mldsa` via the `signature` package |
| Platform verified | darwin/arm64 (Apple Silicon) |
| Differential checks | **37 / 37 pass** |
| NIST ACVP sigVer agreement | **45 / 45 vectors** (both libraries vs expected) |

**Conclusion:** chainpq's stdlib ML-DSA backend and liboqs 0.16.0 are fully
interoperable for ML-DSA-44/65/87 — each verifies the other's signatures in both
directions, with FIPS 204 context domain separation, and both agree with the
pinned NIST ACVP oracle. The two implement the same FIPS 204 byte encoding (pk
and signature sizes match exactly), which is what makes cross-verification
possible at all.

## Why verification, not signature bytes

ML-DSA signing is **hedged** (randomized) by default on both sides, and liboqs'
stable API exposes no deterministic toggle (the Go stdlib does, via
`SignDeterministic`). So comparing raw signature bytes across the two libraries
would fail *by design*, not from a bug. Verification is deterministic, so every
differential test is built on the verify direction. (A deterministic sigGen
comparison is possible by overriding liboqs' `OQS_randombytes` to emit 32 zero
bytes and comparing against `SignDeterministic`, but it is not needed for interop:
chainpq's deterministic signing is already checked against NIST ACVP sigGen.)

## Differential checks (37/37)

Run per scheme for ML-DSA-44, ML-DSA-65, and ML-DSA-87:

| Check | Result |
|-------|--------|
| Public-key size parity (1312 / 1952 / 2592) | ✅ |
| Signature size parity (2420 / 3309 / 4627) | ✅ |
| chainpq sign → liboqs verify | ✅ |
| liboqs sign → chainpq verify | ✅ |
| Tampered signature rejected by both | ✅ |
| Tampered message rejected by both | ✅ |
| Context (FIPS 204) sign/verify parity, both directions | ✅ |
| Wrong / empty context rejected by both | ✅ |
| NIST ACVP sigVer agreement (both libraries vs expected) | ✅ 45/45 |

The ACVP agreement reuses the subset already pinned at
`signature/testdata/acvp/ml-dsa-sigver.json` (see `docs/COMPATIBILITY.md`),
cross-checking that liboqs and chainpq return the *same* accept/reject verdict as
each other and as the NIST expected result on every vector.

## Benchmark (darwin/arm64, mean µs/op)

liboqs uses hand-optimized C with runtime CPU-feature selection (AArch64/x86-64
NTT); chainpq is portable pure-Go. Lower is faster; ratio is chainpq ÷ liboqs.

| Scheme | Op | chainpq µs | liboqs µs | ratio |
|--------|----|-----------:|----------:|------:|
| ML-DSA-44 | keygen | 137.4 | 33.2 | 4.1× |
| ML-DSA-44 | sign | 350.5 | 85.1 | 4.1× |
| ML-DSA-44 | verify | 155.7 | 146.2 | 1.1× |
| ML-DSA-65 | keygen | 314.0 | 60.0 | 5.2× |
| ML-DSA-65 | sign | 505.7 | 135.8 | 3.7× |
| ML-DSA-65 | verify | 170.7 | 58.7 | 2.9× |
| ML-DSA-87 | keygen | 506.9 | 111.2 | 4.6× |
| ML-DSA-87 | sign | 558.4 | 172.0 | 3.2× |
| ML-DSA-87 | verify | 243.4 | 112.2 | 2.2× |

liboqs leads ~3–5× on keygen/sign and ~1.1–2.9× on verify (ML-DSA-44 verify is
near parity). All chainpq latencies are sub-millisecond — well within
interactive wallet-signing budgets — and the gap is **not** a reason to adopt
liboqs at runtime: the dependency decision is governed by chainpq's stdlib/FIPS
constraints, not raw speed. These are latency microbenchmarks (chainpq keygen
expands a fixed seed; liboqs keygen also draws randomness; signing is hedged on
both), not throughput or security claims.

## Recommendations

1. **Test-only differential verify oracle — adopt.** Keep liboqs out-of-process
   (a built binary invoked by a Go test, or in the interop harness), never linked
   into the module. Honors chainpq's no-non-stdlib-crypto-at-runtime rule.
2. **Borrow Wycheproof + ACVP ML-DSA vectors — vendor pinned.** liboqs 0.16.0
   adds Wycheproof ML-DSA coverage of rejection paths that KATs under-cover.
   Vendor a pinned, checksummed snapshot into `signature/testdata/`; do **not**
   fetch live (liboqs downloads ACVP vectors at test time — a CI integrity risk).
3. **Imitate secure-memory / constant-time discipline — doc-level.**
   `OQS_MEM_cleanse` and liboqs' documented "no branching on secrets" are a
   reference for framing wipe-on-`Destroy` and CT assumptions; imitate the
   discipline, not the C.
4. **Out of scope (explicitly):** ML-KEM (tracked, not implemented),
   stateful-hash XMSS/LMS (poor fit for HD-wallet derivation), and liboqs as a
   **runtime** crypto provider (cgo + non-FIPS + separate supply chain all
   violate chainpq's non-negotiables).

## Caveats

- **Runtime linkage is off the table:** cgo + CMake + a static `liboqs.a` breaks
  `go test` portability, `govulncheck`'s pure-Go assumptions, and
  cross-compilation.
- **FIPS:** liboqs is not FIPS-certified and claims no formal verification. Use
  it as a second opinion, not a compliance anchor.
- **Supply chain:** liboqs pins specific mldsa-native commits and downloads ACVP
  vectors at test time — vendor a checksummed snapshot if borrowing vectors.
- **Encoding:** no mismatch (both FIPS 204; sizes match). Keep plain vs
  `-extmu` / pre-hash paths distinct — separate algorithm identities in liboqs
  and separate code paths in Go.

## Continuous integration

The differential tests run in CI as the **`interop-liboqs`** job
(`.github/workflows/ci.yml`): it installs a pinned, minimal ML-DSA-only liboqs
(`LIBOQS_VERSION`) and runs the `interop/liboqs` module with
`go test -tags=liboqs -race`. Any divergence — one library accepting what the
other rejects, or either disagreeing with a pinned ACVP vector — fails the job.

`interop/liboqs/` is a **separate nested Go module** (like `adapters/<chain>`),
and its cgo code sits behind the `liboqs` build tag. So the root module's
`go build ./...`, `go test ./...`, the ≥90% coverage gates, and `govulncheck`
never reach it; the shipped library imports nothing from it and stays pure-Go,
stdlib-only. liboqs is a **build-time test dependency of that one module**, never
a runtime dependency of chainpq.

## Reproduce locally

```sh
# 1. Build a minimal static liboqs (needs cmake + a C compiler + OpenSSL):
git clone --depth 1 --branch 0.16.0 https://github.com/open-quantum-safe/liboqs
cmake -S liboqs -B liboqs/build -DCMAKE_BUILD_TYPE=Release \
  -DOQS_MINIMAL_BUILD="SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_ml_dsa_87" \
  -DOQS_BUILD_ONLY_LIB=ON -DBUILD_SHARED_LIBS=OFF \
  -DCMAKE_INSTALL_PREFIX="$PWD/liboqs/install"
cmake --build liboqs/build --parallel && cmake --install liboqs/build

# 2. Run the differential tests (and -bench for the benchmark):
cd interop/liboqs
CGO_ENABLED=1 \
  CGO_CFLAGS="-I$OLDPWD/liboqs/install/include" \
  CGO_LDFLAGS="-L$OLDPWD/liboqs/install/lib -loqs -lcrypto" \
  go test -tags=liboqs -race ./...
```

On macOS add `-L/opt/homebrew/lib` (or your OpenSSL prefix) to `CGO_LDFLAGS`. The
reusable `liboqs-interop-analysis` harness (`.claude/skills/`, `.claude/agents/`)
automates the build, the bridge, and the benchmark in a transient scratch dir.
