---
name: pqc-differential-testing
description: Methodology for differential / cross-verification testing of chainpq's ML-DSA backend (Go stdlib crypto/mldsa) against a second independent implementation such as liboqs. Use whenever comparing two post-quantum signature implementations for agreement, proving cross-compatibility, re-running interop tests, or deciding what a valid differential test even is. Explains why byte-comparing signatures is wrong, the verify-direction method, shared-KAT agreement, negative cases, and context domain separation.
---

# pqc-differential-testing

How to prove two ML-DSA implementations actually interoperate — not just that
each works alone.

## The core trap: do NOT byte-compare signatures
ML-DSA signing is **hedged** (randomized) by default on both sides, and liboqs'
stable API offers no deterministic toggle. So "sign the same message in A and B,
compare the bytes" will fail even when both are perfectly correct. That is a
property of the algorithm, not a bug. **Verification is deterministic** — build
every differential test on verification instead.

## The four tests (run all three schemes: 44/65/87)

1. **Cross-verification, both directions** — the ground truth.
   - A signs → B verifies: must succeed. (chainpq `Key.Sign` → liboqs
     `verify_with_ctx_str`.)
   - B signs → A verifies: must succeed. (liboqs keypair+sign → chainpq
     `signature.Verify`.)
   This is only possible because both implement FIPS 204 byte encoding with the
   same pk/sig sizes — assert the size parity explicitly as its own check.

2. **Shared-KAT agreement.** Run the pinned NIST ACVP sigVer vectors
   (`signature/testdata/acvp/ml-dsa-sigver.json`) through BOTH libraries. For
   every vector, assert the two libraries agree with each other AND with the
   vector's expected `testPassed`. This catches an implementation that
   round-trips itself but diverges from the standard. (Current pinned subset: 3
   schemes × 15 = 45 external-context vectors.)

3. **Negative cases.** Tamper the signature, tamper the message, use a
   wrong-length key, use a wrong context — both libraries must **reject
   identically**. Agreement on rejection matters as much as agreement on accept.
   One caveat for the wrong-length key: liboqs' verify takes a public-key pointer
   with **no length argument** — it reads exactly `length_public_key` bytes. A
   short key is an out-of-bounds read, and a key with an extra byte can verify in
   liboqs while chainpq rejects it on length. So the cgo bridge must validate
   `len(pk)` against the scheme's expected size and classify a mismatch as a
   **bridge-side rejection**, not a liboqs verdict — otherwise the two "reject"
   for different reasons (or liboqs reads out of bounds).

4. **Context / domain separation (FIPS 204).** Sign with a non-empty context in
   A, verify with the same context in B (succeed) and with empty/wrong context
   (reject), both directions. liboqs `*_with_ctx_str` maps 1:1 to chainpq's
   `Options{Context}`. Test ctx = "" and ctx up to 255 bytes.

## Reporting
Every check is a row with PASS/FAIL. On any mismatch, record the exact
divergence: sizes, first differing byte, and the error each side returned. A
single FAIL is a real finding — surface it, don't average it away. Seeds and
messages are fixed non-secret constants; never emit secret material.

## Optional: deterministic sigGen oracle
If you ever need to compare *generated* signatures (not just verify), override
liboqs' `OQS_randombytes` to emit 32 zero bytes and compare against Go's
`crypto/mldsa.SignDeterministic`. This is an advanced path; verify-direction
testing is the recommended default and needs none of it. Note: it does not
unblock chainpq's ACVP sigGen obstacle (that is an expanded-sk vector-format
issue, not an oracle issue).
