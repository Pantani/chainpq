# chainpq documentation

The living reference for chainpq, a **post-quantum HD wallet interoperability
laboratory** (PQHD v0.1.0 draft derivation + ML-DSA signatures, bridged to
chains through isolated adapters).

> **EXPERIMENTAL — do not use for real funds.** chainpq wraps a *draft*
> derivation and its own code is unaudited and not FIPS-validated. The blocking
> conditions for any production use are the [hard gate](ROADMAP.md#4-hard-gate-before-any-real-use).

## Start here

| Doc | What it answers |
|-----|-----------------|
| [../README.md](../README.md) | What chainpq is, features, install, quick start, API overview. |
| [ROADMAP.md](ROADMAP.md) | **What is done, what is next (prioritized), and the hard gate.** The single source for status and planning. |
| [CLI.md](CLI.md) | The `chainpq keys` / `chainpq keyring` command-line reference. |

## Reference — how it works and what is tested

| Doc | What it answers |
|-----|-----------------|
| [DERIVATION.md](DERIVATION.md) | The pinned PQHD v0.1.0 spec + derivation procedure, and the ML-DSA vs ML-KEM vs SLH-DSA distinction. Ground truth for the default path. |
| [SLIP10-DERIVATIONS.md](SLIP10-DERIVATIONS.md) | The two alternate SLIP-0010 derivations — NEAR (NEP-649) and Sui — their shared core, pinned sources, and vectors. |
| [COMPATIBILITY.md](COMPATIBILITY.md) | What has actually been tested: toolchain, FIPS mode, vector pins, ML-DSA constants, and per-adapter parity (byte sizes, digest encoding, limits, vuln status). |
| [KEYRING.md](KEYRING.md) | The encrypted on-disk keyring: threat model, on-disk format, crypto recipe, subcommands. |
| [LIBOQS-INTEROP.md](LIBOQS-INTEROP.md) | Differential-testing record against the Open Quantum Safe liboqs oracle (test-only, never a runtime dependency). |
| [../adapters/README.md](../adapters/README.md) | The ten chain-isolated adapter submodules at a glance. |

## Security & assurance

| Doc | What it answers |
|-----|-----------------|
| [SECURITY.md](SECURITY.md) | Status, scope, threat model, FIPS 140 modes, side-channel posture, signing randomness, memory wiping, and vulnerability disclosure. |
| [DEPENDENCIES.md](DEPENDENCIES.md) | Every direct dependency of the root module and the ten adapters, its license and purpose, and `govulncheck` status (the test-only `interop/liboqs` module is excluded). |
| [AUDIT.md](AUDIT.md) | The brief for an external auditor: scope, threat model, claims to test, open observations, and how to reproduce each check. No independent audit has taken place. |
| [ASSURANCE.md](ASSURANCE.md) | The pre-audit internal reviews: the whole-repo clean-code audit and the focused BIP-32 review. Not an independent audit. |
| [AUDIT-REVIEW-2026-12-16.md](AUDIT-REVIEW-2026-12-16.md) | An internal, AI-assisted security review against the audit brief: a verdict on each claim, new findings (N1–N9, A1–A10), and the four questions. Not the independent audit. |
| [AUDIT-REMEDIATION-2026-12-16.md](AUDIT-REMEDIATION-2026-12-16.md) | The work order that turns each finding of the 2026-12-16 review into a concrete change, grouped into six pull requests with files, tests, docs, and acceptance criteria. |
