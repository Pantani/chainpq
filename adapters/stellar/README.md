# chainpq — Stellar adapter

**Status: host-function model (verify-in-Go).**

Models the three ML-DSA verification host functions that
[CAP-0087](https://github.com/stellar/stellar-protocol/blob/master/core/cap-0087.md)
added to Soroban in protocol 30. Verification runs **entirely in Go**; nothing
is submitted to, or depends on, a live Stellar network.

This module has **no Stellar SDK dependency** — it uses only the Go standard
library and chainpq's `signature` package.

## PQ convergence

| Chain scheme | chainpq scheme | Status |
|--------------|----------------|--------|
| **ML-DSA-44 / 65 / 87** (contract host functions) | ML-DSA-65 by default | **Convergent inside contracts** |

Mainnet reported protocol version 30 on 2026-12-15, so a Soroban contract can
verify a chainpq signature as it is. Native Stellar accounts still use ed25519.

## What it provides

- `Sign(key, msg, context)` — signs the **full message**, with no digest or
  prefix.
- `VerifySig(scheme, publicKey, msg, sig, context)` — same argument order and
  acceptance rules as the host. Every host rejection wraps `ErrInvalidInput`
  (the host's `Crypto/InvalidInput` trap) plus a specific cause.
- `HostFunctionFor(scheme)` — function name, Wasm import, and exact input sizes.

```go
sig, err := stellar.Sign(key, msg, nil)
// ...
err = stellar.VerifySig(derivation.MLDSA65, key.PublicKey(), msg, sig, nil)
```

**Bind your message.** The host checks only the bytes it receives. The message
must commit to the network, the contract, and a nonce, or a valid signature can
be replayed.

## Using it outside this repository

The module is not published and resolves the core through a local `replace`,
which Go ignores for dependents. Add your own `replace` directives for both this
module and `github.com/Pantani/chainpq`, pointing at a checkout.

## What this adapter does NOT do

- No transaction building, XDR encoding, or deployable contract.
- No execution on a network. A contract in the **local** Soroban VM does verify
  its signatures, in an opt-in test: see
  [`../../interop/soroban`](../../interop/soroban/README.md).
- No CPU-budget metering.
- No Stellar key derivation or address.

## See also

- [`stellar.go`](stellar.go) — authoritative package godoc.
- [`testdata/soroban-env-p30/PROVENANCE.json`](testdata/soroban-env-p30/PROVENANCE.json)
  — pinned sources and hashes.
- [`../../docs/COMPATIBILITY.md`](../../docs/COMPATIBILITY.md#stellar-cap-0087-host-functions)
  — tested facts and caveats.
