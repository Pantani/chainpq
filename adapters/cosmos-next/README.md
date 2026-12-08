# chainpq — Cosmos adapter (version-pinned sibling)

**Status: second copy of the Cosmos bridge, kept in its own Go module.**

This adapter re-implements the minimum chainpq ↔ cosmos-sdk bridge
surface against an independent `go.mod`, so the SDK release matrix can be
tested across two module graphs at once. It exists **because a single
`go.mod` pins exactly one version**: parity across two cosmos-sdk
releases needs two modules.

Both `adapters/cosmos` and `adapters/cosmos-next` currently pin
[`cosmos-sdk v0.55.2`][sdk] (the latest release exposing
`crypto/keys/mldsa65`). When a newer release with `mldsa65` appears,
`adapters/cosmos` will track it first while this module holds the
previous release, re-establishing the cross-SDK matrix automatically.

[sdk]: https://github.com/cosmos/cosmos-sdk/releases/tag/v0.55.2

## Honest caveat

`v0.55.1` and `v0.55.2` both ship a **byte-identical**
`crypto/keys/mldsa65` and the same backend (`cometbft v0.40.0` →
`cloudflare/circl v1.6.3`). This module therefore proves the adapter
builds and parity holds — i.e. **API / release stability** — but is
**not** an independent cipher implementation.

The genuinely independent FIPS 204 cross-check (chainpq's Go stdlib
`crypto/mldsa` vs the SDK's `circl` backend) lives in the
[`adapters/cosmos`](../cosmos/README.md) suite, not here.

## Version pin is tested, not asserted

`TestLinkedSDKVersion` reads the linked build info and fails unless the
linked `cosmos-sdk` dependency really is the module's declared
`PinnedSDKVersion`. No untested version can be claimed.

## What it provides

Re-exports of the four core bridge calls, built against this module's
SDK pin:

- `PubFromSeed(xi)` → public-key bytes
- `SignFromSeed(xi, msg)` → signature bytes
- `Verify(pub, msg, sig)` → bool, error
- `AccountAddress(pub)` → `SHA256(pub)[:20]`, via the SDK's
  `mldsa65.PubKey.Address()`

No new API surface — the goal is version-pinned parity, not new
functionality.

## See also

- [`cosmosnext.go`](cosmosnext.go) — authoritative package godoc.
- [`../cosmos/README.md`](../cosmos/README.md) — the paired module with
  the full address and multisig surface.
- [`../../docs/COMPATIBILITY.md#cosmos-sdk-v055`](../../docs/COMPATIBILITY.md#cosmos-sdk-v055)
  — the Cosmos-adapter row of the compatibility matrix.
