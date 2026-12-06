# chainpq

Post-quantum hierarchical-deterministic wallet primitives for Go: a BIP-39
mnemonic layer, PQHD v0.1.0 key derivation, and ML-DSA-65 (FIPS 204) signatures,
tied together by a small high-level `wallet` API.

> ## EXPERIMENTAL — DO NOT USE FOR REAL FUNDS
>
> chainpq wraps a **draft** derivation scheme (PQHD **v0.1.0**, pinned to a
> single upstream commit) and is **unaudited** and **not FIPS-certified**.
> Keys produced here must not protect real assets. See [Limits](#limits).

## Installation

```bash
go get github.com/Pantani/chainpq
```

## Requirements

| Requirement | Detail |
|-------------|--------|
| Go | **1.27+** — ML-DSA lives in the standard library `crypto/mldsa` (in the stdlib since Go 1.26; chainpq's 1.27+ floor is a conservative minimum) |
| Backend | `crypto/mldsa` must ship with the toolchain; if it is absent at compile time the build fails. Where the package is present but unavailable at runtime (for example a FIPS 140-3 build that disables it), chainpq returns `chainpq.ErrMLDSAUnavailable` rather than falling back to another implementation. Callers can branch on that only with `errors.Is` at runtime |
| Tested on | Go 1.27.4, darwin/arm64 — see [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md) |

chainpq does not roll its own cryptography: ML-DSA-65 is `crypto/mldsa`, and
BIP-39 seed derivation and PQHD expansion use the standard library
`crypto/pbkdf2`, `crypto/hmac`, and `crypto/sha3`. The hardened BIP-32 leaf
derivation is done in-tree over `crypto/hmac`/`crypto/sha512`, delegating only
the secp256k1 scalar arithmetic to the reviewed
`github.com/decred/dcrd/dcrec/secp256k1/v4` — no curve point math is performed
and none is hand-rolled.

## API overview

| Package | Purpose |
|---------|---------|
| `github.com/Pantani/chainpq` | Root package: stable sentinel errors (`ErrInvalidMnemonic`, `ErrUnsupportedScheme`, `ErrInvalidIndex`, `ErrInvalidSeedLength`, `ErrMLDSAUnavailable`, `ErrVerification`, `ErrWalletDestroyed`) for `errors.Is`. |
| `.../mnemonic` | BIP-39: `NewMnemonic24`, `Validate`, `ToSeed`. |
| `.../derivation` | Non-secret derivation scope: `Params{CoinType, Scheme, Account, Index}`, the `Scheme` registry, and the active ML-DSA schemes `MLDSA44` (200), `MLDSA65` (201), `MLDSA87` (202). Contains no cryptography. |
| `.../experimental/pqhdv010` | The **draft** PQHD v0.1.0 derivation (`DeriveSeed`; `DeriveMLDSA65Seed` is a retained wrapper). All derivation math lives here, behind the `experimental/` path, to signal its draft status. |
| `.../signature` | ML-DSA wrapper for all three schemes: `NewFromSeed(scheme, xi)`, `(*Key).Sign`, `(*Key).Scheme`, `Verify(scheme, …)`, `Options` (the ML-DSA-65 `NewMLDSA65FromSeed`/`VerifyMLDSA65`/`MLDSA65Key` helpers are retained). The only place the `crypto/mldsa` backend is used. |
| `.../wallet` | High-level handle: `Create`, `Restore`, `PublicKey`, `Sign`, `Verify`, `Scheme`, `Fingerprint`, `Destroy`, `String`. |

### Usage

```go
package main

import (
	"fmt"
	"log"

	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/wallet"
)

func main() {
	params := derivation.Params{
		CoinType: 1, // SLIP-44 testnet — experimentation only
		Scheme:   derivation.MLDSA65,
		Account:  0,
		Index:    0,
	}

	// Create generates a 24-word mnemonic internally and does NOT return it.
	// To back a wallet up, generate the mnemonic yourself with
	// mnemonic.NewMnemonic24, store it securely, and use wallet.Restore.
	w, err := wallet.Create("", params)
	if err != nil {
		log.Fatal(err)
	}
	defer w.Destroy() // best-effort wipe of retained secret material

	msg := []byte("hello post-quantum")
	sig, err := w.Sign(msg, nil)
	if err != nil {
		log.Fatal(err)
	}

	if err := w.Verify(msg, sig, nil); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("fingerprint %s, pubkey %d bytes, sig %d bytes\n",
		w.Fingerprint(), len(w.PublicKey()), len(sig))
}
```

Runnable versions live in [`examples/create-wallet`](examples/create-wallet) and
[`examples/sign-message`](examples/sign-message). Neither prints a mnemonic,
seed, or private key; `sign-message` restores from a clearly labeled **public**
BIP-39 test vector.

## Experimental status

chainpq implements **PQHD v0.1.0**, which has no release tags; it is pinned to a
specific upstream commit recorded in [`docs/DERIVATION.md`](docs/DERIVATION.md)
and `testdata/pqhd-v0.1.0/PROVENANCE.json`. The derivation path, BIP-85 step,
SHAKE256 expansion, and 32-byte `xi` are matched byte-for-byte against the pinned
vectors. If the upstream spec changes, the pin and vectors move together with the
code — never the code alone.

## Limits

- **Not for real funds.** The derivation is a draft; the code is unaudited and
  not FIPS-certified.
- **No native blockchain interop.** chainpq does **not** make Bitcoin, Ethereum,
  Solana, Cosmos, CometBFT, Substrate/Polkadot, Sui, or Bitcoin natively accept
  Solana, Cosmos, CometBFT, Substrate/Polkadot, Aptos, or Bitcoin natively accept
  the ML-DSA-65 keys it generates. A standard Ethereum EOA (secp256k1/ECDSA)
  cannot verify these signatures. The Cosmos adapter is tested for ML-DSA-65
  signature and key-format interoperability with cosmos-sdk v0.55.2, not for
  derivation or account parity. The Ethereum and Solana adapters are Go-only
  prototypes; nothing is verified on-chain. The Substrate/Polkadot adapter is
  likewise a Go-only signed-extrinsic prototype: `MultiSignature` has no ML-DSA
  variant, there is no native on-chain ML-DSA verification, and `Signer` is an
  opaque id with no derivation/SS58 parity. The Sui adapter is a Go-only
  Move-verifier-module prototype: Sui accounts use ed25519/secp256k1/secp256r1,
  ML-DSA is not a native key type (it would only work inside a Move module), and
  while the 3-byte intent prefix is real, the payload after it is a prototype, not
  Sui's BCS `TransactionData`. The Bitcoin adapter is **purely illustrative**:
  Bitcoin Script has no ML-DSA opcode and no way to verify ML-DSA on any network
  (it would need a new soft-fork opcode or a nonexistent covenant), so nothing it
  produces is spendable and its digest is a prototype, not a real sighash (see
  opaque id with no derivation/SS58 parity. The Aptos adapter is a Go-only
  Move-verifier-module prototype: Aptos accounts use ed25519/multi-ed25519/secp256k1,
  ML-DSA is not a native key type (it would only work inside a Move module), and
  the digest is a prototype encoding, not Aptos's real `APTOS::RawTransaction`
  signing message. The Bitcoin adapter is **purely illustrative**: Bitcoin Script
  has no ML-DSA opcode and no way to verify ML-DSA on any network (it would need a
  new soft-fork opcode or a nonexistent covenant), so nothing it produces is
  Solana, Cosmos, CometBFT, Substrate/Polkadot, or NEAR natively accept the
  ML-DSA-65 keys it generates. A standard Ethereum EOA (secp256k1/ECDSA) cannot
  verify these signatures. The Cosmos adapter is tested for ML-DSA-65 signature
  and key-format interoperability with cosmos-sdk v0.55.2, not for derivation or
  account parity. The Ethereum and Solana adapters are Go-only prototypes; nothing
  is verified on-chain. The Substrate/Polkadot adapter is likewise a Go-only
  signed-extrinsic prototype: `MultiSignature` has no ML-DSA variant, there is no
  native on-chain ML-DSA verification, and `Signer` is an opaque id with no
  derivation/SS58 parity. The NEAR adapter is a Go-only verifier-contract
  prototype: NEAR access keys are ed25519/secp256k1, ML-DSA is not a native key
  type, ML-DSA verification is possible only inside a WASM contract, and the
  digest is a prototype encoding — **not** the SHA-256 of a real Borsh-serialized
  NEAR `Transaction` (see
  Solana, Cosmos, CometBFT, or Substrate/Polkadot natively accept the ML-DSA-65
  keys it generates. A standard Ethereum EOA (secp256k1/ECDSA) cannot verify these
  signatures. The Cosmos adapter is tested for ML-DSA-65 signature/key-format
  interoperability **and** account-address derivation (`SHA256(pubkey)[:20]` via
  the SDK's own `mldsa65.PubKey.Address()`) across cosmos-sdk v0.55.2
  (`adapters/cosmos`) and v0.55.1 (`adapters/cosmos-next`); this is byte-level
  parity for a shared seed and address derivation the SDK *would* produce — **not**
  mnemonic-level derivation parity and **not** on-chain account activation (no
  live Cosmos chain activates ML-DSA-65 accounts).
  The Ethereum and Solana adapters are Go-only prototypes; nothing is verified
  on-chain. The Substrate/Polkadot adapter is likewise a Go-only signed-extrinsic
  prototype: `MultiSignature` has no ML-DSA variant, there is no native on-chain
  ML-DSA verification, and `Signer` is an opaque id with no derivation/SS58
  parity. The Bitcoin adapter is **purely illustrative**: Bitcoin Script has no
  ML-DSA opcode and no way to verify ML-DSA on any network (it would need a new
  soft-fork opcode or a nonexistent covenant), so nothing it produces is
  spendable and its digest is a prototype, not a real sighash (see
  [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md)).
- **PQHD is not ERC-8499.** They are separate specifications with different
  derivations and are not interoperable. See
  [`docs/DERIVATION.md`](docs/DERIVATION.md).
- **ML-DSA, not ML-KEM.** chainpq provides signatures (ML-DSA-65), not key
  encapsulation (ML-KEM); ML-KEM is not part of the MVP.
- **Best-effort secret wiping.** `Destroy` zeroes retained buffers, but Go's
  garbage collector may have already copied them, so wiping is best-effort, not
  guaranteed.

## Further reading

- [`docs/DERIVATION.md`](docs/DERIVATION.md) — pinned specs, the derivation
  procedure, and ML-DSA / ML-KEM / SLH-DSA distinctions.
- [`docs/COMPATIBILITY.md`](docs/COMPATIBILITY.md) — what has actually been
  tested.
- [`docs/SECURITY.md`](docs/SECURITY.md) — secret handling and threat notes.

## License

See the repository for license terms.
