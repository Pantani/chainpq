// Package multisig is a chain-agnostic k-of-n multisignature primitive over the
// chainpq ML-DSA schemes. It composes independent member keys into one PubKey
// with a threshold, assembles the members' signatures over a shared message,
// and verifies that at least the threshold of distinct members signed.
//
// # No aggregation
//
// ML-DSA (FIPS 204) has no native signature aggregation, so a multisig here is
// a COLLECTION of independent per-member signatures, not a single short
// aggregate. The assembled Signature therefore grows linearly with the number
// of signers: each member contributes a full ML-DSA signature (2420/3309/4627
// bytes for ML-DSA-44/65/87). Callers that need a compact aggregate must wait
// for a scheme that supports one; this package does not fake it.
//
// # Scope
//
// This is the reusable core primitive. It verifies ENTIRELY IN GO and makes no
// on-chain claim: it is the building block an adapter folds into its own
// chain-specific descriptor and verifier simulation. The Cosmos adapter does
// NOT use this package — it wires chainpq members into the Cosmos SDK's own
// native threshold multisig instead. This package is for the chains that have
// no native ML-DSA multisig to lean on (Sui, Aptos, NEAR, Solana, and the rest).
//
// # Member order
//
// A PubKey's member order is significant and preserved: it fixes the canonical
// Bytes encoding, and therefore any address or digest an adapter derives from
// it. New does not reorder members.
//
// # Context
//
// Verify takes a *signature.Options; every member must have signed the same
// message under the same FIPS 204 context. The empty context (nil Options) is
// the default and is correct unless a target protocol documents one.
//
// # Secret handling
//
// This package handles only public keys and signatures — never private keys or
// seeds. Members sign with their own chainpq keys elsewhere; the signatures are
// passed in. No error carries key material.
package multisig
