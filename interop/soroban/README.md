# Soroban contract check (test only)

Runs chainpq ML-DSA signatures through a contract in the local Soroban VM, so
Stellar's own host functions (CAP-0087) give the verdict. It is a Rust crate, not
a Go module: nothing in chainpq imports it, and it is outside `make gates-all`.
The `Contract checks` workflow runs it weekly and on pull requests that touch it.

With Go and Rust 1.91 or later installed, from `adapters/stellar`:

```bash
go test -tags soroban -run TestSorobanContract -v .
```

The first run downloads the crates pinned in `Cargo.lock`. The Go test signs with
`adapters/stellar` and writes the cases. The Rust test calls the contract with
each one in `soroban-sdk`'s test environment, which runs `soroban-env-host`.

- [`contract.wat`](contract.wat) is the contract, written as WebAssembly text. It
  passes its arguments to the host functions unchanged. It is a test fixture with
  **no replay protection**: do not deploy it.
- A rejection counts only if the host log shows `Error(Crypto, InvalidInput)`, so
  an unrelated trap fails the test.

This shows what Stellar's host code accepts inside a contract. It does not submit
a transaction, and no validator is involved.
