# NEAR VM contract check (test only)

Runs chainpq ML-DSA-65 signatures through a contract in NEAR's own VM, so
nearcore's `ml_dsa_verify` host function gives the verdict. It is a Rust crate,
not a Go module: nothing in chainpq imports it, and it is outside
`make gates-all`. The `Contract checks` workflow runs it weekly and on pull
requests that touch it.

With Go and Rust 1.95 or later installed, from `adapters/near`:

```bash
go test -tags nearvm -run TestNearVMContract -v .
```

The first run downloads the crates pinned in `Cargo.lock`. The Go test signs with
`adapters/near` and writes the cases. The Rust test calls the contract with each
one through `near-vm-runner` 0.39.1, the crate version of nearcore 2.15.1, under
the mainnet configuration of protocols 87 and 89.

- [`contract.wat`](contract.wat) is the contract, written as WebAssembly text. It
  returns the host's answer unchanged. It is a test fixture with **no replay
  protection**: do not deploy it.
- An abort counts only if it is `MlDsaVerifyInvalidInput`, so an unrelated trap
  fails the test.
- Under protocol 86 the host function does not exist and the contract must fail
  to link.

This shows what nearcore's host code accepts inside a contract. Accounts and
storage are mocked: no node or validator is involved and no transaction is sent.
