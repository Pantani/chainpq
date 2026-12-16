//! The contract under test, as WebAssembly text. See README.md.

/// Source of the contract. Each export passes its four `Bytes` arguments to one
/// CAP-0087 host function and returns the host's `Void`.
pub const CONTRACT_WAT: &str = include_str!("contract.wat");
