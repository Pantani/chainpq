//! The contract under test, as WebAssembly text. See README.md.

/// Source of the contract. `verify` reads its input and returns the host's
/// answer as a little-endian u64.
pub const CONTRACT_WAT: &str = include_str!("contract.wat");
