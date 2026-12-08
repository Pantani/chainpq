// Package cli implements the chainpq command-line interface. It is stateless:
// no keyring, no persisted secret material. Wallets are derived on demand from
// a BIP-39 mnemonic the caller supplies (through stdin or a file) plus an
// optional passphrase read from an environment variable.
//
// The package deliberately never accepts a mnemonic or passphrase through a
// command-line argument, because process arguments are visible to other users
// via /proc or `ps`. Every subcommand is a small function dispatched from Run,
// which takes injected stdin, stdout, and stderr so the CLI can be unit-tested
// end-to-end without touching the real process streams.
package cli
