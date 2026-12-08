// Command chainpq is a stateless CLI for generating, inspecting, signing, and
// verifying PQHD v0.1.0 + ML-DSA wallets. It derives from BIP-39 mnemonics on
// the fly, never persists secret material, and prints only non-secret output
// except for the one place a fresh mnemonic must be surfaced (chainpq keys new).
//
// # Experimental — do not use for real funds
//
// The derivation (PQHD v0.1.0) is a draft and the implementation is unaudited.
// Keys produced here must never protect real assets.
//
// See `chainpq -h` for usage.
package main

import (
	"os"

	"github.com/Pantani/chainpq/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
