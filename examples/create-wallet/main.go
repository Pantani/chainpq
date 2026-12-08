// Command create-wallet is a runnable chainpq demo that generates a fresh
// ML-DSA-65 wallet and prints only non-secret facts about it.
//
// # Experimental — do not use for real funds
//
// The derivation (PQHD v0.1.0) is a draft and the implementation is unaudited.
// Keys produced here must never protect real assets.
//
// # Secret handling
//
// wallet.Create generates a 24-word BIP-39 mnemonic internally and deliberately
// does not return it, so this example cannot and does not print a mnemonic,
// seed, or private key. It prints only the public fingerprint and public-key
// facts. A real backup flow would generate the mnemonic with
// mnemonic.NewMnemonic24 and store it securely out of band.
package main

import (
	"encoding/hex"
	"fmt"
	"log"

	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/wallet"
)

// pubKeyPreviewBytes is how many leading public-key bytes to render as hex. The
// public key is not secret; a short prefix keeps the output readable.
const pubKeyPreviewBytes = 16

func main() {
	printBanner()
	w, err := wallet.Create("", demoParams())
	if err != nil {
		log.Fatalf("create wallet: %v", err)
	}
	defer w.Destroy()
	report(w)
}

// demoParams is a throwaway derivation scope: SLIP-44 coin type 1 (all
// testnets), account 0, key 0, under ML-DSA-65. Testnet coin type signals that
// these keys are for experimentation only.
func demoParams() derivation.Params {
	return derivation.Params{
		CoinType: 1,
		Scheme:   derivation.MLDSA65,
		Account:  0,
		Index:    0,
	}
}

// report prints the wallet's non-secret identity: its public fingerprint and
// public-key length plus a short hex preview. It never touches secret material.
func report(w *wallet.Wallet) {
	pub := w.PublicKey()
	fmt.Printf("fingerprint:            %s\n", w.Fingerprint())
	fmt.Printf("public key length:      %d bytes\n", len(pub))
	fmt.Printf("public key (hex, first %d bytes): %s\n", pubKeyPreviewBytes, hex.EncodeToString(pub[:pubKeyPreviewBytes]))
}

// printBanner writes the experimental-use warning to stdout.
func printBanner() {
	fmt.Println("=====================================================================")
	fmt.Println(" chainpq create-wallet example — EXPERIMENTAL (PQHD v0.1.0 draft)")
	fmt.Println(" DO NOT USE FOR REAL FUNDS. The ML-DSA primitive comes from the Go")
	fmt.Println(" stdlib (CMVP-validated under GOFIPS140=v1.26.0 on a certified toolchain);")
	fmt.Println(" chainpq's own derivation/wallet is NOT FIPS-validated and unaudited.")
	fmt.Println(" No mnemonic, seed, or private key is printed by this program.")
	fmt.Println("=====================================================================")
}
