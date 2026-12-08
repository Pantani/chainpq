// Command sign-message is a runnable chainpq demo that restores a wallet from a
// well-known PUBLIC TEST VECTOR mnemonic, signs a demo message with ML-DSA-65,
// verifies the signature, and prints only non-secret facts.
//
// # Experimental — do not use for real funds
//
// The derivation (PQHD v0.1.0) is a draft and the implementation is unaudited.
// Keys produced here must never protect real assets.
//
// # The mnemonic below is a PUBLIC THROWAWAY TEST VECTOR — DO NOT USE
//
// testMnemonic is the standard all-zero-entropy BIP-39 vector published in the
// Trezor test suite ("abandon ... about"). It is public, known to everyone, and
// used here only so the example is deterministic and reproducible. Never derive
// a wallet that holds value from it. A real wallet uses a private mnemonic that
// is never committed to source and never printed.
package main

import (
	"fmt"
	"log"

	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/wallet"
)

// testMnemonic is a PUBLIC test vector (all-zero BIP-39 entropy). DO NOT USE for
// anything of value — it is printed here deliberately because it is not secret.
const testMnemonic = "abandon abandon abandon abandon abandon abandon abandon " +
	"abandon abandon abandon abandon abandon abandon abandon abandon abandon " +
	"abandon abandon abandon abandon abandon abandon abandon art"

// demoMessage is the message signed and verified by this example.
var demoMessage = []byte("chainpq demo message — do not use for real funds")

func main() {
	printBanner()
	w, err := wallet.Restore(testMnemonic, "", demoParams())
	if err != nil {
		log.Fatalf("restore wallet: %v", err)
	}
	defer w.Destroy()
	if err := runDemo(w); err != nil {
		log.Fatalf("%v", err)
	}
}

// demoParams is a throwaway derivation scope: SLIP-44 coin type 1 (all
// testnets), account 0, key 0, under ML-DSA-65.
func demoParams() derivation.Params {
	return derivation.Params{
		CoinType: 1,
		Scheme:   derivation.MLDSA65,
		Account:  0,
		Index:    0,
	}
}

// runDemo signs the demo message, verifies it against the wallet's public key,
// and reports the outcome. It returns any signing error to main rather than
// exiting itself, so the process terminates from one place. It never prints the
// signature bytes, the private key, the seed, or the mnemonic.
func runDemo(w *wallet.Wallet) error {
	sig, err := w.Sign(demoMessage, nil)
	if err != nil {
		return fmt.Errorf("sign message: %w", err)
	}
	pub := w.PublicKey()
	verifyErr := w.Verify(demoMessage, sig, nil)
	report(pub, sig, verifyErr)
	return nil
}

// report prints whether verification succeeded and the non-secret public-key and
// signature lengths (expected 1952 and 3309 bytes for ML-DSA-65).
func report(pub, sig []byte, verifyErr error) {
	fmt.Printf("mnemonic:               <public test vector — DO NOT USE>\n")
	fmt.Printf("verify:                 %t\n", verifyErr == nil)
	fmt.Printf("public key length:      %d bytes\n", len(pub))
	fmt.Printf("signature length:       %d bytes\n", len(sig))
}

// printBanner writes the experimental-use warning to stdout.
func printBanner() {
	fmt.Println("=====================================================================")
	fmt.Println(" chainpq sign-message example — EXPERIMENTAL (PQHD v0.1.0 draft)")
	fmt.Println(" DO NOT USE FOR REAL FUNDS. The ML-DSA primitive comes from the Go")
	fmt.Println(" stdlib (CMVP-validated under GOFIPS140=v1.26.0 on a certified toolchain);")
	fmt.Println(" chainpq's own derivation/wallet is NOT FIPS-validated and unaudited.")
	fmt.Println(" The mnemonic is a PUBLIC test vector; no secret is printed.")
	fmt.Println("=====================================================================")
}
