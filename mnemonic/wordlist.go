package mnemonic

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"strings"
)

// englishWordlistRaw is the canonical BIP-39 English wordlist, embedded at build
// time. Its SHA-256 is pinned below and verified in init so a corrupted or
// swapped wordlist fails fast rather than silently deriving wrong mnemonics.
//
//go:embed english.txt
var englishWordlistRaw string

// englishWordlistSHA256 is the pinned SHA-256 of the canonical BIP-39 English
// wordlist (bitcoin/bips bip-0039/english.txt). The PQHD v0.1.0 reference
// implementation pins the identical hash, tying both to one wordlist.
const englishWordlistSHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"

// wordlistLen is the fixed BIP-39 wordlist size (2^11 entries).
const wordlistLen = 2048

// wordlist maps a BIP-39 index (0..2047) to its word; wordIndex is the inverse
// lookup. Both are populated once in init and are read-only afterward, so they
// are safe for concurrent use.
var (
	wordlist  []string
	wordIndex map[string]int
)

// init loads the embedded wordlist and aborts the program if it fails. A
// wordlist hash or length mismatch means the binary is built from corrupt data
// and cannot derive correct mnemonics, so failing fast here is preferable to
// returning wrong results at runtime.
func init() {
	if err := loadWordlist(); err != nil {
		panic(err)
	}
}

// loadWordlist verifies the embedded wordlist hash, parses it, and builds the
// index/lookup tables. It returns an error for any integrity problem.
func loadWordlist() error {
	if err := verifyWordlistHash(); err != nil {
		return err
	}
	words := strings.Fields(englishWordlistRaw)
	if len(words) != wordlistLen {
		return fmt.Errorf("chainpq: wordlist has %d words, want %d", len(words), wordlistLen)
	}
	wordlist = words
	wordIndex = make(map[string]int, len(words))
	for i, w := range words {
		wordIndex[w] = i
	}
	return nil
}

// verifyWordlistHash returns an error unless the embedded wordlist's SHA-256
// equals the pinned englishWordlistSHA256.
func verifyWordlistHash() error {
	sum := sha256.Sum256([]byte(englishWordlistRaw))
	got := hex.EncodeToString(sum[:])
	if got != englishWordlistSHA256 {
		return fmt.Errorf("chainpq: wordlist sha256 %s, want %s", got, englishWordlistSHA256)
	}
	return nil
}
