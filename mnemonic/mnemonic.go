// Package mnemonic implements the BIP-39 layer of chainpq: generating a
// 24-word English mnemonic, validating an arbitrary phrase (NFKD
// normalization, wordlist membership, and checksum), and converting a phrase
// plus passphrase into the 64-byte BIP-39 seed.
//
// All cryptography is delegated to vetted implementations: entropy comes from
// crypto/rand, the checksum from crypto/sha256, and the seed from the standard
// library's crypto/pbkdf2 over crypto/sha512. No BIP-39 math (PBKDF2, SHA, the
// wordlist) is hand-rolled.
//
// # Secret handling
//
// A mnemonic, passphrase, or seed is secret. This package never logs, formats,
// or embeds any of them in an error value. Intermediate secret buffers are
// zeroed best-effort; note that Go's garbage collector may copy backing arrays,
// so wiping cannot be guaranteed, and phrases held as Go strings are immutable
// and cannot be wiped at all.
package mnemonic

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"
	"strings"

	"golang.org/x/text/unicode/norm"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/internal/wipe"
)

const (
	// entropyBits24 is the entropy size of a 24-word mnemonic (256 bits).
	entropyBytes24 = 32
	// wordCount24 is the word count produced by NewMnemonic24.
	wordCount24 = 24
	// bitsPerWord is the number of bits each BIP-39 word encodes (log2 2048).
	bitsPerWord = 11

	// seedLen is the BIP-39 seed length in bytes.
	seedLen = 64
	// pbkdf2Iters is the fixed BIP-39 PBKDF2 iteration count.
	pbkdf2Iters = 2048
	// saltPrefix is the BIP-39 salt prefix prepended to the NFKD passphrase.
	saltPrefix = "mnemonic"
)

// Seams over the wipe helpers so tests can observe which buffers are cleared.
// Production code binds the real functions; only tests rebind them.
var (
	wipeBytes = wipe.Bytes
	wipeInts  = wipe.Ints
)

// NewMnemonic24 returns a fresh 24-word English BIP-39 mnemonic backed by 256
// bits of entropy read from crypto/rand. The caller is responsible for the
// returned phrase; it is secret material and must not be logged.
func NewMnemonic24() (string, error) {
	entropy := make([]byte, entropyBytes24)
	if _, err := rand.Read(entropy); err != nil {
		return "", fmt.Errorf("chainpq: read entropy: %w", err)
	}
	phrase := entropyToMnemonic(entropy)
	wipeBytes(entropy)
	return phrase, nil
}

// Validate reports whether phrase is a well-formed BIP-39 mnemonic: an
// NFKD-normalized sequence of 12, 15, 18, 21, or 24 words, each in the English
// wordlist, with a matching checksum. It returns false for any defect and never
// reveals which word or how the phrase was malformed.
func Validate(phrase string) bool {
	return validate(phrase) == nil
}

// ToSeed derives the 64-byte BIP-39 seed from phrase and passphrase using
// PBKDF2-HMAC-SHA512 with 2048 iterations and salt "mnemonic"||NFKD(passphrase),
// per BIP-39. Both inputs are NFKD-normalized. Following the specification, the
// phrase is not validated here; callers that need a valid mnemonic should call
// Validate first. The returned seed is secret material.
//
// Whitespace contract: the phrase is hashed as given after NFKD normalization,
// exactly as BIP-39 specifies — whitespace is NOT otherwise canonicalized. Any
// whitespace that remains different after NFKD therefore changes the seed:
// leading or trailing spaces, tabs, and repeated spaces all do, even though
// Validate accepts them between words. A no-break space (U+00A0) is the
// exception — NFKD folds it to an ASCII space, so swapping a single separating
// space for one leaves the seed unchanged. A caller that wants the canonical
// seed must join the words with single ASCII spaces first, as
// experimental/pqhdv010 does before calling ToSeed.
func ToSeed(phrase, passphrase string) ([]byte, error) {
	normPhrase := norm.NFKD.String(phrase)
	salt := saltPrefix + norm.NFKD.String(passphrase)
	seed, err := pbkdf2.Key(sha512.New, normPhrase, []byte(salt), pbkdf2Iters, seedLen)
	if err != nil {
		return nil, fmt.Errorf("chainpq: derive seed: %w", err)
	}
	return seed, nil
}

// validate is the internal error-returning validator behind Validate. It wraps
// chainpq.ErrInvalidMnemonic with non-secret context so callers of higher-level
// APIs can branch with errors.Is while test output stays free of secrets.
func validate(phrase string) error {
	words := normalizeWords(phrase)
	if !validWordCount(len(words)) {
		return fmt.Errorf("%w: word count %d", chainpq.ErrInvalidMnemonic, len(words))
	}
	indices, err := wordsToIndices(words)
	if err != nil {
		return err
	}
	defer wipeInts(indices)
	return verifyChecksum(indices)
}

// normalizeWords NFKD-normalizes phrase and splits it on whitespace.
func normalizeWords(phrase string) []string {
	return strings.Fields(norm.NFKD.String(phrase))
}

// validWordCount reports whether n is a BIP-39 mnemonic length (a multiple of 3
// from 12 to 24 inclusive).
func validWordCount(n int) bool {
	return n >= 12 && n <= 24 && n%3 == 0
}

// wordsToIndices maps each word to its wordlist index, returning
// chainpq.ErrInvalidMnemonic (without naming the word) on the first miss. The
// indices encode the entropy: the caller wipes the returned slice, and a miss
// wipes the partial one here.
func wordsToIndices(words []string) ([]int, error) {
	indices := make([]int, len(words))
	for i, w := range words {
		idx, ok := wordIndex[w]
		if !ok {
			wipeInts(indices)
			return nil, fmt.Errorf("%w: unknown word", chainpq.ErrInvalidMnemonic)
		}
		indices[i] = idx
	}
	return indices, nil
}

// verifyChecksum reconstructs the entropy+checksum bitstream from indices and
// checks that the leading checksum bits equal the top bits of SHA-256(entropy),
// per BIP-39. The entropy length is always a whole number of bytes. The decoded
// entropy is wiped best-effort before return.
func verifyChecksum(indices []int) error {
	buf := indicesToBits(indices)
	defer wipeBytes(buf)
	entropyBytes := len(indices) * bitsPerWord / 33 * 4
	checksumBits := len(indices) / 3
	sum := sha256.Sum256(buf[:entropyBytes])
	if !checksumMatches(buf[entropyBytes], sum[0], checksumBits) {
		return fmt.Errorf("%w: checksum mismatch", chainpq.ErrInvalidMnemonic)
	}
	return nil
}

// checksumMatches reports whether the top n bits of got equal the top n bits of
// want. BIP-39 checksums are at most 8 bits, so a single byte suffices.
func checksumMatches(got, want byte, n int) bool {
	mask := byte(0xFF) << (8 - n)
	return got&mask == want&mask
}

// entropyToMnemonic converts 256-bit entropy into a 24-word phrase. For 256-bit
// entropy the BIP-39 checksum is exactly 8 bits, so the SHA-256 leading byte is
// appended whole to form 33 bytes = 24*11 bits.
func entropyToMnemonic(entropy []byte) string {
	sum := sha256.Sum256(entropy)
	buf := make([]byte, len(entropy)+1)
	copy(buf, entropy)
	buf[len(entropy)] = sum[0]
	indices := readIndices(buf, wordCount24)
	wipeBytes(buf)
	words := indicesToWords(indices)
	wipeInts(indices)
	return strings.Join(words, " ")
}

// indicesToWords maps wordlist indices to their words.
func indicesToWords(indices []int) []string {
	words := make([]string, len(indices))
	for i, idx := range indices {
		words[i] = wordlist[idx]
	}
	return words
}

// readIndices reads count big-endian 11-bit groups from buf.
func readIndices(buf []byte, count int) []int {
	indices := make([]int, count)
	for i := 0; i < count; i++ {
		indices[i] = readIndex(buf, i*bitsPerWord)
	}
	return indices
}

// readIndex reads one big-endian 11-bit group starting at bit offset bitPos.
func readIndex(buf []byte, bitPos int) int {
	idx := 0
	for b := 0; b < bitsPerWord; b++ {
		idx <<= 1
		if bitSet(buf, bitPos+b) {
			idx |= 1
		}
	}
	return idx
}

// indicesToBits packs 11-bit groups big-endian into a byte buffer.
func indicesToBits(indices []int) []byte {
	buf := make([]byte, (len(indices)*bitsPerWord+7)/8)
	for i, idx := range indices {
		writeIndex(buf, i*bitsPerWord, idx)
	}
	return buf
}

// writeIndex writes idx as a big-endian 11-bit group starting at bit offset
// bitPos.
func writeIndex(buf []byte, bitPos, idx int) {
	for b := 0; b < bitsPerWord; b++ {
		if idx&(1<<(bitsPerWord-1-b)) != 0 {
			setBit(buf, bitPos+b)
		}
	}
}

// bitSet reports whether the big-endian bit at pos is set in buf.
func bitSet(buf []byte, pos int) bool {
	return buf[pos/8]&(0x80>>(pos%8)) != 0
}

// setBit sets the big-endian bit at pos in buf.
func setBit(buf []byte, pos int) {
	buf[pos/8] |= 0x80 >> (pos % 8)
}
