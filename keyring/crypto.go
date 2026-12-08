package keyring

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha512"
	"fmt"

	"github.com/Pantani/chainpq/internal/wipe"
)

// Cryptographic constants. Changing any of them changes the entry file
// format, so a bump must come with a Version bump and a loader branch in
// open.
const (
	// saltLen is the PBKDF2 salt size. 32 bytes drawn from crypto/rand
	// prevents precomputation and is more than enough to distinguish every
	// entry.
	saltLen = 32

	// nonceLen is the AES-GCM nonce size. Twelve bytes is the standard GCM
	// size, and every seal draws a fresh one so (key, nonce) pairs never
	// repeat under the same KEK+salt.
	nonceLen = 12

	// dekLen is the derived data-encryption key length: 32 bytes for
	// AES-256.
	dekLen = 32

	// pbkdf2Iters is the PBKDF2-HMAC-SHA512 iteration count used to stretch
	// the user-supplied KEK into the DEK. 600,000 is well above the OWASP
	// 2023 recommendation for SHA-512 (210,000) and keeps the per-unlock
	// cost around one second on a modern laptop.
	pbkdf2Iters = 600_000

	// pbkdf2ItersMin / pbkdf2ItersMax bound the iteration count the loader
	// accepts from disk. The floor keeps a tampered file from trivially
	// bypassing the KDF; the ceiling keeps one from making open spend
	// hours deriving a key against a wrong KEK before the AEAD can reject
	// it. 100,000 (<2x below OWASP's SHA-512 floor) and 10,000,000 (~17x
	// the shipped default) give the format headroom for a future bump
	// without inviting DoS-by-file-edit.
	pbkdf2ItersMin = 100_000
	pbkdf2ItersMax = 10_000_000

	// kdfAlgPBKDF2SHA512 is the name recorded on disk for the KDF. The
	// loader compares against this string literally; changing it must be
	// paired with a Version bump.
	kdfAlgPBKDF2SHA512 = "pbkdf2-sha512"

	// aeadAlgAES256GCM is the name recorded on disk for the AEAD. Same
	// compatibility contract as kdfAlgPBKDF2SHA512.
	aeadAlgAES256GCM = "aes-256-gcm"
)

// kdfParams is the on-disk KDF description. Recording the algorithm,
// iteration count and salt keeps the format forward-compatible: a future
// entry can raise the iteration count without breaking the loader, as
// long as the algorithm name still matches.
type kdfParams struct {
	Algorithm string `json:"algorithm"`
	Iters     int    `json:"iters"`
	Salt      []byte `json:"salt"`
}

// aeadParams is the on-disk AEAD description. Algorithm + nonce +
// ciphertext is the whole seal; AES-256-GCM authenticates the ciphertext
// in place (the tag is appended to Ciphertext).
type aeadParams struct {
	Algorithm  string `json:"algorithm"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

// sealedBlob is the self-contained output of seal. Everything a later open
// needs to recover the plaintext given the right KEK is in this struct;
// nothing outside it influences the result.
type sealedBlob struct {
	KDF  kdfParams  `json:"kdf"`
	AEAD aeadParams `json:"aead"`
}

// seal encrypts plaintext under kek with aad bound into the AEAD tag. It
// generates a fresh salt and nonce from crypto/rand, derives a DEK via
// PBKDF2-HMAC-SHA512, and encrypts the plaintext with AES-256-GCM. The
// returned blob is safe to store verbatim: salt and nonce are not secret,
// and AES-GCM authenticates the ciphertext under its own (key, nonce) pair
// plus the aad. Any later open must supply the exact same aad or the tag
// check fails. The DEK is wiped before return.
//
// crypto/rand.Read and pbkdf2.Key both have defensive error returns that
// cannot fire for valid inputs on a healthy host; they exist only so a
// kernel-level failure propagates instead of panicking.
func seal(plaintext, kek, aad []byte) (sealedBlob, error) {
	salt := make([]byte, saltLen)
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(salt); err != nil {
		return sealedBlob{}, fmt.Errorf("keyring: read salt: %w", err)
	}
	if _, err := rand.Read(nonce); err != nil {
		return sealedBlob{}, fmt.Errorf("keyring: read nonce: %w", err)
	}
	dek, err := pbkdf2.Key(sha512.New, string(kek), salt, pbkdf2Iters, dekLen)
	if err != nil {
		return sealedBlob{}, fmt.Errorf("keyring: derive key: %w", err)
	}
	defer wipe.Bytes(dek)
	ct, err := encryptGCM(dek, nonce, plaintext, aad)
	if err != nil {
		return sealedBlob{}, err
	}
	return sealedBlob{
		KDF:  kdfParams{Algorithm: kdfAlgPBKDF2SHA512, Iters: pbkdf2Iters, Salt: salt},
		AEAD: aeadParams{Algorithm: aeadAlgAES256GCM, Nonce: nonce, Ciphertext: ct},
	}, nil
}

// open reverses seal: it validates the stored KDF/AEAD parameters,
// re-derives the DEK from kek + stored salt, and decrypts the ciphertext
// with the same aad seal was invoked under. A failing tag check (wrong
// KEK, tampered ciphertext, or mismatched aad) returns ErrBadPassphrase;
// a structurally malformed blob returns ErrCorrupt. Neither error carries
// plaintext or key material. open bounds blob.KDF.Iters before invoking
// pbkdf2 so a tampered file cannot force an unbounded derivation.
func open(blob sealedBlob, kek, aad []byte) ([]byte, error) {
	if err := validateBlob(blob); err != nil {
		return nil, err
	}
	dek, err := pbkdf2.Key(sha512.New, string(kek), blob.KDF.Salt, blob.KDF.Iters, dekLen)
	if err != nil {
		return nil, fmt.Errorf("keyring: derive key: %w", err)
	}
	defer wipe.Bytes(dek)
	pt, err := decryptGCM(dek, blob.AEAD.Nonce, blob.AEAD.Ciphertext, aad)
	if err != nil {
		return nil, ErrBadPassphrase
	}
	return pt, nil
}

// validateBlob enforces every structural invariant of a sealedBlob the
// loader cares about (algorithm names, salt and nonce lengths, iteration
// bounds). It is factored out of open to keep open's cyclomatic complexity
// within budget and so a tampered iters field is caught before pbkdf2 can
// spend arbitrary CPU on it.
func validateBlob(blob sealedBlob) error {
	switch {
	case blob.KDF.Algorithm != kdfAlgPBKDF2SHA512:
		return fmt.Errorf("%w: unknown KDF %q", ErrCorrupt, blob.KDF.Algorithm)
	case blob.AEAD.Algorithm != aeadAlgAES256GCM:
		return fmt.Errorf("%w: unknown AEAD %q", ErrCorrupt, blob.AEAD.Algorithm)
	case len(blob.KDF.Salt) != saltLen:
		return fmt.Errorf("%w: salt length %d, want %d", ErrCorrupt, len(blob.KDF.Salt), saltLen)
	case len(blob.AEAD.Nonce) != nonceLen:
		return fmt.Errorf("%w: nonce length %d, want %d", ErrCorrupt, len(blob.AEAD.Nonce), nonceLen)
	case !itersInRange(blob.KDF.Iters):
		return fmt.Errorf("%w: iters %d not in [%d,%d]", ErrCorrupt, blob.KDF.Iters, pbkdf2ItersMin, pbkdf2ItersMax)
	}
	return nil
}

// itersInRange reports whether n is a PBKDF2 iteration count the loader
// accepts. Split out of validateBlob so that function's cyclomatic
// complexity stays at the project's ≤6 budget.
func itersInRange(n int) bool {
	return n >= pbkdf2ItersMin && n <= pbkdf2ItersMax
}

// encryptGCM returns ciphertext||tag from AES-256-GCM(dek, nonce) over pt,
// binding aad into the tag so a later gcm.Open must present the same aad.
// dek must be exactly 32 bytes (AES-256) and nonce exactly nonceLen; the
// crypto/aes and crypto/cipher calls below enforce this.
func encryptGCM(dek, nonce, pt, aad []byte) ([]byte, error) {
	gcm, err := newGCM(dek)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nil, nonce, pt, aad), nil
}

// decryptGCM returns the plaintext opened by AES-256-GCM(dek, nonce) over
// ct with aad bound to the tag. A failing tag check returns an error; the
// caller translates it into ErrBadPassphrase so no caller ever learns
// whether it was wrong KEK, tampered ciphertext, or mismatched aad.
func decryptGCM(dek, nonce, ct, aad []byte) ([]byte, error) {
	gcm, err := newGCM(dek)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ct, aad)
}

// newGCM builds an AES-256-GCM AEAD for dek. Factored out so encryptGCM
// and decryptGCM share exactly one construction path.
func newGCM(dek []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(dek)
	if err != nil {
		return nil, fmt.Errorf("keyring: AES: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("keyring: GCM: %w", err)
	}
	return gcm, nil
}
