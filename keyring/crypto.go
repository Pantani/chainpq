package keyring

import (
	"crypto/cipher"
	"crypto/rand"
	"fmt"

	"github.com/Pantani/chainpq/internal/wipe"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

// argon2IDKey is the Argon2id KDF seam. Production uses
// golang.org/x/crypto/argon2's IDKey; tests rebind it to observe whether the
// KDF ran (e.g. to prove a pre-KDF check fired before the expensive
// derivation), without timing an audited call whose fsyncs are unpredictable.
var argon2IDKey = argon2.IDKey

// Cryptographic constants. Argon2id defaults land the per-unlock cost in
// the neighborhood of one second on current laptops and are written
// per-entry, so a later Store can raise them without breaking existing
// files. Any change to the structural constants (salt length, nonce
// length, algorithm names) must come with a Version bump and a loader
// branch in open.
const (
	// dekLen is the derived data-encryption key length (32 bytes, the
	// XChaCha20-Poly1305 key size).
	dekLen = 32

	// argon2SaltLen is the Argon2id salt size on disk (16 bytes,
	// Argon2id's own recommendation). Each entry draws its own salt
	// from crypto/rand.
	argon2SaltLen = 16

	// xchachaNonceLen is the XChaCha20-Poly1305 nonce size (24 bytes).
	// 192 bits of random nonce makes the (key, nonce) collision
	// probability negligible over any realistic number of seals, so
	// every seal picks a fresh nonce from crypto/rand without a
	// counter.
	xchachaNonceLen = 24

	// argon2Time is the default Argon2id time (pass) parameter. OWASP
	// 2023 recommends time>=3, memory>=64 MiB, parallelism=4 for
	// password-based key derivation.
	argon2Time = 3

	// argon2MemKiB is the default Argon2id memory parameter in KiB
	// (64 MiB, the OWASP 2023 recommendation).
	argon2MemKiB = 64 * 1024

	// argon2Threads is the default Argon2id parallelism parameter.
	// Four lanes work well on current laptop and CI hardware.
	argon2Threads = 4

	// argon2TimeMin / argon2TimeMax bound the time parameter the
	// loader accepts from disk. The floor is one pass (anything lower
	// is not memory-hard in practice); the ceiling is 10 (an unlock
	// still completes in seconds on current hardware). A tampered
	// file cannot push argon2.IDKey past the ceiling.
	argon2TimeMin = 1
	argon2TimeMax = 10

	// argon2MemMinKiB / argon2MemMaxKiB bound the memory parameter in
	// KiB. The floor is 8 MiB; the ceiling is 256 MiB (4x the shipped
	// 64 MiB default, enough headroom for a future Store to raise the
	// cost, but much smaller than the 1 GiB a tampered file could
	// otherwise force per unlock). The ceiling bounds EACH derivation:
	// it does not guarantee RAM safety on a host whose free memory is
	// smaller than the ceiling, on a host that already has other
	// non-reclaimable memory pressure, or across multiple concurrent
	// Loads against tampered files — any of those can still OOM-kill
	// the process before the AEAD gets a chance to reject the wrong
	// KEK. docs/KEYRING.md documents that caveat for operators.
	argon2MemMinKiB = 8 * 1024
	argon2MemMaxKiB = 256 * 1024

	// argon2ThreadsMin / argon2ThreadsMax bound the parallelism
	// parameter. One lane is the Argon2id minimum; 32 lanes cover
	// every realistic CPU this decade.
	argon2ThreadsMin = 1
	argon2ThreadsMax = 32

	// kdfAlgArgon2id is the KDF name on disk.
	kdfAlgArgon2id = "argon2id"

	// aeadAlgXChaCha20Poly1305 is the AEAD name on disk.
	aeadAlgXChaCha20Poly1305 = "xchacha20-poly1305"
)

// kdfParams is the on-disk KDF description.
type kdfParams struct {
	Algorithm string `json:"algorithm"`
	Salt      []byte `json:"salt"`
	Time      uint32 `json:"time"`
	Memory    uint32 `json:"memory_kib"`
	Threads   uint8  `json:"threads"`
}

// aeadParams is the on-disk AEAD description. Algorithm + nonce +
// ciphertext is the whole seal; XChaCha20-Poly1305 authenticates the
// ciphertext in place (the tag is appended to Ciphertext).
type aeadParams struct {
	Algorithm  string `json:"algorithm"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

// sealedBlob is the self-contained output of seal. Everything a later
// open needs to recover the plaintext given the right KEK is in this
// struct; nothing outside it influences the result.
type sealedBlob struct {
	KDF  kdfParams  `json:"kdf"`
	AEAD aeadParams `json:"aead"`
}

// seal encrypts plaintext under kek with aad bound into the AEAD tag.
// It draws a fresh 16-byte salt and 24-byte nonce from crypto/rand,
// derives a 32-byte DEK via Argon2id at the current defaults, and
// encrypts the plaintext with XChaCha20-Poly1305. The returned blob is
// safe to store verbatim: salt and nonce are not secret, and the AEAD
// authenticates the ciphertext under its own (key, nonce) pair plus the
// aad. Any later open must supply the exact same aad or the tag check
// fails. The DEK is wiped before return.
//
// crypto/rand.Read and chacha20poly1305.NewX both have defensive error
// returns that cannot fire for valid inputs on a healthy host; they
// exist only so a kernel-level failure propagates instead of panicking.
func seal(plaintext, kek, aad []byte) (sealedBlob, error) {
	salt := make([]byte, argon2SaltLen)
	nonce := make([]byte, xchachaNonceLen)
	if _, err := rand.Read(salt); err != nil {
		return sealedBlob{}, fmt.Errorf("keyring: read salt: %w", err)
	}
	if _, err := rand.Read(nonce); err != nil {
		return sealedBlob{}, fmt.Errorf("keyring: read nonce: %w", err)
	}
	dek := argon2IDKey(kek, salt, argon2Time, argon2MemKiB, argon2Threads, dekLen)
	defer wipe.Bytes(dek)
	ct, err := encryptXChaCha(dek, nonce, plaintext, aad)
	if err != nil {
		return sealedBlob{}, err
	}
	return sealedBlob{
		KDF: kdfParams{
			Algorithm: kdfAlgArgon2id,
			Salt:      salt,
			Time:      argon2Time,
			Memory:    argon2MemKiB,
			Threads:   argon2Threads,
		},
		AEAD: aeadParams{
			Algorithm:  aeadAlgXChaCha20Poly1305,
			Nonce:      nonce,
			Ciphertext: ct,
		},
	}, nil
}

// open reverses seal: it validates the stored KDF/AEAD parameters,
// re-derives the DEK from kek + stored salt, and decrypts the
// ciphertext with the same aad the sealer bound in. A failing tag check
// (wrong KEK, tampered ciphertext, or mismatched aad) returns
// ErrBadPassphrase; a structurally malformed blob returns ErrCorrupt.
// Neither error carries plaintext or key material.
func open(blob sealedBlob, kek, aad []byte) ([]byte, error) {
	if err := validateBlob(blob); err != nil {
		return nil, err
	}
	dek := argon2IDKey(kek, blob.KDF.Salt, blob.KDF.Time, blob.KDF.Memory, blob.KDF.Threads, dekLen)
	defer wipe.Bytes(dek)
	pt, err := decryptXChaCha(dek, blob.AEAD.Nonce, blob.AEAD.Ciphertext, aad)
	if err != nil {
		return nil, ErrBadPassphrase
	}
	return pt, nil
}

// validateBlob enforces every structural invariant of a sealedBlob the
// loader cares about (algorithm names, salt and nonce lengths, KDF
// parameter bounds). It is factored out of open so that function's
// cyclomatic complexity stays within budget and so tampered KDF fields
// are caught before argon2.IDKey can spend arbitrary CPU or RAM on them.
func validateBlob(blob sealedBlob) error {
	switch {
	case blob.KDF.Algorithm != kdfAlgArgon2id:
		return fmt.Errorf("%w: unknown KDF %q", ErrCorrupt, blob.KDF.Algorithm)
	case blob.AEAD.Algorithm != aeadAlgXChaCha20Poly1305:
		return fmt.Errorf("%w: unknown AEAD %q", ErrCorrupt, blob.AEAD.Algorithm)
	case len(blob.KDF.Salt) != argon2SaltLen:
		return fmt.Errorf("%w: salt length %d, want %d", ErrCorrupt, len(blob.KDF.Salt), argon2SaltLen)
	case len(blob.AEAD.Nonce) != xchachaNonceLen:
		return fmt.Errorf("%w: nonce length %d, want %d", ErrCorrupt, len(blob.AEAD.Nonce), xchachaNonceLen)
	case !argon2ParamsInRange(blob.KDF.Time, blob.KDF.Memory, blob.KDF.Threads):
		return fmt.Errorf("%w: argon2id params t=%d m=%d p=%d out of accepted range",
			ErrCorrupt, blob.KDF.Time, blob.KDF.Memory, blob.KDF.Threads)
	}
	return nil
}

// argon2ParamsInRange reports whether (time, memKiB, threads) is a
// (t, m, p) triple the loader accepts. Split out of validateBlob so
// that function stays at the project's ≤6 cyclomatic budget; each
// individual-field check is further split out so this function stays
// flat as well.
func argon2ParamsInRange(time, memKiB uint32, threads uint8) bool {
	return argon2TimeInRange(time) && argon2MemInRange(memKiB) && argon2ThreadsInRange(threads)
}

// argon2TimeInRange reports whether t is an Argon2id time (pass) count
// the loader accepts.
func argon2TimeInRange(t uint32) bool {
	return t >= argon2TimeMin && t <= argon2TimeMax
}

// argon2MemInRange reports whether m is an Argon2id memory (KiB) value
// the loader accepts.
func argon2MemInRange(m uint32) bool {
	return m >= argon2MemMinKiB && m <= argon2MemMaxKiB
}

// argon2ThreadsInRange reports whether p is an Argon2id parallelism
// (lanes) count the loader accepts.
func argon2ThreadsInRange(p uint8) bool {
	return p >= argon2ThreadsMin && p <= argon2ThreadsMax
}

// encryptXChaCha returns ciphertext||tag from
// XChaCha20-Poly1305(dek, nonce) over pt, binding aad into the tag so a
// later aead.Open must present the same aad.
func encryptXChaCha(dek, nonce, pt, aad []byte) ([]byte, error) {
	aead, err := newXChaCha(dek)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nonce, pt, aad), nil
}

// decryptXChaCha returns the plaintext opened by
// XChaCha20-Poly1305(dek, nonce) over ct with aad bound to the tag. A
// failing tag check returns an error; the caller translates it into
// ErrBadPassphrase so no caller ever learns whether it was wrong KEK,
// tampered ciphertext, or mismatched aad.
func decryptXChaCha(dek, nonce, ct, aad []byte) ([]byte, error) {
	aead, err := newXChaCha(dek)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce, ct, aad)
}

// newXChaCha builds an XChaCha20-Poly1305 AEAD for dek. Factored out so
// encryptXChaCha and decryptXChaCha share exactly one construction
// path; dek must be 32 bytes (the Argon2id output length).
func newXChaCha(dek []byte) (cipher.AEAD, error) {
	aead, err := chacha20poly1305.NewX(dek)
	if err != nil {
		return nil, fmt.Errorf("keyring: xchacha20poly1305: %w", err)
	}
	return aead, nil
}
