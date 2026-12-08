package keyring

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha512"
	"fmt"

	"github.com/Pantani/chainpq/internal/wipe"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

// Cryptographic constants shared by both entry versions. Any change to
// these must come with a Version bump and a loader branch in open.
const (
	// dekLen is the derived data-encryption key length used by every
	// version: 32 bytes for AES-256 or XChaCha20-Poly1305.
	dekLen = 32
)

// Version 1 constants: PBKDF2-HMAC-SHA512 + AES-256-GCM. The v1 format
// is read-only in this build (Load accepts it; Store never writes it) so
// operators can keep decrypting entries sealed before the migration.
const (
	// pbkdf2SaltLen is the PBKDF2 salt size written by v1 (32 bytes).
	// Kept here only so validateBlobV1 can enforce the length on disk.
	pbkdf2SaltLen = 32

	// gcmNonceLen is the AES-GCM nonce size used by v1 (12 bytes, the
	// GCM standard).
	gcmNonceLen = 12

	// pbkdf2ItersMin / pbkdf2ItersMax bound the iteration count the v1
	// loader accepts from disk. The floor keeps a tampered file from
	// trivially bypassing the KDF; the ceiling keeps a tampered file
	// from forcing an unbounded derivation before the AEAD can reject
	// the wrong KEK.
	pbkdf2ItersMin = 100_000
	pbkdf2ItersMax = 10_000_000

	// kdfAlgPBKDF2SHA512 is the v1 KDF name on disk.
	kdfAlgPBKDF2SHA512 = "pbkdf2-sha512"

	// aeadAlgAES256GCM is the v1 AEAD name on disk.
	aeadAlgAES256GCM = "aes-256-gcm"
)

// Version 2 constants: Argon2id + XChaCha20-Poly1305. The defaults below
// land the per-unlock cost in the same neighborhood as v1's PBKDF2 at
// 600k iterations on current hardware, with a memory-hard KDF the
// attacker cannot trivially parallelize on GPUs. The on-disk fields
// carry the exact parameters each entry was sealed under, so a later
// hardware generation can raise the defaults without breaking existing
// files.
const (
	// argon2SaltLen is the Argon2id salt size written by v2 (16 bytes).
	// Argon2id's own recommendation. Each entry draws its own salt from
	// crypto/rand.
	argon2SaltLen = 16

	// xchachaNonceLen is the XChaCha20-Poly1305 nonce size (24 bytes).
	// 192 bits of random nonce makes the (key, nonce) collision
	// probability negligible over any realistic number of seals, so
	// every v2 seal picks a fresh nonce from crypto/rand without a
	// counter.
	xchachaNonceLen = 24

	// argon2Time is the default Argon2id time (pass) parameter. OWASP
	// 2023 recommends time>=3, memory>=64 MiB, parallelism=4 for
	// password-based key derivation; those values land the per-unlock
	// cost near one second on current laptops and the parameters are
	// written per-entry so a later Store can raise them.
	argon2Time = 3

	// argon2MemKiB is the default Argon2id memory parameter in KiB.
	// 64 MiB (64 * 1024 KiB) is the OWASP 2023 recommendation.
	argon2MemKiB = 64 * 1024

	// argon2Threads is the default Argon2id parallelism parameter. Four
	// lanes work well on current laptop and CI hardware; the on-disk
	// field carries the value used to seal so a later Store can raise
	// or lower it independently.
	argon2Threads = 4

	// argon2TimeMin / argon2TimeMax bound the time parameter the loader
	// accepts from disk. The floor is one pass (anything lower is not
	// memory-hard in practice); the ceiling is 10 (an unlock still
	// completes in seconds on current hardware). A tampered file cannot
	// push argon2.IDKey past the ceiling.
	argon2TimeMin = 1
	argon2TimeMax = 10

	// argon2MemMinKiB / argon2MemMaxKiB bound the memory parameter in
	// KiB. The floor is 8 MiB (anything lower is weaker than PBKDF2
	// already is); the ceiling is 1 GiB (large enough to leave room for
	// future defaults, small enough that argon2.IDKey will not swap a
	// host into oblivion on a tampered file). Both bounds are per-entry
	// hints: the loader also fails safely if the host cannot allocate.
	argon2MemMinKiB = 8 * 1024
	argon2MemMaxKiB = 1024 * 1024

	// argon2ThreadsMin / argon2ThreadsMax bound the parallelism
	// parameter. One lane is the Argon2id minimum; 32 lanes cover every
	// realistic CPU this decade without risking a tampered file setting
	// an absurd value.
	argon2ThreadsMin = 1
	argon2ThreadsMax = 32

	// kdfAlgArgon2id is the v2 KDF name on disk.
	kdfAlgArgon2id = "argon2id"

	// aeadAlgXChaCha20Poly1305 is the v2 AEAD name on disk.
	aeadAlgXChaCha20Poly1305 = "xchacha20-poly1305"
)

// kdfParams is the on-disk KDF description. The shape is a superset of
// both algorithms: v1 populates Iters, v2 populates Time/Memory/Threads.
// The loader dispatches on Algorithm before reading any of them.
type kdfParams struct {
	Algorithm string `json:"algorithm"`
	Salt      []byte `json:"salt"`
	// v1 (pbkdf2-sha512) fields.
	Iters int `json:"iters,omitempty"`
	// v2 (argon2id) fields.
	Time    uint32 `json:"time,omitempty"`
	Memory  uint32 `json:"memory_kib,omitempty"`
	Threads uint8  `json:"threads,omitempty"`
}

// aeadParams is the on-disk AEAD description. Algorithm + nonce +
// ciphertext is the whole seal; AES-256-GCM and XChaCha20-Poly1305 both
// authenticate the ciphertext in place (the tag is appended to
// Ciphertext).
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
	dek := argon2.IDKey(kek, salt, argon2Time, argon2MemKiB, argon2Threads, dekLen)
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
// re-derives the DEK from kek + stored salt, and decrypts the ciphertext
// with the same aad the sealer bound in. A failing tag check (wrong
// KEK, tampered ciphertext, or mismatched aad) returns
// ErrBadPassphrase; a structurally malformed blob returns ErrCorrupt.
// Neither error carries plaintext or key material. open accepts both v1
// (pbkdf2-sha512 + aes-256-gcm) and v2 (argon2id + xchacha20-poly1305)
// blobs, dispatching on blob.KDF.Algorithm.
func open(blob sealedBlob, kek, aad []byte) ([]byte, error) {
	switch blob.KDF.Algorithm {
	case kdfAlgArgon2id:
		return openV2(blob, kek, aad)
	case kdfAlgPBKDF2SHA512:
		return openV1(blob, kek, aad)
	default:
		return nil, fmt.Errorf("%w: unknown KDF %q", ErrCorrupt, blob.KDF.Algorithm)
	}
}

// openV2 decrypts a v2 (Argon2id + XChaCha20-Poly1305) blob. It bounds
// the stored KDF parameters so a tampered file cannot force argon2.IDKey
// to allocate gigabytes or spin for minutes before the AEAD can reject
// the wrong KEK.
func openV2(blob sealedBlob, kek, aad []byte) ([]byte, error) {
	if err := validateBlobV2(blob); err != nil {
		return nil, err
	}
	dek := argon2.IDKey(kek, blob.KDF.Salt, blob.KDF.Time, blob.KDF.Memory, blob.KDF.Threads, dekLen)
	defer wipe.Bytes(dek)
	pt, err := decryptXChaCha(dek, blob.AEAD.Nonce, blob.AEAD.Ciphertext, aad)
	if err != nil {
		return nil, ErrBadPassphrase
	}
	return pt, nil
}

// openV1 decrypts a v1 (PBKDF2-HMAC-SHA512 + AES-256-GCM) blob. Kept so
// entries sealed before the Argon2id/XChaCha20 migration remain
// readable; v1 blobs are never written by this build.
func openV1(blob sealedBlob, kek, aad []byte) ([]byte, error) {
	if err := validateBlobV1(blob); err != nil {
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

// validateBlobV2 enforces every structural invariant of a v2 sealedBlob
// the loader cares about (algorithm names, salt and nonce lengths, KDF
// parameter bounds). It is factored out of openV2 so that function's
// cyclomatic complexity stays within budget and so tampered KDF fields
// are caught before argon2.IDKey can spend arbitrary CPU or RAM on them.
func validateBlobV2(blob sealedBlob) error {
	switch {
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
// (t, m, p) triple the loader accepts. Split out of validateBlobV2 so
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

// validateBlobV1 enforces the v1 structural invariants: algorithm
// names, salt and nonce lengths, iteration count range. Mirrors the
// phase-1 recipe so a v1 file remains readable.
func validateBlobV1(blob sealedBlob) error {
	switch {
	case blob.AEAD.Algorithm != aeadAlgAES256GCM:
		return fmt.Errorf("%w: unknown AEAD %q", ErrCorrupt, blob.AEAD.Algorithm)
	case len(blob.KDF.Salt) != pbkdf2SaltLen:
		return fmt.Errorf("%w: salt length %d, want %d", ErrCorrupt, len(blob.KDF.Salt), pbkdf2SaltLen)
	case len(blob.AEAD.Nonce) != gcmNonceLen:
		return fmt.Errorf("%w: nonce length %d, want %d", ErrCorrupt, len(blob.AEAD.Nonce), gcmNonceLen)
	case !pbkdf2ItersInRange(blob.KDF.Iters):
		return fmt.Errorf("%w: iters %d not in [%d,%d]", ErrCorrupt, blob.KDF.Iters, pbkdf2ItersMin, pbkdf2ItersMax)
	}
	return nil
}

// pbkdf2ItersInRange reports whether n is a PBKDF2 iteration count the
// v1 loader accepts.
func pbkdf2ItersInRange(n int) bool {
	return n >= pbkdf2ItersMin && n <= pbkdf2ItersMax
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

// decryptGCM returns the plaintext opened by AES-256-GCM(dek, nonce)
// over ct with aad bound to the tag. A failing tag check returns an
// error; the caller translates it into ErrBadPassphrase so no caller
// ever learns whether it was wrong KEK, tampered ciphertext, or
// mismatched aad. Kept for the v1 read path only.
func decryptGCM(dek, nonce, ct, aad []byte) ([]byte, error) {
	gcm, err := newGCM(dek)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, nonce, ct, aad)
}

// newGCM builds an AES-256-GCM AEAD for dek. Kept for the v1 read path
// only.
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
