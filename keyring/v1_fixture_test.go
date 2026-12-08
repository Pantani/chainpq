package keyring_test

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha512"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/keyring"
	"github.com/Pantani/chainpq/wallet"
)

// writeV1Entry seals mnemonic + bip39Pass with the phase-1 recipe
// (PBKDF2-HMAC-SHA512 at the current minimum iters, AES-256-GCM over
// JSON {mnemonic,passphrase}) and writes the resulting JSON file at
// <dir>/<name>.json, mode 0600. It is the backward-compatibility
// fixture for TestLoadV1Fixture and TestRekeyRotatesOnDiskRecipe: the
// v2 build must keep reading these files until every operator runs
// `chainpq keyring upgrade`. Store never writes v1 any more, so no
// production path produces one. The testing.TB parameter lets the
// same helper serve both t and b.
func writeV1Entry(t testing.TB, dir, name, mnemonic, bip39Pass string, kek []byte) {
	t.Helper()
	params := derivation.Params{CoinType: 1, Scheme: derivation.MLDSA65}
	md := v1MetadataFor(t, name, params, mnemonic, bip39Pass)
	aad, err := json.Marshal(md)
	if err != nil {
		t.Fatalf("v1 marshal metadata: %v", err)
	}
	pt, err := json.Marshal(struct {
		Mnemonic   string `json:"mnemonic"`
		Passphrase string `json:"passphrase"`
	}{Mnemonic: mnemonic, Passphrase: bip39Pass})
	if err != nil {
		t.Fatalf("v1 marshal payload: %v", err)
	}
	blob := v1SealBlob(t, pt, kek, aad)
	payload := map[string]any{
		"version":  1,
		"metadata": json.RawMessage(aad),
		"sealed":   blob,
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		t.Fatalf("v1 marshal entry: %v", err)
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(filepath.Join(dir, name+".json"), raw, 0o600); err != nil {
		t.Fatalf("v1 write entry: %v", err)
	}
}

// writeV1EntryBench is the benchmark-side alias for writeV1Entry so
// bench_test.go can seed v1 fixtures without importing a *testing.T.
func writeV1EntryBench(b *testing.B, dir, name, mnemonic string, kek []byte) {
	b.Helper()
	writeV1Entry(b, dir, name, mnemonic, "", kek)
}

// v1MetadataFor rebuilds the Metadata for a v1 entry so its AAD binds
// the stored derivation parameters and fingerprint, matching what
// phase-1 Store produced.
func v1MetadataFor(t testing.TB, name string, params derivation.Params, mnemonic, bip39Pass string) keyring.Metadata {
	t.Helper()
	w, err := wallet.Restore(mnemonic, bip39Pass, params)
	if err != nil {
		t.Fatalf("v1 wallet.Restore: %v", err)
	}
	defer w.Destroy()
	return keyring.Metadata{
		Name:        name,
		Scheme:      params.Scheme,
		CoinType:    params.CoinType,
		Account:     params.Account,
		Index:       params.Index,
		Fingerprint: w.Fingerprint(),
		CreatedAt:   time.Now().UTC().Truncate(time.Second),
	}
}

// v1SealBlob seals pt under kek + aad with the v1 recipe, returning a
// JSON-serializable sealed blob shaped exactly like phase-1 Store
// produced. Fields are explicit so the fixture cannot drift from the
// phase-1 wire format even if the keyring package's internal
// sealedBlob adds v2-only fields later.
func v1SealBlob(t testing.TB, pt, kek, aad []byte) map[string]any {
	t.Helper()
	salt := make([]byte, 32)
	nonce := make([]byte, 12)
	if _, err := rand.Read(salt); err != nil {
		t.Fatalf("v1 rand salt: %v", err)
	}
	if _, err := rand.Read(nonce); err != nil {
		t.Fatalf("v1 rand nonce: %v", err)
	}
	dek, err := pbkdf2.Key(sha512.New, string(kek), salt, 100_000, 32)
	if err != nil {
		t.Fatalf("v1 pbkdf2: %v", err)
	}
	block, err := aes.NewCipher(dek)
	if err != nil {
		t.Fatalf("v1 aes.NewCipher: %v", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("v1 cipher.NewGCM: %v", err)
	}
	ct := gcm.Seal(nil, nonce, pt, aad)
	return map[string]any{
		"kdf": map[string]any{
			"algorithm": "pbkdf2-sha512",
			"salt":      salt,
			"iters":     100_000,
		},
		"aead": map[string]any{
			"algorithm":  "aes-256-gcm",
			"nonce":      nonce,
			"ciphertext": ct,
		},
	}
}
