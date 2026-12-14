package cosmos

// This file pre-stages the mnemonic-level ML-DSA-65 derivation parity harness
// between chainpq's PQHD (BIP-85) derivation and the Cosmos SDK's crypto/hd
// account-key derivation. See cosmos.go's package doc: byte-level parity (same
// xi -> same key) already holds and is tested in cosmos_test.go; mnemonic-level
// parity (same 24-word mnemonic -> identical key) does NOT hold against the
// pinned cosmos-sdk v0.55.2, whose hd.MlDsa65 default derives ML-DSA-65 keys
// along the shared secp256k1 BIP-32 path rather than the PQHD path.
//
// cosmos-sdk PR #26872, "feat(crypto/hd)!: derive ML-DSA-65 account keys with
// PQHD (BIP85) by default", changes hd.MlDsa65.Derive() to walk chainpq's exact
// PQHD path m/83696968'/505153'/<coin_type>'/201'/<account>'/<index>'. Once it
// merges and ships in a tagged release, the same mnemonic will yield the
// identical key on both sides. This harness is written now so it is ready to
// flip on with a one-line change the day that lands.

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	sdkhd "github.com/cosmos/cosmos-sdk/crypto/hd"

	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/experimental/pqhdv010"
	"github.com/Pantani/chainpq/signature"
)

// pqhdMnemonicParityReady gates the mnemonic-level ML-DSA-65 parity cross-check
// below.
//
// It is false because no tagged cosmos-sdk release derives ML-DSA-65 account
// keys on the PQHD path yet: cosmos-sdk PR #26872 is still OPEN, and the pinned
// v0.55.2 hd.MlDsa65.Derive() reuses the shared secp256k1 BIP-32 path (see the
// SDK's crypto/hd/mldsa65.go). Under that default the same mnemonic yields
// DIFFERENT ML-DSA-65 keys in chainpq and the SDK.
//
// ONE-LINE FLIP: once cosmos-sdk PR #26872
// ("feat(crypto/hd)!: derive ML-DSA-65 account keys with PQHD (BIP85) by
// default") merges and ships in a tagged release, bump this module's go.mod to
// that tag and change the line below to:
//
//	var pqhdMnemonicParityReady = true
//
// The flip targets github.com/cosmos/cosmos-sdk/crypto/hd — specifically
// hd.MlDsa65.Derive(), which #26872 redefines to walk chainpq's exact PQHD path
// m/83696968'/505153'/<coin_type>'/201'/<account>'/<index>' (BIP-85). No other
// code change is required: sdkAccountPubKey already calls that symbol, so when
// the SDK default becomes the PQHD path the two derivations converge and the
// parity assertion takes over from the non-parity assertion automatically.
//
// A var (not a const) is used so the skipped branch is a genuine runtime
// condition and not a statically dead branch; flipping its initializer is still
// a single-line change.
var pqhdMnemonicParityReady = false

// pqhdParityCase is the subset of a pinned PQHD vector needed to drive BOTH
// derivations from the SAME mnemonic: the phrase, its passphrase, and the
// coin_type/account/index that fix the PQHD path (and, post-#26872, the SDK
// path). Using the pinned vector as the fixed input keeps the harness honest —
// the mnemonic is never invented here.
type pqhdParityCase struct {
	Mnemonic   string `json:"mnemonic"`
	Passphrase string `json:"passphrase"`
	CoinType   uint32 `json:"coin_type"`
	Account    uint32 `json:"account"`
	Index      uint32 `json:"index"`
}

// loadPQHDParityCase reads the first pinned ML-DSA-65 (scheme 201) vector. It
// reuses vectorsPath from cosmos_test.go, so the fixed mnemonic is the same
// pinned oracle the rest of this suite consumes. A missing or malformed vector
// is a hard failure.
func loadPQHDParityCase(t *testing.T) pqhdParityCase {
	t.Helper()
	raw, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatalf("read vectors %s: %v", vectorsPath, err)
	}
	var vf struct {
		Cases []pqhdParityCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	if len(vf.Cases) == 0 {
		t.Fatalf("vectors contain no cases")
	}
	if vf.Cases[0].Mnemonic == "" {
		t.Fatalf("first vector carries no mnemonic")
	}
	return vf.Cases[0]
}

// chainpqPQHDPubKey derives the chainpq ML-DSA-65 public key for the vector's
// mnemonic on the PQHD v0.1.0 scheme-201 path. The 32-byte xi seed is zeroed
// best-effort after the key is built, honoring the no-secret-leak rule. It fails
// the test on any derivation error.
func chainpqPQHDPubKey(t *testing.T, c pqhdParityCase) []byte {
	t.Helper()
	params := derivation.Params{
		CoinType: c.CoinType,
		Scheme:   derivation.MLDSA65,
		Account:  c.Account,
		Index:    c.Index,
	}
	xi, err := pqhdv010.DeriveSeed(c.Mnemonic, c.Passphrase, params)
	if err != nil {
		t.Fatalf("pqhdv010.DeriveSeed: %v", err)
	}
	key, keyErr := signature.NewFromSeed(derivation.MLDSA65, xi)
	zeroBytes(xi)
	if keyErr != nil {
		t.Fatalf("NewFromSeed: %v", keyErr)
	}
	return key.PublicKey()
}

// sdkAccountPubKey derives the Cosmos SDK ML-DSA-65 account public key for the
// vector's mnemonic using the SDK's OWN crypto/hd code (hd.MlDsa65). In the
// pinned v0.55.2 this walks the shared secp256k1 BIP-32 path; cosmos-sdk PR
// #26872 redefines hd.MlDsa65.Derive() to walk chainpq's PQHD (BIP-85) path
// instead. The call site is identical either way — that is what lets the parity
// cross-check flip on with the single pqhdMnemonicParityReady guard. The derived
// 32-byte seed is zeroed best-effort after key generation.
func sdkAccountPubKey(t *testing.T, c pqhdParityCase) []byte {
	t.Helper()
	hdPath := sdkhd.CreateHDPath(c.CoinType, c.Account, c.Index).String()
	seed, err := sdkhd.MlDsa65.Derive()(c.Mnemonic, c.Passphrase, hdPath)
	if err != nil {
		t.Fatalf("hd.MlDsa65.Derive: %v", err)
	}
	priv := sdkhd.MlDsa65.Generate()(seed)
	zeroBytes(seed)
	return priv.PubKey().Bytes()
}

// zeroBytes wipes a secret byte buffer best-effort.
func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// assertPubLen fails the test unless pub is the FIPS-204 ML-DSA-65 length.
func assertPubLen(t *testing.T, side string, pub []byte) {
	t.Helper()
	if len(pub) != PubKeySize {
		t.Fatalf("%s pub length = %d, want %d", side, len(pub), PubKeySize)
	}
}

// TestPQHDMnemonicParity pre-stages the mnemonic-level ML-DSA-65 parity harness.
//
// Runs on every build regardless of the guard (keeps coverage and prevents rot):
//   - chainpq's PQHD scheme-201 derivation is deterministic for the fixed
//     mnemonic and yields a well-formed 1952-byte ML-DSA-65 public key.
//   - the Cosmos SDK derives a well-formed 1952-byte key from the same mnemonic
//     via its own crypto/hd code.
//
// Gated on cosmos-sdk PR #26872 (flip pqhdMnemonicParityReady to true):
//   - the ENABLED branch asserts the SAME mnemonic yields the IDENTICAL public
//     key on both sides — true mnemonic-level parity.
//   - until then the test asserts the honest CURRENT reality (the SDK v0.55.2
//     default path and chainpq's PQHD path produce DIFFERENT keys) and skips the
//     parity cross-check. No SDK-derived bytes are fabricated and no cross-check
//     is reported as passing while it is gated.
func TestPQHDMnemonicParity(t *testing.T) {
	t.Parallel()
	c := loadPQHDParityCase(t)

	chainpqPub := chainpqPQHDPubKey(t, c)
	assertPubLen(t, "chainpq PQHD", chainpqPub)
	if again := chainpqPQHDPubKey(t, c); !bytes.Equal(chainpqPub, again) {
		t.Fatalf("chainpq PQHD derivation is not deterministic for the fixed mnemonic")
	}

	sdkPub := sdkAccountPubKey(t, c)
	assertPubLen(t, "sdk account", sdkPub)

	if pqhdMnemonicParityReady {
		// Enabled once #26872 ships: the same mnemonic yields the identical
		// 1952-byte ML-DSA-65 public key in chainpq's PQHD scheme-201 derivation
		// and the SDK's crypto/hd PQHD derivation.
		if !bytes.Equal(chainpqPub, sdkPub) {
			t.Fatalf("mnemonic-level parity mismatch: chainpq PQHD pub != SDK account pub")
		}
		return
	}

	// Gated: today the SDK default (hd.MlDsa65 over the secp256k1 BIP-32 path)
	// and chainpq's PQHD (BIP-85) path are different derivations, so the same
	// mnemonic must NOT yield the same key. Assert that honestly; a collision
	// would mean the SDK default has changed under us (e.g. #26872 landed).
	if bytes.Equal(chainpqPub, sdkPub) {
		t.Fatalf("SDK v0.55.2 default unexpectedly matches chainpq PQHD; " +
			"#26872 may have landed — flip pqhdMnemonicParityReady to true")
	}
	t.Skip("mnemonic-level ML-DSA-65 parity is gated on cosmos-sdk PR #26872 " +
		"(feat(crypto/hd)!: derive ML-DSA-65 account keys with PQHD (BIP85) by default); " +
		"it is OPEN and ships in no tagged release past v0.55.2. After it merges and ships, " +
		"bump this module's go.mod to that tag and set pqhdMnemonicParityReady = true.")
}
