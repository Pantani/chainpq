package wallet_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/signature"
	"github.com/Pantani/chainpq/wallet"
)

// pubKeyLen is the FIPS-encoded ML-DSA-65 public key size.
const pubKeyLen = 1952

// sigLen is the ML-DSA-65 signature size.
const sigLen = 3309

// vectorFile is the pinned PQHD v0.1.0 ML-DSA-65 oracle, relative to the
// wallet package directory (the test working directory).
const vectorFile = "../testdata/pqhd-v0.1.0/201.json"

// vectorCase mirrors one case of the pinned 201.json oracle. Only the fields
// the wallet API consumes or is asserted against are decoded.
type vectorCase struct {
	Mnemonic   string `json:"mnemonic"`
	Passphrase string `json:"passphrase"`
	Seed       string `json:"seed"`
	CoinType   uint32 `json:"coin_type"`
	Account    uint32 `json:"account"`
	Index      uint32 `json:"index"`
	Path       string `json:"path"`
	Inputs     struct {
		Xi string `json:"xi"`
	} `json:"inputs"`
	PublicKeySHA256 string `json:"public_key_sha256"`
}

// vectorFileContent mirrors the top-level 201.json structure.
type vectorFileContent struct {
	Scheme uint32       `json:"scheme"`
	Cases  []vectorCase `json:"cases"`
}

// params returns the MLDSA65 derivation scope for this vector case.
func (c vectorCase) params() derivation.Params {
	return derivation.Params{
		CoinType: c.CoinType,
		Scheme:   derivation.MLDSA65,
		Account:  c.Account,
		Index:    c.Index,
	}
}

// loadVectors reads and decodes the pinned oracle. A failure is fatal: the
// vectors are the acceptance oracle, not an optional fixture.
func loadVectors(t *testing.T) vectorFileContent {
	t.Helper()
	raw, err := os.ReadFile(filepath.Clean(vectorFile))
	if err != nil {
		t.Fatalf("read vector file %s: %v", vectorFile, err)
	}
	var vf vectorFileContent
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("decode vector file %s: %v", vectorFile, err)
	}
	if len(vf.Cases) == 0 {
		t.Fatalf("vector file %s has no cases", vectorFile)
	}
	return vf
}

// validParams is a known-good MLDSA65 scope used by Create tests and as the
// base for negative-parameter mutations.
func validParams() derivation.Params {
	return derivation.Params{CoinType: 60, Scheme: derivation.MLDSA65, Account: 1, Index: 7}
}

// pubKeyHash returns the hex SHA-256 of pub, the oracle's public_key_sha256.
func pubKeyHash(pub []byte) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])
}

// mustRestore restores a wallet and registers its Destroy, failing the test on
// any error so callers can use the handle directly.
func mustRestore(t *testing.T, mnemonic, passphrase string, p derivation.Params) *wallet.Wallet {
	t.Helper()
	w, err := wallet.Restore(mnemonic, passphrase, p)
	if err != nil {
		t.Fatalf("Restore: unexpected error: %v", err)
	}
	t.Cleanup(w.Destroy)
	return w
}

// A 24-word BIP-39 mnemonic drawn from the pinned oracle, reused by negative
// and determinism tests that need a valid phrase distinct from the base case.
const altMnemonic = "abandon amount liar amount expire adjust cage candy arch gather drum bullet absurd math era live bid rhythm alien crouch range attend journey unaware"

// TestRestoreVectorParity restores a wallet from every pinned 201.json case and
// asserts its public key hashes to the oracle value and its fingerprint equals
// the leading 16 bytes of that hash. This is the acceptance oracle: 9/9 cases.
func TestRestoreVectorParity(t *testing.T) {
	t.Parallel()
	vf := loadVectors(t)
	for i, tc := range vf.Cases {
		tc := tc
		name := fmt.Sprintf("case%d_coin%d_acct%d_idx%d", i, tc.CoinType, tc.Account, tc.Index)
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := mustRestore(t, tc.Mnemonic, tc.Passphrase, tc.params())

			pub := w.PublicKey()
			if len(pub) != pubKeyLen {
				t.Fatalf("PublicKey length = %d, want %d", len(pub), pubKeyLen)
			}
			if got := pubKeyHash(pub); got != tc.PublicKeySHA256 {
				t.Fatalf("sha256(PublicKey) = %s, want %s", got, tc.PublicKeySHA256)
			}

			// Fingerprint is the first 16 bytes (32 hex chars) of the oracle's
			// public_key_sha256.
			wantFP := tc.PublicKeySHA256[:32]
			if got := w.Fingerprint(); got != wantFP {
				t.Fatalf("Fingerprint = %s, want %s", got, wantFP)
			}
		})
	}
}

// TestCreate verifies a freshly created wallet produces a well-formed key that
// round-trips through Sign/VerifyMLDSA65, and that two Creates differ (random
// mnemonic).
func TestCreate(t *testing.T) {
	t.Parallel()

	w, err := wallet.Create("", validParams())
	if err != nil {
		t.Fatalf("Create: unexpected error: %v", err)
	}
	t.Cleanup(w.Destroy)

	pub := w.PublicKey()
	if len(pub) != pubKeyLen {
		t.Fatalf("PublicKey length = %d, want %d", len(pub), pubKeyLen)
	}

	msg := []byte("chainpq create round-trip")
	sig, err := w.Sign(msg, nil)
	if err != nil {
		t.Fatalf("Sign: unexpected error: %v", err)
	}
	if len(sig) != sigLen {
		t.Fatalf("signature length = %d, want %d", len(sig), sigLen)
	}
	if err := signature.Verify(derivation.MLDSA65, pub, msg, sig, nil); err != nil {
		t.Fatalf("VerifyMLDSA65: unexpected error: %v", err)
	}

	// A different message must not verify under the same signature.
	if err := signature.Verify(derivation.MLDSA65, pub, []byte("tampered"), sig, nil); !errors.Is(err, chainpq.ErrVerification) {
		t.Fatalf("Verify of tampered message = %v, want ErrVerification", err)
	}

	// Two independent Creates use fresh random mnemonics and must differ.
	w2, err := wallet.Create("", validParams())
	if err != nil {
		t.Fatalf("Create (second): unexpected error: %v", err)
	}
	t.Cleanup(w2.Destroy)
	if w.Fingerprint() == w2.Fingerprint() {
		t.Fatalf("two Creates produced identical fingerprint %s", w.Fingerprint())
	}
}

// TestRestoreDeterminism asserts identical inputs restore byte-identical public
// keys and fingerprints across independent constructions.
func TestRestoreDeterminism(t *testing.T) {
	t.Parallel()
	vf := loadVectors(t)
	base := vf.Cases[0]

	a := mustRestore(t, base.Mnemonic, base.Passphrase, base.params())
	b := mustRestore(t, base.Mnemonic, base.Passphrase, base.params())

	if a.Fingerprint() != b.Fingerprint() {
		t.Fatalf("determinism: fingerprints differ: %s vs %s", a.Fingerprint(), b.Fingerprint())
	}
	if !bytes.Equal(a.PublicKey(), b.PublicKey()) {
		t.Fatalf("determinism: public keys differ for identical inputs")
	}
}

// TestRestoreDistinctInputs asserts that changing any single input — coin type,
// account, index, passphrase, or mnemonic — yields a different fingerprint.
func TestRestoreDistinctInputs(t *testing.T) {
	t.Parallel()
	vf := loadVectors(t)
	base := vf.Cases[0]
	baseFP := mustRestore(t, base.Mnemonic, base.Passphrase, base.params()).Fingerprint()

	tests := []struct {
		name       string
		mnemonic   string
		passphrase string
		params     derivation.Params
	}{
		{
			name:       "different_coin_type",
			mnemonic:   base.Mnemonic,
			passphrase: base.Passphrase,
			params:     derivation.Params{CoinType: base.CoinType + 1, Scheme: derivation.MLDSA65, Account: base.Account, Index: base.Index},
		},
		{
			name:       "different_account",
			mnemonic:   base.Mnemonic,
			passphrase: base.Passphrase,
			params:     derivation.Params{CoinType: base.CoinType, Scheme: derivation.MLDSA65, Account: base.Account + 1, Index: base.Index},
		},
		{
			name:       "different_index",
			mnemonic:   base.Mnemonic,
			passphrase: base.Passphrase,
			params:     derivation.Params{CoinType: base.CoinType, Scheme: derivation.MLDSA65, Account: base.Account, Index: base.Index + 1},
		},
		{
			name:       "different_passphrase",
			mnemonic:   base.Mnemonic,
			passphrase: base.Passphrase + "x",
			params:     base.params(),
		},
		{
			name:       "different_mnemonic",
			mnemonic:   altMnemonic,
			passphrase: base.Passphrase,
			params:     base.params(),
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := mustRestore(t, tc.mnemonic, tc.passphrase, tc.params).Fingerprint()
			if got == baseFP {
				t.Fatalf("%s: fingerprint %s matched base; inputs did not alter the key", tc.name, got)
			}
		})
	}
}

// TestRestoreErrors asserts Restore rejects bad mnemonics and bad params with
// the documented sentinel, via errors.Is.
func TestRestoreErrors(t *testing.T) {
	t.Parallel()
	good := validParams()

	tests := []struct {
		name       string
		mnemonic   string
		passphrase string
		params     derivation.Params
		wantErr    error
	}{
		{
			name:     "short_mnemonic_12_words",
			mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
			params:   good,
			wantErr:  chainpq.ErrInvalidMnemonic,
		},
		{
			name:     "empty_mnemonic",
			mnemonic: "",
			params:   good,
			wantErr:  chainpq.ErrInvalidMnemonic,
		},
		{
			name:     "bad_checksum_24_words",
			mnemonic: strings.Repeat("abandon ", 23) + "abandon",
			params:   good,
			wantErr:  chainpq.ErrInvalidMnemonic,
		},
		{
			name:     "unsupported_scheme",
			mnemonic: altMnemonic,
			params:   derivation.Params{CoinType: 60, Scheme: derivation.Scheme(199), Account: 0, Index: 0},
			wantErr:  chainpq.ErrUnsupportedScheme,
		},
		{
			name:     "index_out_of_range",
			mnemonic: altMnemonic,
			params:   derivation.Params{CoinType: 60, Scheme: derivation.MLDSA65, Account: 0, Index: 1 << 31},
			wantErr:  chainpq.ErrInvalidIndex,
		},
		{
			name:     "account_out_of_range",
			mnemonic: altMnemonic,
			params:   derivation.Params{CoinType: 60, Scheme: derivation.MLDSA65, Account: 1 << 31, Index: 0},
			wantErr:  chainpq.ErrInvalidIndex,
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, err := wallet.Restore(tc.mnemonic, tc.passphrase, tc.params)
			if w != nil {
				t.Fatalf("Restore returned non-nil wallet on error")
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Restore error = %v, want errors.Is(_, %v)", err, tc.wantErr)
			}
			assertNoSecret(t, err.Error(), tc.mnemonic, tc.passphrase)
		})
	}
}

// TestCreateInvalidParams asserts Create validates params before deriving.
func TestCreateInvalidParams(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		params  derivation.Params
		wantErr error
	}{
		{
			name:    "unsupported_scheme",
			params:  derivation.Params{CoinType: 60, Scheme: derivation.Scheme(0), Account: 0, Index: 0},
			wantErr: chainpq.ErrUnsupportedScheme,
		},
		{
			name:    "index_out_of_range",
			params:  derivation.Params{CoinType: 60, Scheme: derivation.MLDSA65, Account: 0, Index: 1 << 31},
			wantErr: chainpq.ErrInvalidIndex,
		},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			w, err := wallet.Create("pw", tc.params)
			if w != nil {
				t.Fatalf("Create returned non-nil wallet on error")
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("Create error = %v, want errors.Is(_, %v)", err, tc.wantErr)
			}
		})
	}
}

// TestDestroy asserts the post-destroy contract and idempotency.
func TestDestroy(t *testing.T) {
	t.Parallel()
	vf := loadVectors(t)
	base := vf.Cases[0]

	w, err := wallet.Restore(base.Mnemonic, base.Passphrase, base.params())
	if err != nil {
		t.Fatalf("Restore: unexpected error: %v", err)
	}

	// Sanity: live before Destroy.
	if w.PublicKey() == nil || w.Fingerprint() == "" {
		t.Fatalf("wallet not usable before Destroy")
	}

	w.Destroy()

	if pub := w.PublicKey(); pub != nil {
		t.Fatalf("PublicKey after Destroy = %v, want nil", pub)
	}
	if fp := w.Fingerprint(); fp != "" {
		t.Fatalf("Fingerprint after Destroy = %q, want empty", fp)
	}
	if _, err := w.Sign([]byte("x"), nil); !errors.Is(err, chainpq.ErrWalletDestroyed) {
		t.Fatalf("Sign after Destroy = %v, want errors.Is(_, ErrWalletDestroyed)", err)
	}

	// Idempotent: a second Destroy must not panic and must preserve the
	// destroyed contract.
	w.Destroy()
	if _, err := w.Sign(nil, nil); !errors.Is(err, chainpq.ErrWalletDestroyed) {
		t.Fatalf("Sign after second Destroy = %v, want ErrWalletDestroyed", err)
	}
}

// TestStringRedacted asserts String carries only the public fingerprint and no
// secret, before and after Destroy, and across the fmt verbs that honor the
// Stringer (%v, %s, %+v).
func TestStringRedacted(t *testing.T) {
	t.Parallel()
	vf := loadVectors(t)
	base := vf.Cases[0]

	w := mustRestore(t, base.Mnemonic, base.Passphrase, base.params())

	want := "chainpq.Wallet(fingerprint=" + base.PublicKeySHA256[:32] + ")"
	if got := w.String(); got != want {
		t.Fatalf("String = %q, want %q", got, want)
	}

	// No fmt verb that honors Stringer may leak the mnemonic, passphrase, seed,
	// or xi.
	for _, verb := range []string{"%v", "%s", "%+v"} {
		out := fmt.Sprintf(verb, w)
		assertNoSecret(t, out, base.Mnemonic, base.Passphrase)
		assertNoSecretHex(t, out, base.Seed, base.Inputs.Xi)
	}

	// Verbs that bypass Stringer (reflection-based) must be redacted too, via
	// the Formatter implementation.
	for _, verb := range []string{"%#v", "%d", "%x", "%q"} {
		out := fmt.Sprintf(verb, w)
		if out != want {
			t.Fatalf("Sprintf(%q) = %q, want redacted %q", verb, out, want)
		}
		assertNoSecret(t, out, base.Mnemonic, base.Passphrase)
		assertNoSecretHex(t, out, base.Seed, base.Inputs.Xi)
	}

	// After Destroy the fingerprint is empty, and the redaction still holds.
	w.Destroy()
	if got := w.String(); got != "chainpq.Wallet(fingerprint=)" {
		t.Fatalf("String after Destroy = %q, want empty fingerprint form", got)
	}
}

// TestValueFormatDoesNotLeakXi guards the case Format cannot: Format has a
// pointer receiver, so a Wallet formatted by value (a dereferenced copy) is
// dumped by reflection instead. No verb may then print the retained xi in any
// rendering fmt uses for a byte slice — decimal list, hex, Go syntax, or raw
// bytes. The copy is made through reflect because a plain `*w` is exactly what
// `go vet -copylocks` rejects; vet is the only tool that does, so the type must
// be safe on its own.
func TestValueFormatDoesNotLeakXi(t *testing.T) {
	t.Parallel()
	vf := loadVectors(t)
	base := vf.Cases[0]

	w := mustRestore(t, base.Mnemonic, base.Passphrase, base.params())
	byValue := reflect.ValueOf(w).Elem().Interface()

	xi, err := hex.DecodeString(base.Inputs.Xi)
	if err != nil || len(xi) == 0 {
		t.Fatalf("vector xi: decode failed (len %d): %v", len(xi), err)
	}
	renderings := []string{
		strings.Trim(fmt.Sprintf("%d", xi), "[]"),
		strings.Trim(fmt.Sprintf("%x", xi), "[]"),
		strings.Trim(fmt.Sprintf("%X", xi), "[]"),
		strings.TrimSuffix(strings.TrimPrefix(fmt.Sprintf("%#v", xi), "[]byte{"), "}"),
		string(xi),
	}

	for _, verb := range []string{"%v", "%+v", "%#v", "%d", "%x", "%X", "%s", "%q"} {
		out := fmt.Sprintf(verb, byValue)
		for i, r := range renderings {
			if strings.Contains(out, r) {
				t.Fatalf("Sprintf(%q) of a Wallet value leaked xi (rendering %d)", verb, i)
			}
		}
		assertNoSecret(t, out, base.Mnemonic, base.Passphrase)
		assertNoSecretHex(t, out, base.Seed, base.Inputs.Xi)
	}
}

// TestSignVerifyRoundTripVectors exercises Sign over a restored vector wallet
// and confirms verification succeeds for the true triple and fails for mutated
// message, signature, and public key — the mandatory negative signing cases.
func TestSignVerifyRoundTripVectors(t *testing.T) {
	t.Parallel()
	vf := loadVectors(t)
	base := vf.Cases[3] // TREZOR passphrase case

	w := mustRestore(t, base.Mnemonic, base.Passphrase, base.params())
	pub := w.PublicKey()
	msg := []byte("chainpq wallet sign/verify")

	sig, err := w.Sign(msg, nil)
	if err != nil {
		t.Fatalf("Sign: unexpected error: %v", err)
	}
	if err := signature.Verify(derivation.MLDSA65, pub, msg, sig, nil); err != nil {
		t.Fatalf("Verify of true triple: %v", err)
	}

	// Mutated message.
	if err := signature.Verify(derivation.MLDSA65, pub, append(bytes.Clone(msg), '!'), sig, nil); !errors.Is(err, chainpq.ErrVerification) {
		t.Fatalf("Verify mutated message = %v, want ErrVerification", err)
	}
	// Mutated signature.
	badSig := bytes.Clone(sig)
	badSig[0] ^= 0xff
	if err := signature.Verify(derivation.MLDSA65, pub, msg, badSig, nil); !errors.Is(err, chainpq.ErrVerification) {
		t.Fatalf("Verify mutated signature = %v, want ErrVerification", err)
	}
	// Mutated public key.
	badPub := bytes.Clone(pub)
	badPub[0] ^= 0xff
	if err := signature.Verify(derivation.MLDSA65, badPub, msg, sig, nil); !errors.Is(err, chainpq.ErrVerification) {
		t.Fatalf("Verify mutated public key = %v, want ErrVerification", err)
	}
	// Context mismatch: signing default, verifying with a context, must fail.
	if err := signature.Verify(derivation.MLDSA65, pub, msg, sig, &signature.Options{Context: "other"}); !errors.Is(err, chainpq.ErrVerification) {
		t.Fatalf("Verify with mismatched context = %v, want ErrVerification", err)
	}
}

// assertNoSecret fails if s contains any non-empty secret substring. An empty
// passphrase is skipped (it is not a secret substring to search for).
func assertNoSecret(t *testing.T, s string, secrets ...string) {
	t.Helper()
	for _, sec := range secrets {
		if sec == "" {
			continue
		}
		if strings.Contains(s, sec) {
			t.Fatalf("output leaked a secret substring (len %d)", len(sec))
		}
	}
}

// assertNoSecretHex fails if s contains any non-empty secret in either its hex
// form or its raw-bytes form, guarding against both textual and binary leaks.
func assertNoSecretHex(t *testing.T, s string, hexSecrets ...string) {
	t.Helper()
	for _, h := range hexSecrets {
		if h == "" {
			continue
		}
		if strings.Contains(s, h) {
			t.Fatalf("output leaked a hex secret (len %d)", len(h))
		}
		raw, err := hex.DecodeString(h)
		if err == nil && len(raw) > 0 && strings.Contains(s, string(raw)) {
			t.Fatalf("output leaked raw secret bytes (len %d)", len(raw))
		}
	}
}

// TestSchemeRoundTrip exercises the scheme-aware wallet path for all three
// active ML-DSA schemes: Create derives the right param set, Scheme reports it,
// the public key has the FIPS-encoded size for that scheme, and a signature
// verifies (and a tampered message does not).
func TestSchemeRoundTrip(t *testing.T) {
	t.Parallel()
	schemes := []struct {
		scheme derivation.Scheme
		pubLen int
		sigLen int
	}{
		{derivation.MLDSA44, 1312, 2420},
		{derivation.MLDSA65, 1952, 3309},
		{derivation.MLDSA87, 2592, 4627},
	}
	msg := []byte("chainpq wallet scheme round trip")
	for _, s := range schemes {
		s := s
		t.Run(s.scheme.String(), func(t *testing.T) {
			t.Parallel()
			w, err := wallet.Create("", derivation.Params{CoinType: 60, Scheme: s.scheme, Account: 0, Index: 0})
			if err != nil {
				t.Fatalf("Create: %v", err)
			}
			defer w.Destroy()
			if w.Scheme() != s.scheme {
				t.Fatalf("Scheme() = %v, want %v", w.Scheme(), s.scheme)
			}
			pub := w.PublicKey()
			if len(pub) != s.pubLen {
				t.Fatalf("public key length = %d, want %d", len(pub), s.pubLen)
			}
			sig, err := w.Sign(msg, nil)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if len(sig) != s.sigLen {
				t.Fatalf("signature length = %d, want %d", len(sig), s.sigLen)
			}
			if err := signature.Verify(s.scheme, pub, msg, sig, nil); err != nil {
				t.Fatalf("Verify = %v, want nil", err)
			}
			if err := signature.Verify(s.scheme, pub, []byte("tampered"), sig, nil); !errors.Is(err, chainpq.ErrVerification) {
				t.Fatalf("Verify(tampered) = %v, want ErrVerification", err)
			}
		})
	}
}

// TestWalletVerify covers the Wallet.Verify counterpart to Sign across all
// three schemes: a genuine signature verifies, and a tampered message, a
// corrupted signature, and a mismatched signing context are each rejected with
// ErrVerification.
func TestWalletVerify(t *testing.T) {
	t.Parallel()
	msg := []byte("chainpq wallet verify")
	for _, scheme := range []derivation.Scheme{derivation.MLDSA44, derivation.MLDSA65, derivation.MLDSA87} {
		scheme := scheme
		t.Run(scheme.String(), func(t *testing.T) {
			t.Parallel()
			w, err := wallet.Create("", derivation.Params{CoinType: 60, Scheme: scheme, Account: 0, Index: 0})
			if err != nil {
				t.Fatalf("Create: %v", err)
			}
			defer w.Destroy()
			sig, err := w.Sign(msg, nil)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if err := w.Verify(msg, sig, nil); err != nil {
				t.Fatalf("Verify = %v, want nil", err)
			}
			if err := w.Verify([]byte("tampered"), sig, nil); !errors.Is(err, chainpq.ErrVerification) {
				t.Fatalf("Verify(tampered msg) = %v, want ErrVerification", err)
			}
			badSig := bytes.Clone(sig)
			badSig[0] ^= 0xff
			if err := w.Verify(msg, badSig, nil); !errors.Is(err, chainpq.ErrVerification) {
				t.Fatalf("Verify(corrupt sig) = %v, want ErrVerification", err)
			}
			if err := w.Verify(msg, sig, &signature.Options{Context: "other"}); !errors.Is(err, chainpq.ErrVerification) {
				t.Fatalf("Verify(wrong context) = %v, want ErrVerification", err)
			}
		})
	}
}

// TestWalletVerifyContextRoundTrip confirms Verify honors a non-empty signing
// context that matches the one used to sign.
func TestWalletVerifyContextRoundTrip(t *testing.T) {
	t.Parallel()
	w, err := wallet.Create("", derivation.Params{Scheme: derivation.MLDSA65})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	defer w.Destroy()
	opts := &signature.Options{Context: "chainpq-test"}
	msg := []byte("context round trip")
	sig, err := w.Sign(msg, opts)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := w.Verify(msg, sig, opts); err != nil {
		t.Fatalf("Verify(matching context) = %v, want nil", err)
	}
}

// TestWalletVerifyDestroyed confirms Verify reports ErrWalletDestroyed, like
// Sign, once the wallet's secret material has been wiped.
func TestWalletVerifyDestroyed(t *testing.T) {
	t.Parallel()
	w, err := wallet.Create("", derivation.Params{Scheme: derivation.MLDSA65})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	msg := []byte("before destroy")
	sig, err := w.Sign(msg, nil)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	w.Destroy()
	if err := w.Verify(msg, sig, nil); !errors.Is(err, chainpq.ErrWalletDestroyed) {
		t.Fatalf("Verify after Destroy = %v, want ErrWalletDestroyed", err)
	}
}
