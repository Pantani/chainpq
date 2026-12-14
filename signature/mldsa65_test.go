package signature_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/experimental/pqhdv010"
	"github.com/Pantani/chainpq/signature"
)

// Fixed sizes of the ML-DSA-65 (FIPS 204) parameter set, asserted throughout.
const (
	publicKeySize = 1952
	signatureSize = 3309
	xiSize        = 32
)

// vectorPath is the pinned PQHD v0.1.0 ML-DSA-65 oracle (scheme 201), relative
// to this package directory. public_key_sha256 is the public-key oracle.
const vectorPath = "../testdata/pqhd-v0.1.0/201.json"

// wantCases is the exact number of official cases in 201.json. A changed count
// means the vectors moved and the suite must be re-pinned.
const wantCases = 9

type vectorCase struct {
	Mnemonic   string `json:"mnemonic"`
	Passphrase string `json:"passphrase"`
	CoinType   uint32 `json:"coin_type"`
	Account    uint32 `json:"account"`
	Index      uint32 `json:"index"`
	Path       string `json:"path"`
	Inputs     struct {
		Xi string `json:"xi"`
	} `json:"inputs"`
	PublicKeySHA256 string `json:"public_key_sha256"`
}

type vectorFile struct {
	Scheme int          `json:"scheme"`
	Name   string       `json:"name"`
	Cases  []vectorCase `json:"cases"`
}

func loadVectors(t *testing.T) vectorFile {
	t.Helper()
	raw, err := os.ReadFile(vectorPath)
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var vf vectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	if got := len(vf.Cases); got != wantCases {
		t.Fatalf("vector count = %d, want %d (vectors moved; re-pin)", got, wantCases)
	}
	return vf
}

func decodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode hex %q: %v", s, err)
	}
	return b
}

func paramsFor(c vectorCase) derivation.Params {
	return derivation.Params{
		CoinType: c.CoinType,
		Scheme:   derivation.MLDSA65,
		Account:  c.Account,
		Index:    c.Index,
	}
}

func caseName(c vectorCase) string {
	pass := c.Passphrase
	if pass == "" {
		pass = "nopass"
	}
	return c.Path + "/" + pass
}

// deriveXi reproduces the vector's 32-byte xi through the public derivation API,
// asserting the derivation itself matches the pinned xi so a public-key mismatch
// is never masked by a wrong seed.
func deriveXi(t *testing.T, c vectorCase) []byte {
	t.Helper()
	xi, err := pqhdv010.DeriveSeed(c.Mnemonic, c.Passphrase, paramsFor(c))
	if err != nil {
		t.Fatalf("DeriveMLDSA65Seed: %v", err)
	}
	if want := decodeHex(t, c.Inputs.Xi); !bytes.Equal(xi, want) {
		t.Fatalf("xi mismatch at %s: got %x want %x", c.Path, xi, want)
	}
	return xi
}

// keyFromXi builds a key from a 32-byte xi, failing the test on error (which on
// this toolchain only happens if the backend is unavailable).
func keyFromXi(t *testing.T, xi []byte) *signature.Key {
	t.Helper()
	k, err := signature.NewFromSeed(derivation.MLDSA65, xi)
	if err != nil {
		t.Fatalf("NewMLDSA65FromSeed: %v", err)
	}
	return k
}

// TestPublicKeyVectorParity is the oracle: for every official case, derive xi,
// build the key, and assert sha256(PublicKey()) == public_key_sha256
// byte-for-byte and len(PublicKey()) == 1952. 9/9 must pass.
func TestPublicKeyVectorParity(t *testing.T) {
	vf := loadVectors(t)
	for _, c := range vf.Cases {
		c := c
		t.Run(caseName(c), func(t *testing.T) {
			t.Parallel()
			xi := deriveXi(t, c)
			pub := keyFromXi(t, xi).PublicKey()
			if len(pub) != publicKeySize {
				t.Fatalf("public key length = %d, want %d", len(pub), publicKeySize)
			}
			sum := sha256.Sum256(pub)
			want := decodeHex(t, c.PublicKeySHA256)
			if !bytes.Equal(sum[:], want) {
				// On mismatch the diverged intermediate is the public key
				// (sha256 shown only because this is a FAIL, never the key bytes).
				t.Fatalf("public key sha256 mismatch at %s: got %x want %x", c.Path, sum[:], want)
			}
		})
	}
}

// TestRoundTrip signs each case's message and verifies it under the same context,
// asserting the signature size and a nil verify. Covers opts == nil (empty
// default context) and a non-empty Context used on both sides.
func TestRoundTrip(t *testing.T) {
	vf := loadVectors(t)
	optsCases := []struct {
		name string
		opts *signature.Options
	}{
		{"nil-opts", nil},
		{"empty-context", &signature.Options{Context: ""}},
		{"context-x", &signature.Options{Context: "x"}},
	}
	for _, c := range vf.Cases {
		c := c
		for _, oc := range optsCases {
			oc := oc
			t.Run(caseName(c)+"/"+oc.name, func(t *testing.T) {
				t.Parallel()
				key := keyFromXi(t, deriveXi(t, c))
				pub := key.PublicKey()
				msg := []byte("chainpq round-trip message for " + c.Path)
				sig, err := key.Sign(msg, oc.opts)
				if err != nil {
					t.Fatalf("Sign: %v", err)
				}
				if len(sig) != signatureSize {
					t.Fatalf("signature length = %d, want %d", len(sig), signatureSize)
				}
				if err := signature.Verify(derivation.MLDSA65, pub, msg, sig, oc.opts); err != nil {
					t.Fatalf("VerifyMLDSA65 = %v, want nil", err)
				}
			})
		}
	}
}

// TestTamperRejected: any mutation of the message, signature, or public key, and
// a context mismatch between sign and verify, must yield ErrVerification.
func TestTamperRejected(t *testing.T) {
	vf := loadVectors(t)
	c := vf.Cases[0]
	key := keyFromXi(t, deriveXi(t, c))
	pub := key.PublicKey()
	msg := []byte("tamper base message")
	sig, err := key.Sign(msg, nil)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	// Sanity: the untampered tuple verifies.
	if err := signature.Verify(derivation.MLDSA65, pub, msg, sig, nil); err != nil {
		t.Fatalf("baseline VerifyMLDSA65 = %v, want nil", err)
	}

	// A second, independent key gives a valid-but-wrong public key.
	otherPub := keyFromXi(t, deriveXi(t, vf.Cases[1])).PublicKey()

	tests := []struct {
		name string
		pub  []byte
		msg  []byte
		sig  []byte
		opts *signature.Options
	}{
		{"altered-message", pub, flipByte(msg, 0), sig, nil},
		{"altered-signature", pub, msg, flipByte(sig, len(sig)/2), nil},
		{"different-public-key", otherPub, msg, sig, nil},
		{"malformed-public-key", flipByte(pub, 0), msg, sig, nil},
		{"context-mismatch", pub, msg, mustSign(t, key, msg, &signature.Options{Context: "a"}), &signature.Options{Context: "b"}},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := signature.Verify(derivation.MLDSA65, tc.pub, tc.msg, tc.sig, tc.opts)
			if !errors.Is(err, chainpq.ErrVerification) {
				t.Fatalf("VerifyMLDSA65 = %v, want ErrVerification", err)
			}
		})
	}
}

// mustSign signs with the given options or fails the test.
func mustSign(t *testing.T, key *signature.Key, msg []byte, opts *signature.Options) []byte {
	t.Helper()
	sig, err := key.Sign(msg, opts)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return sig
}

// flipByte returns a copy of b with the byte at i inverted, so the original is
// left untouched for other sub-tests.
func flipByte(b []byte, i int) []byte {
	out := make([]byte, len(b))
	copy(out, b)
	out[i] ^= 0xff
	return out
}

// TestInvalidSeedLength: any xi length other than 32 bytes must be rejected with
// ErrInvalidSeedLength and no key returned.
func TestInvalidSeedLength(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		xi   []byte
	}{
		{"nil", nil},
		{"zero", []byte{}},
		{"31-bytes", make([]byte, 31)},
		{"33-bytes", make([]byte, 33)},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			key, err := signature.NewFromSeed(derivation.MLDSA65, tc.xi)
			if !errors.Is(err, chainpq.ErrInvalidSeedLength) {
				t.Fatalf("err = %v, want ErrInvalidSeedLength", err)
			}
			if key != nil {
				t.Fatalf("key = %v, want nil on rejection", key)
			}
		})
	}
}

// TestSignContextTooLong: a signing context longer than the FIPS 204 limit of
// 255 bytes must make Sign fail with a wrapped error that carries neither the
// message nor the key. This exercises the only non-FIPS Sign error branch.
func TestSignContextTooLong(t *testing.T) {
	t.Parallel()
	vf := loadVectors(t)
	key := keyFromXi(t, deriveXi(t, vf.Cases[0]))
	msg := []byte("secret message bytes")
	longCtx := strings.Repeat("c", 256)
	sig, err := key.Sign(msg, &signature.Options{Context: longCtx})
	if err == nil {
		t.Fatal("Sign with 256-byte context = nil error, want failure")
	}
	if sig != nil {
		t.Fatalf("Sign returned a signature on error: len %d", len(sig))
	}
	if bytes.Contains([]byte(err.Error()), msg) {
		t.Fatalf("Sign error leaks the message: %v", err)
	}
}

// TestPublicKeyDeterminism: the same xi always yields identical public-key bytes,
// and a different xi yields different bytes. Signatures are randomized, so only
// the public key (not the signature) is asserted deterministic.
func TestPublicKeyDeterminism(t *testing.T) {
	t.Parallel()
	vf := loadVectors(t)
	xi0 := deriveXi(t, vf.Cases[0])
	xi1 := deriveXi(t, vf.Cases[1])

	first := keyFromXi(t, xi0).PublicKey()
	second := keyFromXi(t, append([]byte(nil), xi0...)).PublicKey()
	if !bytes.Equal(first, second) {
		t.Fatal("public key differs across identical xi constructions")
	}

	other := keyFromXi(t, xi1).PublicKey()
	if bytes.Equal(first, other) {
		t.Fatal("different xi produced an identical public key")
	}
}

// TestSignatureVerifiesAcrossKeyRebuild: a signature made by a key rebuilt from
// the same xi verifies under the rebuilt key's public key. Signing is randomized
// so the signature bytes are not asserted stable; verification is.
func TestSignatureVerifiesAcrossKeyRebuild(t *testing.T) {
	t.Parallel()
	vf := loadVectors(t)
	xi := deriveXi(t, vf.Cases[0])
	msg := []byte("rebuild then verify")

	sig := mustSign(t, keyFromXi(t, append([]byte(nil), xi...)), msg, nil)
	pub := keyFromXi(t, append([]byte(nil), xi...)).PublicKey()
	if err := signature.Verify(derivation.MLDSA65, pub, msg, sig, nil); err != nil {
		t.Fatalf("VerifyMLDSA65 across rebuild = %v, want nil", err)
	}
}

// TestStringRedacted: String must be the fixed redacted form and must not leak
// any xi, public-key, or private-key bytes.
func TestStringRedacted(t *testing.T) {
	t.Parallel()
	vf := loadVectors(t)
	xi := deriveXi(t, vf.Cases[0])
	key := keyFromXi(t, xi)
	got := key.String()

	const want = "chainpq.Key(ML-DSA-65, <redacted>)"
	if got != want {
		t.Fatalf("String() = %q, want %q", got, want)
	}
	// The redacted string must not contain any secret or key material.
	leaks := map[string][]byte{
		"xi-hex":     []byte(hex.EncodeToString(xi)),
		"pubkey-hex": []byte(hex.EncodeToString(key.PublicKey())),
		"xi-raw":     xi,
		"pubkey-raw": key.PublicKey(),
	}
	for name, secret := range leaks {
		if bytes.Contains([]byte(got), secret) {
			t.Fatalf("String() leaks %s", name)
		}
	}
	// Reflection-based verbs must produce the same redacted form.
	for _, verb := range []string{"%#v", "%d", "%x", "%+v"} {
		out := fmt.Sprintf(verb, key)
		if out != want {
			t.Fatalf("Sprintf(%q) = %q, want redacted %q", verb, out, want)
		}
	}
}

// TestValueFormatDoesNotLeakKey guards the case Format cannot: Format has a
// pointer receiver, so a Key formatted by value (a dereferenced copy) is dumped
// by reflection. No verb may then print the backend private key — in particular
// %s and %q, which fmt does not support for a pointer and so answers by
// following it. The copy is made through reflect because a plain `*key` is
// exactly what `go vet -copylocks` rejects; vet is the only tool that does.
func TestValueFormatDoesNotLeakKey(t *testing.T) {
	t.Parallel()
	vf := loadVectors(t)
	xi := deriveXi(t, vf.Cases[0])
	key := keyFromXi(t, xi)
	byValue := reflect.ValueOf(key).Elem().Interface()

	renderings := []string{
		strings.Trim(fmt.Sprintf("%d", xi), "[]"),
		hex.EncodeToString(xi),
		strings.ToUpper(hex.EncodeToString(xi)),
		string(xi),
	}
	// A dump of the backend key is over 100 KB; a struct of two addresses and
	// a scheme is far below this bound under any verb.
	const maxLen = 256

	for _, verb := range []string{"%v", "%+v", "%#v", "%d", "%x", "%X", "%s", "%q"} {
		out := fmt.Sprintf(verb, byValue)
		if len(out) > maxLen {
			t.Fatalf("Sprintf(%q) of a Key value is %d bytes, want <= %d (backend key dumped)", verb, len(out), maxLen)
		}
		for i, r := range renderings {
			if strings.Contains(out, r) {
				t.Fatalf("Sprintf(%q) of a Key value leaked xi (rendering %d)", verb, i)
			}
		}
	}
}

// TestErrorsCarryNoSecret: error strings on the rejection paths must not contain
// the offending seed bytes.
func TestErrorsCarryNoSecret(t *testing.T) {
	t.Parallel()
	// A 31-byte seed with a recognisable marker; the error must not echo it.
	marker := bytes.Repeat([]byte{0xAB}, 31)
	_, err := signature.NewFromSeed(derivation.MLDSA65, marker)
	if err == nil {
		t.Fatal("expected error for 31-byte seed")
	}
	if strings.Contains(err.Error(), hex.EncodeToString(marker)) {
		t.Fatalf("error leaks seed bytes: %v", err)
	}
	if bytes.Contains([]byte(err.Error()), marker) {
		t.Fatalf("error leaks raw seed bytes: %v", err)
	}
}

// FuzzVerifyMLDSA65 feeds arbitrary public-key, message, and signature inputs to
// VerifyMLDSA65. It must never panic and must only ever return nil or
// ErrVerification (never a false unavailable on this non-FIPS toolchain).
func FuzzVerifyMLDSA65(f *testing.F) {
	vf := loadVectorsF(f)
	// Seed with a genuine valid tuple so the fuzzer explores near-valid inputs.
	xi := decodeHexF(f, vf.Cases[0].Inputs.Xi)
	key, err := signature.NewFromSeed(derivation.MLDSA65, xi)
	if err != nil {
		f.Fatalf("NewMLDSA65FromSeed: %v", err)
	}
	validMsg := []byte("fuzz seed message")
	validSig, err := key.Sign(validMsg, nil)
	if err != nil {
		f.Fatalf("Sign: %v", err)
	}
	f.Add(key.PublicKey(), validMsg, validSig)
	f.Add([]byte{}, []byte{}, []byte{})
	f.Add(make([]byte, publicKeySize), []byte("m"), make([]byte, signatureSize))
	f.Add([]byte("short-pub"), []byte("msg"), []byte("short-sig"))

	f.Fuzz(func(t *testing.T, pub, msg, sig []byte) {
		err := signature.Verify(derivation.MLDSA65, pub, msg, sig, nil)
		if err != nil && !errors.Is(err, chainpq.ErrVerification) {
			t.Fatalf("VerifyMLDSA65 returned unexpected error: %v", err)
		}
	})
}

func loadVectorsF(f *testing.F) vectorFile {
	f.Helper()
	raw, err := os.ReadFile(vectorPath)
	if err != nil {
		f.Fatalf("read vectors: %v", err)
	}
	var vf vectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		f.Fatalf("decode vectors: %v", err)
	}
	return vf
}

func decodeHexF(f *testing.F, s string) []byte {
	f.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		f.Fatalf("decode hex %q: %v", s, err)
	}
	return b
}
