package stellar_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/adapters/stellar"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/signature"
)

// pinnedDir holds the sigVer vectors the protocol 30 Soroban host itself runs.
const pinnedDir = "testdata/soroban-env-p30"

// allSchemes lists every scheme CAP-0087 defines a host function for.
var allSchemes = []derivation.Scheme{derivation.MLDSA44, derivation.MLDSA65, derivation.MLDSA87}

// testKey builds a key from a fixed public test seed (0x00..0x1f).
func testKey(tb testing.TB, scheme derivation.Scheme) *signature.Key {
	tb.Helper()
	xi := make([]byte, 32)
	for i := range xi {
		xi[i] = byte(i)
	}
	key, err := signature.NewFromSeed(scheme, xi)
	if err != nil {
		tb.Fatalf("NewFromSeed(%s): %v", scheme, err)
	}
	return key
}

func mustSign(tb testing.TB, key *signature.Key, msg, context []byte) []byte {
	tb.Helper()
	sig, err := stellar.Sign(key, msg, context)
	if err != nil {
		tb.Fatalf("Sign: %v", err)
	}
	return sig
}

type hostCase struct {
	TcID       int    `json:"tcId"`
	TestPassed bool   `json:"testPassed"`
	PK         string `json:"pk"`
	Message    string `json:"message"`
	Context    string `json:"context"`
	Signature  string `json:"signature"`
	Reason     string `json:"reason"`
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode hex: %v", err)
	}
	return b
}

// TestHostACVPVectors runs the 45 cases the Soroban host runs in its own
// ml_dsa_acvp_sig_ver_external test and expects the same verdicts: valid cases
// verify, and every invalid one is a Crypto/InvalidInput trap.
func TestHostACVPVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(pinnedDir, "acvp-sigver.json"))
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var file struct {
		Groups []struct {
			ParameterSet string     `json:"parameterSet"`
			Tests        []hostCase `json:"tests"`
		} `json:"groups"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	schemes := map[string]derivation.Scheme{
		"ML-DSA-44": derivation.MLDSA44,
		"ML-DSA-65": derivation.MLDSA65,
		"ML-DSA-87": derivation.MLDSA87,
	}
	valid, total := 0, 0
	for _, g := range file.Groups {
		scheme, ok := schemes[g.ParameterSet]
		if !ok {
			t.Fatalf("unknown parameter set %q", g.ParameterSet)
		}
		for _, tc := range g.Tests {
			total++
			if tc.TestPassed {
				valid++
			}
			t.Run(fmt.Sprintf("%s/tc%d", g.ParameterSet, tc.TcID), func(t *testing.T) {
				err := stellar.VerifySig(scheme, unhex(t, tc.PK), unhex(t, tc.Message), unhex(t, tc.Signature), unhex(t, tc.Context))
				if tc.TestPassed && err != nil {
					t.Fatalf("host accepts (%s), got %v", tc.Reason, err)
				}
				if !tc.TestPassed && !errors.Is(err, stellar.ErrInvalidInput) {
					t.Fatalf("host traps (%s), got %v", tc.Reason, err)
				}
			})
		}
	}
	if total != 45 || valid != 9 {
		t.Fatalf("ran %d cases (%d valid), want 45 (9 valid): vectors re-pinned?", total, valid)
	}
}

// TestHostFunctionFor pins the CAP-0087 interface and ties its declared lengths
// to what chainpq emits.
func TestHostFunctionFor(t *testing.T) {
	want := map[derivation.Scheme]stellar.HostFunction{
		derivation.MLDSA44: {Name: "verify_sig_ml_dsa_44", Module: "c", Export: "A", PublicKeySize: 1312, SignatureSize: 2420},
		derivation.MLDSA65: {Name: "verify_sig_ml_dsa_65", Module: "c", Export: "B", PublicKeySize: 1952, SignatureSize: 3309},
		derivation.MLDSA87: {Name: "verify_sig_ml_dsa_87", Module: "c", Export: "C", PublicKeySize: 2592, SignatureSize: 4627},
	}
	for scheme, w := range want {
		got, err := stellar.HostFunctionFor(scheme)
		if err != nil || got != w {
			t.Fatalf("HostFunctionFor(%s) = %+v, %v; want %+v", scheme, got, err, w)
		}
		key := testKey(t, scheme)
		if n := len(key.PublicKey()); n != w.PublicKeySize {
			t.Fatalf("%s public key is %d bytes, host wants %d", scheme, n, w.PublicKeySize)
		}
		if n := len(mustSign(t, key, nil, nil)); n != w.SignatureSize {
			t.Fatalf("%s signature is %d bytes, host wants %d", scheme, n, w.SignatureSize)
		}
	}
}

func TestUnsupportedScheme(t *testing.T) {
	if _, err := stellar.HostFunctionFor(derivation.Scheme(0)); !errors.Is(err, chainpq.ErrUnsupportedScheme) {
		t.Fatalf("HostFunctionFor = %v, want ErrUnsupportedScheme", err)
	}
	err := stellar.VerifySig(derivation.Scheme(0), nil, nil, nil, nil)
	if !errors.Is(err, chainpq.ErrUnsupportedScheme) || errors.Is(err, stellar.ErrInvalidInput) {
		t.Fatalf("VerifySig = %v, want ErrUnsupportedScheme and no host trap", err)
	}
}

// TestSignVerifyBoundaries mirrors the host's ml_dsa_boundary_inputs: empty
// messages and 0- and 255-byte contexts are valid.
func TestSignVerifyBoundaries(t *testing.T) {
	for _, scheme := range allSchemes {
		key := testKey(t, scheme)
		for _, msg := range [][]byte{nil, []byte("payload"), bytes.Repeat([]byte{7}, 4096)} {
			for _, n := range []int{0, 1, stellar.MaxContextSize} {
				context := bytes.Repeat([]byte{0xff}, n)
				sig := mustSign(t, key, msg, context)
				if err := stellar.VerifySig(scheme, key.PublicKey(), msg, sig, context); err != nil {
					t.Fatalf("%s msg=%d ctx=%d: %v", scheme, len(msg), n, err)
				}
			}
		}
	}
}

// TestVerifySigTraps covers the CAP-0087 error conditions. Every one must wrap
// ErrInvalidInput, the only failure the host reports, plus its specific cause.
func TestVerifySigTraps(t *testing.T) {
	msg, context := []byte("payload"), []byte("ctx")
	for _, scheme := range allSchemes {
		key := testKey(t, scheme)
		pub, sig := key.PublicKey(), mustSign(t, key, msg, context)
		flipped := bytes.Clone(sig)
		flipped[0] ^= 1
		badHint := bytes.Clone(sig)
		badHint[len(badHint)-1] = 0xff // hint count above omega: malformed encoding
		cases := []struct {
			name                   string
			pub, msg, sig, context []byte
			want                   error
		}{
			{"short public key", pub[:len(pub)-1], msg, sig, context, stellar.ErrInvalidPubKey},
			{"nil public key", nil, msg, sig, context, stellar.ErrInvalidPubKey},
			{"long signature", pub, msg, append(bytes.Clone(sig), 0), context, stellar.ErrInvalidSignature},
			{"long context", pub, msg, sig, make([]byte, 256), stellar.ErrContextTooLong},
			{"wrong message", pub, []byte("other"), sig, context, chainpq.ErrVerification},
			{"wrong context", pub, msg, sig, []byte("ctX"), chainpq.ErrVerification},
			{"missing context", pub, msg, sig, nil, chainpq.ErrVerification},
			{"tampered signature", pub, msg, flipped, context, chainpq.ErrVerification},
			{"malformed hint", pub, msg, badHint, context, chainpq.ErrVerification},
		}
		for _, tc := range cases {
			t.Run(scheme.String()+"/"+tc.name, func(t *testing.T) {
				err := stellar.VerifySig(scheme, tc.pub, tc.msg, tc.sig, tc.context)
				if !errors.Is(err, stellar.ErrInvalidInput) || !errors.Is(err, tc.want) {
					t.Fatalf("err = %v, want ErrInvalidInput wrapping %v", err, tc.want)
				}
			})
		}
	}
}

// TestCrossVariantConfusion: a signature for one parameter set never verifies
// through another's host function.
func TestCrossVariantConfusion(t *testing.T) {
	for _, from := range allSchemes {
		key := testKey(t, from)
		sig := mustSign(t, key, []byte("m"), nil)
		for _, to := range allSchemes {
			err := stellar.VerifySig(to, key.PublicKey(), []byte("m"), sig, nil)
			if from == to && err != nil {
				t.Fatalf("%s: %v", from, err)
			}
			if from != to && !errors.Is(err, stellar.ErrInvalidPubKey) {
				t.Fatalf("%s via %s: err = %v, want ErrInvalidPubKey", from, to, err)
			}
		}
	}
}

func TestSignErrors(t *testing.T) {
	if _, err := stellar.Sign(nil, nil, nil); !errors.Is(err, stellar.ErrNilKey) {
		t.Fatalf("nil key: %v", err)
	}
	if _, err := stellar.Sign(testKey(t, derivation.MLDSA65), nil, make([]byte, 256)); !errors.Is(err, stellar.ErrContextTooLong) {
		t.Fatalf("long context: %v", err)
	}
}

// TestErrorsCarryNoInput checks that a rejection reports lengths only, never the
// caller's message, context, or key bytes.
func TestErrorsCarryNoInput(t *testing.T) {
	key := testKey(t, derivation.MLDSA65)
	msg, context := []byte("MESSAGE-MARKER"), []byte("CONTEXT-MARKER")
	sig := mustSign(t, key, msg, context)
	sig[0] ^= 1
	err := stellar.VerifySig(derivation.MLDSA65, key.PublicKey(), msg, sig, context)
	if err == nil {
		t.Fatal("tampered signature verified")
	}
	for _, leak := range []string{string(msg), string(context), hex.EncodeToString(key.PublicKey()[:8])} {
		if strings.Contains(err.Error(), leak) {
			t.Fatalf("error %q carries caller input", err)
		}
	}
}

// TestPinnedFileDigests holds the vector directory to its PROVENANCE record in
// both directions: no changed, missing, or unlisted file.
func TestPinnedFileDigests(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(pinnedDir, "PROVENANCE.json"))
	if err != nil {
		t.Fatalf("read record: %v", err)
	}
	var rec struct {
		Files map[string]struct {
			SHA256 string `json:"sha256"`
		} `json:"files"`
	}
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatalf("decode record: %v", err)
	}
	entries, err := os.ReadDir(pinnedDir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	if len(rec.Files) == 0 || len(entries) != len(rec.Files)+1 {
		t.Fatalf("directory has %d entries, record lists %d files", len(entries), len(rec.Files))
	}
	for name, want := range rec.Files {
		data, err := os.ReadFile(filepath.Join(pinnedDir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if got := fmt.Sprintf("%x", sha256.Sum256(data)); got != want.SHA256 {
			t.Fatalf("%s: sha256 %s, record has %s", name, got, want.SHA256)
		}
	}
}
