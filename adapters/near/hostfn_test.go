package near_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/adapters/near"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/signature"
)

// hostFnDir holds the known-answer vector from nearcore's own host tests.
const hostFnDir = "testdata/nearcore-2.15.1"

func hostFnKey(tb testing.TB, scheme derivation.Scheme) *signature.Key {
	tb.Helper()
	key, err := signature.NewFromSeed(scheme, bytes.Repeat([]byte{7}, 32))
	if err != nil {
		tb.Fatalf("NewFromSeed(%s): %v", scheme, err)
	}
	return key
}

func readJSON(t *testing.T, name string, v any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(hostFnDir, name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatalf("decode %s: %v", name, err)
	}
}

// loadHostVector returns nearcore's (signature, message, public key) triple.
func loadHostVector(t *testing.T) (sig, msg, pub []byte) {
	t.Helper()
	var v struct{ Signature, Message, PublicKey string }
	readJSON(t, "ml-dsa-verify.json", &v)
	out := make([][]byte, 3)
	for i, s := range []string{v.Signature, v.Message, v.PublicKey} {
		b, err := hex.DecodeString(s)
		if err != nil {
			t.Fatalf("decode vector hex: %v", err)
		}
		out[i] = b
	}
	return out[0], out[1], out[2]
}

// flip returns a copy of b with mask applied to byte i.
func flip(b []byte, i int, mask byte) []byte {
	out := bytes.Clone(b)
	out[i] ^= mask
	return out
}

// TestHostVector runs the same variations as nearcore's ml_dsa_verify host tests
// and expects the same outcome: 1, 0, or an MlDsaVerifyInvalidInput abort. The
// register-input variation is left out because registers are not modeled.
func TestHostVector(t *testing.T) {
	sig, msg, pub := loadHostVector(t)
	cases := []struct {
		name          string
		sig, msg, pub []byte
		want          bool
		abort         error
	}{
		{"valid", sig, msg, pub, true, nil},
		{"tampered message", sig, flip(msg, 0, 0x01), pub, false, nil},
		{"tampered signature", flip(sig, 100, 0xff), msg, pub, false, nil},
		{"wrong public key", sig, msg, flip(pub, 0, 0x01), false, nil},
		{"all-zero public key", sig, msg, make([]byte, len(pub)), false, nil},
		{"short signature", sig[:len(sig)-1], msg, pub, false, near.ErrInvalidSignature},
		{"empty signature", nil, msg, pub, false, near.ErrInvalidSignature},
		{"short public key", sig, msg, pub[:len(pub)-1], false, near.ErrInvalidPubKey},
		// Not a nearcore case: follows from the order of checks in the host source.
		{"both lengths wrong", nil, msg, nil, false, near.ErrInvalidSignature},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := near.MLDSAVerify(tc.sig, tc.msg, tc.pub)
			if got != tc.want || !errors.Is(err, tc.abort) {
				t.Fatalf("got %v, %v; want %v, %v", got, err, tc.want, tc.abort)
			}
			if errors.Is(err, near.ErrHostAbort) != (tc.abort != nil) {
				t.Fatalf("ErrHostAbort mismatch: %v", err)
			}
		})
	}
}

// TestSignMessageRoundTrip covers messages of any length, the empty one included.
func TestSignMessageRoundTrip(t *testing.T) {
	key := hostFnKey(t, derivation.MLDSA65)
	for _, n := range []int{0, 1, 32, 10000} {
		msg := bytes.Repeat([]byte{0xab}, n)
		sig, err := near.SignMessage(key, msg)
		if err != nil {
			t.Fatalf("SignMessage(%d bytes): %v", n, err)
		}
		if ok, err := near.MLDSAVerify(sig, msg, key.PublicKey()); !ok || err != nil {
			t.Fatalf("MLDSAVerify(%d bytes) = %v, %v", n, ok, err)
		}
	}
}

// TestHostFnUsesFullMessageAndEmptyContext: a signature over the pre-hashed
// message, or under a non-empty context, is refused with 0.
func TestHostFnUsesFullMessageAndEmptyContext(t *testing.T) {
	key, msg := hostFnKey(t, derivation.MLDSA65), []byte("message")
	digest := sha256.Sum256(msg)
	prehashed, err := near.SignMessage(key, digest[:])
	if err != nil {
		t.Fatalf("SignMessage: %v", err)
	}
	withContext, err := key.Sign(msg, &signature.Options{Context: "near"})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	for name, sig := range map[string][]byte{"pre-hashed": prehashed, "context": withContext} {
		if ok, err := near.MLDSAVerify(sig, msg, key.PublicKey()); ok || err != nil {
			t.Fatalf("%s: got %v, %v; want false, nil", name, ok, err)
		}
	}
}

func TestSignMessageErrors(t *testing.T) {
	if _, err := near.SignMessage(nil, nil); !errors.Is(err, near.ErrNilKey) {
		t.Fatalf("nil key: %v", err)
	}
	for _, scheme := range []derivation.Scheme{derivation.MLDSA44, derivation.MLDSA87} {
		if _, err := near.SignMessage(hostFnKey(t, scheme), nil); !errors.Is(err, chainpq.ErrUnsupportedScheme) {
			t.Fatalf("%s key: %v", scheme, err)
		}
	}
}

// TestHostFnPinnedDigests holds the vector directory to its PROVENANCE record: no
// changed, missing, or unlisted file.
func TestHostFnPinnedDigests(t *testing.T) {
	var rec struct {
		Files map[string]struct{ SHA256 string }
	}
	readJSON(t, "PROVENANCE.json", &rec)
	entries, err := os.ReadDir(hostFnDir)
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	if len(rec.Files) == 0 || len(entries) != len(rec.Files)+1 {
		t.Fatalf("directory has %d entries, record lists %d files", len(entries), len(rec.Files))
	}
	for name, want := range rec.Files {
		data, err := os.ReadFile(filepath.Join(hostFnDir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if got := fmt.Sprintf("%x", sha256.Sum256(data)); got != want.SHA256 {
			t.Fatalf("%s: sha256 %s, record has %s", name, got, want.SHA256)
		}
	}
}

// FuzzMLDSAVerifyRejectsGarbage asserts that arbitrary inputs never panic and
// never verify, and that the host aborts exactly when a length is wrong.
func FuzzMLDSAVerifyRejectsGarbage(f *testing.F) {
	f.Add([]byte(nil), []byte(nil), []byte(nil))
	f.Add(make([]byte, near.SignatureSize), []byte("m"), make([]byte, near.PubKeySize))
	f.Add(make([]byte, near.SignatureSize), []byte("m"), []byte("short"))
	f.Fuzz(func(t *testing.T, sig, msg, pub []byte) {
		ok, err := near.MLDSAVerify(sig, msg, pub)
		badLength := len(sig) != near.SignatureSize || len(pub) != near.PubKeySize
		if ok || errors.Is(err, near.ErrHostAbort) != badLength || (err == nil) == badLength {
			t.Fatalf("got %v, %v with bad length = %v", ok, err, badLength)
		}
	})
}
