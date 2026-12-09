//go:build liboqs

package liboqs_test

// These tests prove chainpq's stdlib crypto/mldsa backend interoperates with
// liboqs for ML-DSA-44/65/87: each library verifies the other's signatures, and
// both agree with the pinned NIST ACVP sigVer oracle. Signatures are compared by
// cross-verification, NOT byte equality — ML-DSA signing is hedged (randomized)
// on both sides and liboqs exposes no deterministic toggle, so raw-byte
// comparison would fail by design. Verification is deterministic.
//
// Seeds and messages are fixed, non-secret test constants.

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/interop/liboqs"
	"github.com/Pantani/chainpq/signature"
)

var schemes = []struct {
	name   string
	ch     derivation.Scheme
	oqs    int
	pkLen  int
	sigLen int
}{
	{"ML-DSA-44", derivation.MLDSA44, 44, 1312, 2420},
	{"ML-DSA-65", derivation.MLDSA65, 65, 1952, 3309},
	{"ML-DSA-87", derivation.MLDSA87, 87, 2592, 4627},
}

func fixedSeed(b byte) []byte {
	s := make([]byte, 32)
	for i := range s {
		s[i] = b ^ byte(i)
	}
	return s
}

func tamper(b []byte) []byte {
	c := append([]byte(nil), b...)
	c[len(c)/2] ^= 0x01
	return c
}

var testMsg = []byte("chainpq<->liboqs differential test message")
var testCtx = []byte("chainpq-interop")

// TestSizeParity: cross-verification is only possible if both libraries use the
// same FIPS 204 encoding, so assert the sizes agree before anything else.
func TestSizeParity(t *testing.T) {
	for _, s := range schemes {
		t.Run(s.name, func(t *testing.T) {
			key, err := signature.NewFromSeed(s.ch, fixedSeed(byte(s.oqs)))
			if err != nil {
				t.Fatalf("keygen: %v", err)
			}
			if got := len(key.PublicKey()); got != s.pkLen {
				t.Errorf("chainpq pk size %d, liboqs expects %d", got, s.pkLen)
			}
			sig, err := key.Sign(testMsg, nil)
			if err != nil {
				t.Fatalf("sign: %v", err)
			}
			if len(sig) != s.sigLen {
				t.Errorf("chainpq sig size %d, liboqs expects %d", len(sig), s.sigLen)
			}
		})
	}
}

// TestChainpqSignLiboqsVerify: liboqs must accept chainpq signatures and reject
// tampered ones.
func TestChainpqSignLiboqsVerify(t *testing.T) {
	for _, s := range schemes {
		t.Run(s.name, func(t *testing.T) {
			key, err := signature.NewFromSeed(s.ch, fixedSeed(byte(s.oqs)))
			if err != nil {
				t.Fatalf("keygen: %v", err)
			}
			pk := key.PublicKey()
			sig, err := key.Sign(testMsg, nil)
			if err != nil {
				t.Fatalf("sign: %v", err)
			}
			if !liboqs.Verify(s.oqs, pk, testMsg, sig, nil) {
				t.Error("liboqs rejected a valid chainpq signature")
			}
			if liboqs.Verify(s.oqs, pk, testMsg, tamper(sig), nil) {
				t.Error("liboqs accepted a tampered signature")
			}
			if liboqs.Verify(s.oqs, pk, tamper(testMsg), sig, nil) {
				t.Error("liboqs accepted a tampered message")
			}
		})
	}
}

// TestLiboqsSignChainpqVerify: chainpq must accept liboqs signatures and reject
// tampered ones with ErrVerification.
func TestLiboqsSignChainpqVerify(t *testing.T) {
	for _, s := range schemes {
		t.Run(s.name, func(t *testing.T) {
			pk, sig, ok := liboqs.KeypairSign(s.oqs, testMsg, nil)
			if !ok {
				t.Fatal("liboqs keygen+sign failed")
			}
			if len(pk) != s.pkLen {
				t.Errorf("liboqs pk size %d, want %d", len(pk), s.pkLen)
			}
			if err := signature.Verify(s.ch, pk, testMsg, sig, nil); err != nil {
				t.Errorf("chainpq rejected a valid liboqs signature: %v", err)
			}
			if err := signature.Verify(s.ch, pk, testMsg, tamper(sig), nil); !errors.Is(err, chainpq.ErrVerification) {
				t.Errorf("want ErrVerification for tampered sig, got %v", err)
			}
		})
	}
}

// TestBridgeRejectsWrongLengthKey: the bridge validates the public-key length
// before calling liboqs (which takes no length argument), so a short or
// extra-byte key is rejected as a bridge-side failure, not read out of bounds.
func TestBridgeRejectsWrongLengthKey(t *testing.T) {
	for _, s := range schemes {
		t.Run(s.name, func(t *testing.T) {
			key, err := signature.NewFromSeed(s.ch, fixedSeed(byte(s.oqs)))
			if err != nil {
				t.Fatalf("keygen: %v", err)
			}
			pk := key.PublicKey()
			sig, err := key.Sign(testMsg, nil)
			if err != nil {
				t.Fatalf("sign: %v", err)
			}
			if !liboqs.Verify(s.oqs, pk, testMsg, sig, nil) {
				t.Fatal("correct-length key should verify")
			}
			if liboqs.Verify(s.oqs, pk[:len(pk)-1], testMsg, sig, nil) {
				t.Error("short key must be rejected by the bridge")
			}
			if liboqs.Verify(s.oqs, append(append([]byte(nil), pk...), 0x00), testMsg, sig, nil) {
				t.Error("extra-byte key must be rejected by the bridge")
			}
		})
	}
}

// TestContextParity: FIPS 204 context domain separation must agree in both
// directions — same context verifies, a different/empty context is rejected.
func TestContextParity(t *testing.T) {
	for _, s := range schemes {
		t.Run(s.name, func(t *testing.T) {
			key, err := signature.NewFromSeed(s.ch, fixedSeed(byte(s.oqs)))
			if err != nil {
				t.Fatalf("keygen: %v", err)
			}
			pk := key.PublicKey()
			csig, err := key.Sign(testMsg, &signature.Options{Context: string(testCtx)})
			if err != nil {
				t.Fatalf("sign with ctx: %v", err)
			}
			if !liboqs.Verify(s.oqs, pk, testMsg, csig, testCtx) {
				t.Error("liboqs rejected chainpq signature under matching context")
			}
			if liboqs.Verify(s.oqs, pk, testMsg, csig, nil) {
				t.Error("liboqs accepted context signature under empty context")
			}

			opk, osig, ok := liboqs.KeypairSign(s.oqs, testMsg, testCtx)
			if !ok {
				t.Fatal("liboqs keygen+sign (ctx) failed")
			}
			if err := signature.Verify(s.ch, opk, testMsg, osig, &signature.Options{Context: string(testCtx)}); err != nil {
				t.Errorf("chainpq rejected liboqs signature under matching context: %v", err)
			}
			if err := signature.Verify(s.ch, opk, testMsg, osig, &signature.Options{Context: "wrong"}); !errors.Is(err, chainpq.ErrVerification) {
				t.Errorf("want ErrVerification under wrong context, got %v", err)
			}
		})
	}
}

// --- ACVP agreement: both libraries must agree with each other and with the
// pinned NIST expected verdict on every vector. The vectors are the subset the
// root signature package already pins. ---

const acvpPath = "../../signature/testdata/acvp/ml-dsa-sigver.json"

type acvpTest struct {
	TcID       int    `json:"tcId"`
	TestPassed bool   `json:"testPassed"`
	PK         string `json:"pk"`
	Message    string `json:"message"`
	Context    string `json:"context"`
	Signature  string `json:"signature"`
}
type acvpGroup struct {
	ParameterSet string     `json:"parameterSet"`
	Tests        []acvpTest `json:"tests"`
}
type acvpFile struct {
	Groups []acvpGroup `json:"groups"`
}

func acvpIDs(t *testing.T, ps string) (derivation.Scheme, int) {
	t.Helper()
	switch ps {
	case "ML-DSA-44":
		return derivation.MLDSA44, 44
	case "ML-DSA-65":
		return derivation.MLDSA65, 65
	case "ML-DSA-87":
		return derivation.MLDSA87, 87
	}
	t.Fatalf("unknown ACVP parameterSet %q", ps)
	return 0, 0
}

func TestACVPAgreement(t *testing.T) {
	raw, err := os.ReadFile(acvpPath)
	if err != nil {
		t.Fatalf("read ACVP vectors: %v", err)
	}
	var vf acvpFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parse ACVP vectors: %v", err)
	}
	if len(vf.Groups) != 3 {
		t.Fatalf("want 3 scheme groups, got %d", len(vf.Groups))
	}
	total := 0
	for _, g := range vf.Groups {
		ch, oqsID := acvpIDs(t, g.ParameterSet)
		for _, tc := range g.Tests {
			total++
			pk, _ := hex.DecodeString(tc.PK)
			m, _ := hex.DecodeString(tc.Message)
			c, _ := hex.DecodeString(tc.Context)
			sig, _ := hex.DecodeString(tc.Signature)

			chOK := signature.Verify(ch, pk, m, sig, &signature.Options{Context: string(c)}) == nil
			oqOK := liboqs.Verify(oqsID, pk, m, sig, c)

			if chOK != oqOK {
				t.Errorf("%s/tc%d: libraries disagree — chainpq=%v liboqs=%v", g.ParameterSet, tc.TcID, chOK, oqOK)
			}
			if chOK != tc.TestPassed {
				t.Errorf("%s/tc%d: chainpq=%v but NIST expected=%v", g.ParameterSet, tc.TcID, chOK, tc.TestPassed)
			}
		}
	}
	if total != 45 {
		t.Fatalf("want 45 total vectors, got %d", total)
	}
	t.Logf("liboqs %s: %d/%d ACVP vectors agree (both libraries vs NIST expected)", liboqs.Version(), total, total)
}
