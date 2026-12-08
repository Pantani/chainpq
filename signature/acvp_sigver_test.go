package signature_test

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/signature"
)

// acvpVectorPath is the pinned subset of the official NIST ACVP ML-DSA sigVer
// vectors (FIPS 204), relative to this package directory. It exercises
// signature.Verify against an authority independent of chainpq and of the Go
// standard library's own crypto/mldsa test suite: a backend regression that
// still round-trips chainpq's own sign/verify would be caught here.
//
// Only the external / pure / externalMu=false groups are pinned, because
// signature.Verify implements the FIPS 204 external (context) interface; the
// internal, externalMu, and HashML-DSA (preHash) groups are intentionally
// excluded because chainpq does not expose those interfaces. Provenance
// (source repo, commit, and SHA-256 of the full NIST file) is recorded in the
// file's _source block; see docs/COMPATIBILITY.md.
const acvpVectorPath = "testdata/acvp/ml-dsa-sigver.json"

// Expected shape of the pinned subset. A changed count means the vectors were
// re-pinned and the suite must be re-reviewed (mirrors the PQHD oracle guards).
const (
	acvpWantSchemes   = 3
	acvpWantPerScheme = 15
	acvpWantCases     = acvpWantSchemes * acvpWantPerScheme
)

type acvpTest struct {
	TcID       int    `json:"tcId"`
	TestPassed bool   `json:"testPassed"`
	PK         string `json:"pk"`
	Message    string `json:"message"`
	Context    string `json:"context"`
	Signature  string `json:"signature"`
	Reason     string `json:"reason"`
}

type acvpGroup struct {
	ParameterSet string     `json:"parameterSet"`
	Tests        []acvpTest `json:"tests"`
}

type acvpFile struct {
	Groups []acvpGroup `json:"groups"`
}

// acvpScheme maps an ACVP parameterSet label to the chainpq Scheme. An unknown
// label fails the test rather than silently skipping vectors.
func acvpScheme(t *testing.T, parameterSet string) derivation.Scheme {
	t.Helper()
	switch parameterSet {
	case "ML-DSA-44":
		return derivation.MLDSA44
	case "ML-DSA-65":
		return derivation.MLDSA65
	case "ML-DSA-87":
		return derivation.MLDSA87
	default:
		t.Fatalf("unknown ACVP parameterSet %q", parameterSet)
		return 0
	}
}

func loadACVPVectors(t *testing.T) acvpFile {
	t.Helper()
	raw, err := os.ReadFile(acvpVectorPath)
	if err != nil {
		t.Fatalf("read ACVP vectors: %v", err)
	}
	var vf acvpFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("parse ACVP vectors: %v", err)
	}
	return vf
}

func mustHex(t *testing.T, label, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode %s hex: %v", label, err)
	}
	return b
}

// runACVPCase verifies one vector and asserts the ACVP expected result:
// testPassed=true must verify (nil error); testPassed=false must be rejected
// with chainpq.ErrVerification. Every false case in the pinned subset carries a
// correctly sized public key, so a wrong signature or message maps to
// ErrVerification, never ErrMLDSAUnavailable or ErrUnsupportedScheme.
func runACVPCase(t *testing.T, scheme derivation.Scheme, tc acvpTest) {
	t.Helper()
	pk := mustHex(t, "pk", tc.PK)
	msg := mustHex(t, "message", tc.Message)
	ctx := mustHex(t, "context", tc.Context)
	sig := mustHex(t, "signature", tc.Signature)
	opts := &signature.Options{Context: string(ctx)}

	err := signature.Verify(scheme, pk, msg, sig, opts)
	if tc.TestPassed {
		if err != nil {
			t.Fatalf("expected verify to succeed (%s): got %v", tc.Reason, err)
		}
		return
	}
	if !errors.Is(err, chainpq.ErrVerification) {
		t.Fatalf("expected ErrVerification (%s): got %v", tc.Reason, err)
	}
}

// TestACVPSigVer runs chainpq's signature.Verify against the pinned NIST ACVP
// ML-DSA sigVer vectors for all three active parameter sets.
func TestACVPSigVer(t *testing.T) {
	vf := loadACVPVectors(t)

	if len(vf.Groups) != acvpWantSchemes {
		t.Fatalf("want %d scheme groups, got %d (vectors re-pinned?)", acvpWantSchemes, len(vf.Groups))
	}

	total := 0
	for _, g := range vf.Groups {
		scheme := acvpScheme(t, g.ParameterSet)
		if len(g.Tests) != acvpWantPerScheme {
			t.Fatalf("%s: want %d cases, got %d (vectors re-pinned?)", g.ParameterSet, acvpWantPerScheme, len(g.Tests))
		}
		for _, tc := range g.Tests {
			total++
			name := fmt.Sprintf("%s/tc%d", g.ParameterSet, tc.TcID)
			t.Run(name, func(t *testing.T) { runACVPCase(t, scheme, tc) })
		}
	}

	if total != acvpWantCases {
		t.Fatalf("want %d total cases, got %d", acvpWantCases, total)
	}
}
