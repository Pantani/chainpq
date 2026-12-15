package signature

import (
	"bytes"
	"crypto"
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

// acvpSigGenPath is the pinned subset of the official NIST ACVP ML-DSA sigGen
// vectors (revision FIPS204-tr1), relative to this package directory. Unlike the
// original FIPS204 sigGen set, which gives the private key only in expanded
// form, every tr1 case carries the 32-byte seed that crypto/mldsa imports.
//
// Only the deterministic, keyFormat=seed groups are pinned, for the two
// interfaces the backend can reproduce: external/pure (message and context) and
// external mu. Like wycheproof_sign_internal_test.go, this is an internal test
// because it reaches SignDeterministic through Key.sk; chainpq exports hedged
// signing only. Provenance and exclusions are in the file's _source block; see
// docs/COMPATIBILITY.md.
const acvpSigGenPath = "testdata/acvp/ml-dsa-siggen-tr1.json"

// acvpSigGenWantPerGroup is the number of cases in every pinned group. A changed
// count means the vectors were re-pinned and the suite must be re-reviewed.
const acvpSigGenWantPerGroup = 15

// acvpSigGenKind identifies one pinned group: a parameter set signed either from
// a message or from an external mu.
type acvpSigGenKind struct {
	ParameterSet string `json:"parameterSet"`
	ExternalMu   bool   `json:"externalMu"`
}

// acvpSigGenWantGroups lists the groups the pin must hold, each exactly once.
var acvpSigGenWantGroups = []acvpSigGenKind{
	{"ML-DSA-44", false}, {"ML-DSA-44", true},
	{"ML-DSA-65", false}, {"ML-DSA-65", true},
	{"ML-DSA-87", false}, {"ML-DSA-87", true},
}

// acvpSigGenCase is one vector. Message and Context are set in external/pure
// groups, Mu in external-mu groups; vectorHex fails on an absent field.
type acvpSigGenCase struct {
	TcID      int     `json:"tcId"`
	Seed      *string `json:"seed"`
	PK        *string `json:"pk"`
	Message   *string `json:"message"`
	Context   *string `json:"context"`
	Mu        *string `json:"mu"`
	Signature *string `json:"signature"`
}

type acvpSigGenGroup struct {
	acvpSigGenKind
	Tests []acvpSigGenCase `json:"tests"`
}

// loadACVPSigGenGroups returns the pinned groups by kind, failing on a repeated
// kind, which would otherwise hide a missing one.
func loadACVPSigGenGroups(t *testing.T) map[acvpSigGenKind][]acvpSigGenCase {
	t.Helper()
	raw, err := os.ReadFile(acvpSigGenPath)
	if err != nil {
		t.Fatalf("read ACVP sigGen vectors: %v", err)
	}
	var file struct {
		Groups []acvpSigGenGroup `json:"groups"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatalf("parse ACVP sigGen vectors: %v", err)
	}
	groups := map[acvpSigGenKind][]acvpSigGenCase{}
	for _, g := range file.Groups {
		if _, dup := groups[g.acvpSigGenKind]; dup {
			t.Fatalf("group %+v pinned twice", g.acvpSigGenKind)
		}
		groups[g.acvpSigGenKind] = g.Tests
	}
	return groups
}

// runACVPSigGenMu signs the external mu and requires the vector's exact bytes.
// There is no message to verify against, and crypto/mldsa cannot verify an
// external mu, so byte-identity is the whole check.
func runACVPSigGenMu(t *testing.T, k *Key, tc acvpSigGenCase) {
	t.Helper()
	got, err := k.sk().SignDeterministic(vectorHex(t, "mu", tc.Mu), crypto.MLDSAMu)
	requireSameSignature(t, "external-mu deterministic sign", got, err, vectorHex(t, "signature", tc.Signature))
}

// runACVPSigGenMessage signs the message under the vector's context, requires
// the vector's exact bytes, and verifies them through the public Verify.
func runACVPSigGenMessage(t *testing.T, k *Key, tc acvpSigGenCase) {
	t.Helper()
	msg := vectorHex(t, "message", tc.Message)
	opts := &Options{Context: string(vectorHex(t, "context", tc.Context))}
	got, err := k.sk().SignDeterministic(msg, toBackendOptions(opts))
	requireSameSignature(t, "deterministic sign", got, err, vectorHex(t, "signature", tc.Signature))
	if err := Verify(k.Scheme(), k.PublicKey(), msg, got, opts); err != nil {
		t.Fatalf("Verify of the deterministic signature: %v", err)
	}
}

// runACVPSigGenCase builds the key from the vector's seed, checks the derived
// public key, and signs through the group's interface.
func runACVPSigGenCase(t *testing.T, kind acvpSigGenKind, tc acvpSigGenCase) {
	t.Helper()
	k, err := NewFromSeed(vectorScheme(t, kind.ParameterSet), vectorHex(t, "seed", tc.Seed))
	if err != nil {
		t.Fatalf("NewFromSeed: %v", err)
	}
	if !bytes.Equal(k.PublicKey(), vectorHex(t, "pk", tc.PK)) {
		t.Fatal("public key derived from the seed differs from the pinned vector")
	}
	if kind.ExternalMu {
		runACVPSigGenMu(t, k, tc)
		return
	}
	runACVPSigGenMessage(t, k, tc)
}

// TestACVPSigGen checks key generation and deterministic signing byte-for-byte
// against the pinned NIST vectors for all three active parameter sets.
func TestACVPSigGen(t *testing.T) {
	groups := loadACVPSigGenGroups(t)
	if len(groups) != len(acvpSigGenWantGroups) {
		t.Fatalf("want %d groups, got %d (vectors re-pinned?)", len(acvpSigGenWantGroups), len(groups))
	}
	for _, kind := range acvpSigGenWantGroups {
		tests := groups[kind]
		if len(tests) != acvpSigGenWantPerGroup {
			t.Fatalf("%+v: want %d cases, got %d (vectors re-pinned?)", kind, acvpSigGenWantPerGroup, len(tests))
		}
		for _, tc := range tests {
			name := fmt.Sprintf("%s/mu=%t/tc%d", kind.ParameterSet, kind.ExternalMu, tc.TcID)
			t.Run(name, func(t *testing.T) { runACVPSigGenCase(t, kind, tc) })
		}
	}
}
