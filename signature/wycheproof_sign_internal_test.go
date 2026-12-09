package signature

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/derivation"
)

// wycheproofSignPath is the pinned subset of the C2SP Wycheproof seed-keyed
// ML-DSA signing vectors, relative to this package directory. Each test group
// gives a 32-byte seed and the expected public key; each case gives a message
// (or a pre-hashed mu), an optional context, and the expected FIPS 204
// deterministic signature (rnd = 0^32).
//
// This is the signing-side counterpart of the NIST ACVP sigVer oracle in
// acvp_sigver_test.go: it checks key generation and signing byte-for-byte
// against an authority independent of chainpq and of the Go standard library's
// own test suite. chainpq's public API signs hedged only, so this file is an
// internal test that reaches the backend's SignDeterministic through Key.sk;
// no deterministic signing is exported.
//
// Provenance (repo, commit, per-file SHA-256 of the complete upstream file,
// license) and the exact exclusions are recorded in the file's _source block
// and per-file excluded*TcIds lists; see docs/COMPATIBILITY.md.
const wycheproofSignPath = "testdata/wycheproof/ml-dsa-sign-seed.json"

// Wycheproof flags the runner branches on.
const (
	wycheproofFlagInternal   = "Internal"
	wycheproofFlagBadSeedLen = "IncorrectPrivateKeyLength"
	wycheproofFlagBadContext = "InvalidContext"
	wycheproofResultValid    = "valid"
	wycheproofResultInvalid  = "invalid"
)

// Expected shape of the pinned subset, keyed by the upstream algorithm label. A
// changed count means the vectors were re-pinned and the suite must be
// re-reviewed (mirrors the ACVP and PQHD oracle guards).
var wycheproofWantCases = map[string]wycheproofCounts{
	"ML-DSA-44": {message: 26, externalMu: 8, invalid: 4},
	"ML-DSA-65": {message: 33, externalMu: 17, invalid: 4},
	"ML-DSA-87": {message: 32, externalMu: 17, invalid: 4},
}

// wycheproofCounts tallies the cases run for one parameter set: valid cases
// signed from a message, valid cases signed from a pre-hashed mu only, and
// cases the vector marks invalid.
type wycheproofCounts struct {
	message, externalMu, invalid int
}

type wycheproofCase struct {
	TcID    int      `json:"tcId"`
	Comment string   `json:"comment"`
	Flags   []string `json:"flags"`
	Msg     *string  `json:"msg"`
	Mu      *string  `json:"mu"`
	Ctx     *string  `json:"ctx"`
	Sig     string   `json:"sig"`
	Result  string   `json:"result"`
}

type wycheproofGroup struct {
	PrivateSeed string           `json:"privateSeed"`
	PublicKey   *string          `json:"publicKey"`
	Tests       []wycheproofCase `json:"tests"`
}

type wycheproofFile struct {
	Algorithm           string            `json:"algorithm"`
	PinnedNumberOfTests int               `json:"pinnedNumberOfTests"`
	TestGroups          []wycheproofGroup `json:"testGroups"`
}

type wycheproofVectors struct {
	Files []wycheproofFile `json:"files"`
}

func loadWycheproofVectors(t *testing.T) wycheproofVectors {
	t.Helper()
	raw, err := os.ReadFile(wycheproofSignPath)
	if err != nil {
		t.Fatalf("read Wycheproof vectors: %v", err)
	}
	var v wycheproofVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("parse Wycheproof vectors: %v", err)
	}
	return v
}

// wycheproofScheme maps an upstream algorithm label to the chainpq Scheme. An
// unknown label fails the test rather than silently skipping vectors.
func wycheproofScheme(t *testing.T, algorithm string) derivation.Scheme {
	t.Helper()
	switch algorithm {
	case "ML-DSA-44":
		return derivation.MLDSA44
	case "ML-DSA-65":
		return derivation.MLDSA65
	case "ML-DSA-87":
		return derivation.MLDSA87
	default:
		t.Fatalf("unknown Wycheproof algorithm %q", algorithm)
		return 0
	}
}

func wycheproofHex(t *testing.T, label string, s *string) []byte {
	t.Helper()
	if s == nil {
		t.Fatalf("vector has no %s field", label)
	}
	b, err := hex.DecodeString(*s)
	if err != nil {
		t.Fatalf("decode %s hex: %v", label, err)
	}
	return b
}

// wycheproofOptions builds the public Options for a case: nil when the vector
// has no ctx field (the default context), otherwise the given context, which
// may be empty.
func wycheproofOptions(t *testing.T, tc wycheproofCase) *Options {
	t.Helper()
	if tc.Ctx == nil {
		return nil
	}
	return &Options{Context: string(wycheproofHex(t, "ctx", tc.Ctx))}
}

// requireSameSignature asserts got is byte-identical to the vector's signature.
func requireSameSignature(t *testing.T, how string, got []byte, err error, want []byte) {
	t.Helper()
	if err != nil {
		t.Fatalf("%s: %v", how, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s: signature differs from the pinned vector", how)
	}
}

// runWycheproofMuOnly covers a case that gives only the pre-hashed message
// representative mu (FIPS 204 Sign_internal / RFC 9881 external-mu). The
// backend signs it through crypto.MLDSAMu and the bytes must match. There is no
// message to hand signature.Verify, and crypto/mldsa cannot verify against an
// external mu, so byte-identity with the vector is the whole check here.
func runWycheproofMuOnly(t *testing.T, k *Key, tc wycheproofCase) {
	t.Helper()
	mu := wycheproofHex(t, "mu", tc.Mu)
	want := wycheproofHex(t, "sig", &tc.Sig)
	got, err := k.sk().SignDeterministic(mu, crypto.MLDSAMu)
	requireSameSignature(t, "external-mu deterministic sign", got, err, want)
}

// runWycheproofMessage covers a valid message case: the deterministic signature
// must be byte-identical to the vector (through the message path, and through
// the external-mu path when the vector also gives mu), and it must verify
// through the public signature.Verify under the derived public key. It also
// pins the property chainpq's public API relies on: Key.Sign is hedged, so its
// output differs from the deterministic vector yet verifies all the same.
func runWycheproofMessage(t *testing.T, k *Key, tc wycheproofCase) {
	t.Helper()
	msg := wycheproofHex(t, "msg", tc.Msg)
	want := wycheproofHex(t, "sig", &tc.Sig)
	opts := wycheproofOptions(t, tc)

	got, err := k.sk().SignDeterministic(msg, toBackendOptions(opts))
	requireSameSignature(t, "deterministic sign", got, err, want)
	if err := Verify(k.Scheme(), k.PublicKey(), msg, got, opts); err != nil {
		t.Fatalf("Verify of the deterministic signature: %v", err)
	}
	if tc.Mu != nil {
		viaMu, err := k.sk().SignDeterministic(wycheproofHex(t, "mu", tc.Mu), crypto.MLDSAMu)
		requireSameSignature(t, "external-mu deterministic sign", viaMu, err, want)
	}

	hedged, err := k.Sign(msg, opts)
	if err != nil {
		t.Fatalf("hedged Sign: %v", err)
	}
	if bytes.Equal(hedged, want) {
		t.Fatal("hedged Sign reproduced the deterministic vector")
	}
	if err := Verify(k.Scheme(), k.PublicKey(), msg, hedged, opts); err != nil {
		t.Fatalf("Verify of the hedged signature: %v", err)
	}
}

// runWycheproofBadContext covers the invalid case with a 256-byte context: both
// the backend's deterministic path and chainpq's public hedged Sign must reject
// it, and the vector carries no signature.
func runWycheproofBadContext(t *testing.T, k *Key, tc wycheproofCase) {
	t.Helper()
	msg := wycheproofHex(t, "msg", tc.Msg)
	opts := wycheproofOptions(t, tc)
	if tc.Sig != "" || opts == nil || len(opts.Context) <= 255 {
		t.Fatalf("not an over-long-context case: %s", tc.Comment)
	}
	if _, err := k.sk().SignDeterministic(msg, toBackendOptions(opts)); err == nil {
		t.Fatal("deterministic sign accepted an over-long context")
	}
	if _, err := k.Sign(msg, opts); err == nil {
		t.Fatal("hedged Sign accepted an over-long context")
	}
}

// runWycheproofCase dispatches one case of a group whose seed is well formed.
// An invalid case that is not the over-long-context one fails rather than
// being skipped.
func runWycheproofCase(t *testing.T, k *Key, tc wycheproofCase) {
	t.Helper()
	switch {
	case tc.Result == wycheproofResultInvalid && slices.Contains(tc.Flags, wycheproofFlagBadContext):
		runWycheproofBadContext(t, k, tc)
	case tc.Result != wycheproofResultValid:
		t.Fatalf("unhandled result %q with flags %v", tc.Result, tc.Flags)
	case tc.Msg == nil:
		if !slices.Contains(tc.Flags, wycheproofFlagInternal) {
			t.Fatalf("mu-only case without the %s flag", wycheproofFlagInternal)
		}
		runWycheproofMuOnly(t, k, tc)
	default:
		runWycheproofMessage(t, k, tc)
	}
}

// tally records tc in counts by the same classification runWycheproofCase uses.
func (c *wycheproofCounts) tally(tc wycheproofCase) {
	switch {
	case tc.Result != wycheproofResultValid:
		c.invalid++
	case tc.Msg == nil:
		c.externalMu++
	default:
		c.message++
	}
}

// runWycheproofBadSeedGroup covers a group whose seed has the wrong length:
// NewFromSeed must reject it with ErrInvalidSeedLength, and every case in the
// group must be the matching invalid case with no public key or signature.
func runWycheproofBadSeedGroup(t *testing.T, scheme derivation.Scheme, g wycheproofGroup, seed []byte) {
	t.Helper()
	if _, err := NewFromSeed(scheme, seed); !errors.Is(err, chainpq.ErrInvalidSeedLength) {
		t.Fatalf("%d-byte seed: want ErrInvalidSeedLength, got %v", len(seed), err)
	}
	if g.PublicKey != nil {
		t.Fatal("bad-seed group carries a public key")
	}
	for _, tc := range g.Tests {
		if !tc.isBadSeedCase() {
			t.Fatalf("tc%d: %d-byte seed in a case that is not %s", tc.TcID, len(seed), wycheproofFlagBadSeedLen)
		}
	}
}

// isBadSeedCase reports whether tc is an invalid wrong-seed-length case, which
// carries no signature.
func (tc wycheproofCase) isBadSeedCase() bool {
	return tc.Result == wycheproofResultInvalid && tc.Sig == "" &&
		slices.Contains(tc.Flags, wycheproofFlagBadSeedLen)
}

// runWycheproofGroup builds the group's key from its seed through NewFromSeed,
// checks the derived public key against the vector, and runs every case.
func runWycheproofGroup(t *testing.T, algorithm string, scheme derivation.Scheme, g wycheproofGroup) {
	t.Helper()
	seed := wycheproofHex(t, "privateSeed", &g.PrivateSeed)
	if len(seed) != xiLen {
		runWycheproofBadSeedGroup(t, scheme, g, seed)
		return
	}
	k, err := NewFromSeed(scheme, seed)
	if err != nil {
		t.Fatalf("NewFromSeed: %v", err)
	}
	if !bytes.Equal(k.PublicKey(), wycheproofHex(t, "publicKey", g.PublicKey)) {
		t.Fatal("public key derived from the seed differs from the pinned vector")
	}
	for _, tc := range g.Tests {
		name := fmt.Sprintf("%s/tc%d", algorithm, tc.TcID)
		t.Run(name, func(t *testing.T) { runWycheproofCase(t, k, tc) })
	}
}

// runWycheproofFile runs every group of one parameter set and guards its case
// counts against the expected shape and the file's own declared total.
func runWycheproofFile(t *testing.T, f wycheproofFile) {
	t.Helper()
	scheme := wycheproofScheme(t, f.Algorithm)
	var got wycheproofCounts
	for _, g := range f.TestGroups {
		runWycheproofGroup(t, f.Algorithm, scheme, g)
		for _, tc := range g.Tests {
			got.tally(tc)
		}
	}
	if want := wycheproofWantCases[f.Algorithm]; got != want {
		t.Fatalf("%s: want %+v cases, got %+v (vectors re-pinned?)", f.Algorithm, want, got)
	}
	if total := got.message + got.externalMu + got.invalid; total != f.PinnedNumberOfTests {
		t.Fatalf("%s: file declares %d pinned cases, ran %d", f.Algorithm, f.PinnedNumberOfTests, total)
	}
}

// TestWycheproofSignSeed runs the pinned Wycheproof seed-keyed signing vectors
// for all three active parameter sets and guards the shape of the pin. A
// repeated algorithm label would leave a parameter set unrun, so each must
// appear exactly once.
func TestWycheproofSignSeed(t *testing.T) {
	v := loadWycheproofVectors(t)
	if len(v.Files) != len(wycheproofWantCases) {
		t.Fatalf("want %d parameter sets, got %d (vectors re-pinned?)", len(wycheproofWantCases), len(v.Files))
	}
	seen := map[string]bool{}
	for _, f := range v.Files {
		if seen[f.Algorithm] {
			t.Fatalf("algorithm %s pinned twice", f.Algorithm)
		}
		seen[f.Algorithm] = true
		runWycheproofFile(t, f)
	}
}
