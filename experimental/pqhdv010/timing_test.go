//go:build timing

// Package pqhdv010 statistical timing test (N4 pre-audit hardening).
//
// This is a dudect-style leakage-detection harness for the PQHD v0.1.0
// derivation path. It is build-tagged `timing` so it is EXCLUDED from the
// default `go test ./...`, `-race`, and coverage runs (like the e2e and liboqs
// harnesses); run it deliberately with `make test-timing`.
//
// # What it measures
//
// DeriveMLDSA65Seed is timed over two secret inputs — a constant mnemonic A and
// a second mnemonic B (freshly generated per run so it is not cherry-picked) —
// each repeated and interleaved by a random per-call coin. Both are valid 24-word
// mnemonics with the empty passphrase, so neither is rejected by validation; the
// only difference is the secret CONTENT.
//
// The measured region is all of DeriveMLDSA65Seed, which includes mnemonic
// normalization and BIP-39 validation (itself content-dependent: it indexes the
// word list with secret-derived words and branches on their index bits) as well
// as BIP-39 PBKDF2, the hardened BIP-32 scalar walk, BIP-85 HMAC, and SHAKE256.
// The repeated words in A and the differing words in B therefore drive different
// validation access/branch patterns too, so that step is inside the test, not
// excluded from it. A Welch two-sample t-test on percentile-cropped samples then
// asks whether the two secrets derive in distinguishable time. A large |t| would
// indicate content-dependent timing; chainpq's hot path is expected
// input-independent, so |t| stays small.
//
// A fixed-vs-random design is deliberately AVOIDED: repeatedly deriving one
// fixed secret gains a steady branch-predictor/cache advantage that a
// varying-input class cannot match (observed as a ~0.2% systematic edge), which
// confounds the leakage signal. Two repeated fixed secrets receive identical
// microarchitectural treatment, so a residual |t| reflects content dependence,
// not repetition.
//
// # Honest scope
//
//   - The ML-DSA primitive itself is inherited from the standard-library
//     crypto/mldsa backend and is out of scope here.
//   - The two secret-data-dependent reject branches in bip32.go (newMaster /
//     combine, which return early when a derived scalar overflows the group
//     order or is zero) fire only with probability below 1/2^127 for valid
//     seeds, so random inputs never exercise them; they stay covered by code
//     review (docs/ASSURANCE.md), not by this harness.
//   - This is a wall-clock statistical test on a general-purpose machine. It is
//     evidence against a gross data-dependent-timing bug, NOT a claim of
//     resistance to a physical (power, EM, cache-timing) side-channel attacker.
package pqhdv010_test

import (
	"crypto/rand"
	"math"
	"sort"
	"testing"
	"time"

	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/experimental/pqhdv010"
	"github.com/Pantani/chainpq/mnemonic"
)

const (
	// timingMeasurements is the total number of timed derivations, split across
	// the two classes. timingWarmup discards the first calls so cache/JIT warmup
	// does not bias the result.
	timingMeasurements = 40000
	timingWarmup       = 2000
	// timingCrop keeps the fastest fraction of each class's samples; the slow
	// tail is scheduling/preemption noise, not the operation under test.
	timingCrop = 0.90
	// timingLeakThreshold is the |t| above which the test fails. dudect treats
	// |t| > 10 as a clear data-dependent-timing leak; the common path is
	// expected far below that.
	timingLeakThreshold = 10.0
)

// TestTimingDeriveMLDSA65Seed is the N4 leakage-detection harness. See the file
// doc. It reports the observed Welch |t| and fails only on a gross leak.
func TestTimingDeriveMLDSA65Seed(t *testing.T) {
	params := derivation.Params{CoinType: 60, Scheme: derivation.MLDSA65, Account: 1, Index: 7}
	secretB, err := mnemonic.NewMnemonic24()
	if err != nil {
		t.Fatalf("NewMnemonic24: %v", err)
	}
	if secretB == timingSecretA {
		t.Fatal("generated secret B equals fixed secret A")
	}

	aSamples, bSamples := collectTimings(t, params, timingSecretA, secretB)
	t.Logf("collected A=%d B=%d samples (cropped to %.0f%%)",
		len(aSamples), len(bSamples), timingCrop*100)

	a := cropFastest(aSamples, timingCrop)
	b := cropFastest(bSamples, timingCrop)
	tStat := welchT(a, b)
	t.Logf("secret A: mean=%.1fns n=%d", mean(a), len(a))
	t.Logf("secret B: mean=%.1fns n=%d", mean(b), len(b))
	t.Logf("Welch |t| = %.3f (leak threshold %.1f)", math.Abs(tStat), timingLeakThreshold)

	if math.Abs(tStat) > timingLeakThreshold {
		t.Fatalf("Welch |t| = %.3f exceeds %.1f: derivation time appears to depend on secret content",
			math.Abs(tStat), timingLeakThreshold)
	}
}

// timingSecretA is a fixed valid 24-word BIP-39 mnemonic (public, not secret)
// used for the first timing class. Secret B is generated per run.
const timingSecretA = "abandon abandon abandon abandon abandon abandon abandon abandon " +
	"abandon abandon abandon abandon abandon abandon abandon abandon " +
	"abandon abandon abandon abandon abandon abandon abandon art"

// collectTimings interleaves the two secrets (class chosen by a fresh random
// bit per iteration, outside the timed region) and returns the per-class
// nanosecond samples, discarding the warmup prefix. Both secrets are fixed and
// repeated, so neither gains a microarchitectural advantage over the other.
func collectTimings(t *testing.T, params derivation.Params, secretA, secretB string) (aNs, bNs []float64) {
	t.Helper()
	aNs = make([]float64, 0, timingMeasurements/2)
	bNs = make([]float64, 0, timingMeasurements/2)
	for i := 0; i < timingMeasurements+timingWarmup; i++ {
		useA := coinFlip(t)
		phrase := secretA
		if !useA {
			phrase = secretB
		}
		start := time.Now()
		if _, err := pqhdv010.DeriveMLDSA65Seed(phrase, "", params); err != nil {
			t.Fatalf("DeriveMLDSA65Seed: %v", err)
		}
		d := float64(time.Since(start).Nanoseconds())
		if i < timingWarmup {
			continue
		}
		if useA {
			aNs = append(aNs, d)
		} else {
			bNs = append(bNs, d)
		}
	}
	return aNs, bNs
}

// coinFlip returns a uniformly random bit from crypto/rand (chosen outside the
// timed region, so it does not perturb the measurement).
func coinFlip(t *testing.T) bool {
	t.Helper()
	var b [1]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatalf("rand: %v", err)
	}
	return b[0]&1 == 0
}

// cropFastest returns the fastest keep fraction of xs (sorted ascending, slow
// tail dropped) so preemption spikes do not dominate the statistic.
func cropFastest(xs []float64, keep float64) []float64 {
	sorted := append([]float64(nil), xs...)
	sort.Float64s(sorted)
	n := int(float64(len(sorted)) * keep)
	if n < 2 {
		n = len(sorted)
	}
	return sorted[:n]
}

// mean returns the arithmetic mean of xs.
func mean(xs []float64) float64 {
	var sum float64
	for _, x := range xs {
		sum += x
	}
	return sum / float64(len(xs))
}

// variance returns the sample variance of xs about m.
func variance(xs []float64, m float64) float64 {
	var sum float64
	for _, x := range xs {
		d := x - m
		sum += d * d
	}
	return sum / float64(len(xs)-1)
}

// welchT returns Welch's two-sample t-statistic for a and b.
func welchT(a, b []float64) float64 {
	ma, mb := mean(a), mean(b)
	va, vb := variance(a, ma), variance(b, mb)
	return (ma - mb) / math.Sqrt(va/float64(len(a))+vb/float64(len(b)))
}
