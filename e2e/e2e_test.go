//go:build e2e

// Package e2e holds chainpq's end-to-end tests: the slowest layer, gated behind
// the `e2e` build tag so it never affects the default unit/coverage gate. Run it
// with `go test -tags=e2e ./e2e/`.
//
// Two kinds of check live here:
//
//   - Example execution: each runnable example under examples/ is run with
//     `go run`, its exit status and stdout/stderr asserted, and its output scanned
//     for secret leakage. The sign-message example is deterministic, so its output
//     is pinned exactly; create-wallet is non-deterministic, so only its structure
//     and the absence of secrets are checked.
//   - Full wallet lifecycle: Restore/Create → PublicKey → Sign → Verify, driven by
//     the pinned PQHD v0.1.0 scheme-201 vectors, asserting restoration determinism,
//     byte-for-byte public-key parity, negative cases, and Destroy semantics.
package e2e

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/signature"
	"github.com/Pantani/chainpq/wallet"
)

// mldsa65PublicKeySize and mldsa65SignatureSize are the FIPS-encoded ML-DSA-65
// sizes the examples report; the E2E layer pins them so a size regression in the
// backend surfaces here, not only in the unit tests.
const (
	mldsa65PublicKeySize = 1952
	mldsa65SignatureSize = 3309
)

// hexRun matches any run of 64 or more hex characters. A BIP-39 seed is 128 hex
// characters and a 32-byte xi is 64; the examples only ever print a 32-char
// public-key preview and a 32-char fingerprint, so a match of this length in
// example output is a secret leak, never a legitimate value.
var hexRun = regexp.MustCompile(`[0-9a-fA-F]{64,}`)

// moduleRoot walks up from the test's working directory to the directory that
// holds go.mod, so `go run ./examples/...` and testdata loads resolve from the
// module root regardless of where the test binary runs.
func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, statErr := os.Stat(filepath.Join(dir, "go.mod")); statErr == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("go.mod not found above working directory")
		}
		dir = parent
	}
}

// runExample runs `go run <pkg>` from the module root and returns its captured
// stdout, stderr, and exit code. go run inherits this module, so no network or
// extra setup is needed.
func runExample(t *testing.T, root, pkg string) (stdout, stderr string, exitCode int) {
	t.Helper()
	cmd := exec.Command("go", "run", pkg)
	cmd.Dir = root
	var outBuf, errBuf strings.Builder
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("run %s: %v\nstderr:\n%s", pkg, err, errBuf.String())
		}
		exitCode = exitErr.ExitCode()
	}
	return outBuf.String(), errBuf.String(), exitCode
}

// assertNoSecrets fails if output contains any of the given secret substrings
// (case-insensitively) or any hex run long enough to be a seed, xi, or private
// key. Empty secrets are skipped. It is the reusable secret-scan assertion: the
// caller supplies the concrete secrets (mnemonic words, seed hex, xi hex) it
// knows must never appear.
func assertNoSecrets(t *testing.T, label, output string, secrets ...string) {
	t.Helper()
	low := strings.ToLower(output)
	for _, s := range secrets {
		if s == "" {
			continue
		}
		if strings.Contains(low, strings.ToLower(s)) {
			t.Errorf("%s: output leaked secret substring %q", label, s)
		}
	}
	if m := hexRun.FindString(output); m != "" {
		t.Errorf("%s: output contains a %d-char hex run (possible seed/xi/key leak): %q",
			label, len(m), m)
	}
}

// vectorCase is one pinned PQHD v0.1.0 scheme-201 test vector. Only the fields
// the E2E layer consumes are decoded; xi and public_key_sha256 are the oracles.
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

// vectorFile is the top-level shape of testdata/pqhd-v0.1.0/201.json.
type vectorFile struct {
	Scheme uint32       `json:"scheme"`
	Cases  []vectorCase `json:"cases"`
}

// loadVectors reads and decodes the pinned scheme-201 vectors from the module's
// testdata, failing the test (never skipping) if they are missing.
func loadVectors(t *testing.T, root string) []vectorCase {
	t.Helper()
	path := filepath.Join(root, "testdata", "pqhd-v0.1.0", "201.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read vectors %s: %v", path, err)
	}
	var vf vectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("decode vectors %s: %v", path, err)
	}
	if len(vf.Cases) == 0 {
		t.Fatalf("no vector cases in %s", path)
	}
	return vf.Cases
}

// paramsFor builds the derivation scope for a vector case under ML-DSA-65.
func paramsFor(c vectorCase) derivation.Params {
	return derivation.Params{
		CoinType: c.CoinType,
		Scheme:   derivation.MLDSA65,
		Account:  c.Account,
		Index:    c.Index,
	}
}

// TestExampleSignMessage runs the deterministic sign-message example and asserts
// its exit status, pinned output, and that it leaks no secret. The mnemonic word
// "abandon" and the BIP-39 seed for that vector must never appear in output.
func TestExampleSignMessage(t *testing.T) {
	root := moduleRoot(t)
	stdout, stderr, exit := runExample(t, root, "./examples/sign-message")
	if exit != 0 {
		t.Fatalf("sign-message exit=%d want 0\nstdout:\n%s\nstderr:\n%s", exit, stdout, stderr)
	}

	wantContains := []string{
		"<public test vector — DO NOT USE>",
		"verify:                 true",
		"public key length:      1952 bytes",
		"signature length:       3309 bytes",
	}
	for _, want := range wantContains {
		if !strings.Contains(stdout, want) {
			t.Errorf("sign-message stdout missing %q\ngot:\n%s", want, stdout)
		}
	}

	// The sign-message example restores from the all-zero BIP-39 vector
	// ("abandon ... art", passphrase ""). Its seed is the known public vector
	// value; neither the word nor the seed may leak into the printed output.
	const (
		vectorWord = "abandon"
		vectorSeed = "408b285c123836004f4b8842c89324c1f01382450c0d439af345ba7fc49acf70" +
			"5489c6fc77dbd4e3dc1dd8cc6bc9f043db8ada1e243c4a0eafb290d399480840"
	)
	assertNoSecrets(t, "sign-message stdout", stdout, vectorWord, vectorSeed)
	assertNoSecrets(t, "sign-message stderr", stderr, vectorWord, vectorSeed)
}

// TestExampleCreateWallet runs the non-deterministic create-wallet example and
// asserts its exit status, banner, the fixed public-key length line, and the
// absence of any secret. The fingerprint and preview vary per run and are not
// pinned.
func TestExampleCreateWallet(t *testing.T) {
	root := moduleRoot(t)
	stdout, stderr, exit := runExample(t, root, "./examples/create-wallet")
	if exit != 0 {
		t.Fatalf("create-wallet exit=%d want 0\nstdout:\n%s\nstderr:\n%s", exit, stdout, stderr)
	}

	wantContains := []string{
		"chainpq create-wallet example — EXPERIMENTAL (PQHD v0.1.0 draft)",
		"DO NOT USE FOR REAL FUNDS. The ML-DSA primitive comes from the Go",
		"chainpq's own derivation/wallet is NOT FIPS-validated and unaudited.",
		"public key length:      1952 bytes",
	}
	for _, want := range wantContains {
		if !strings.Contains(stdout, want) {
			t.Errorf("create-wallet stdout missing %q\ngot:\n%s", want, stdout)
		}
	}

	// The mnemonic here is fresh random and never printed, so there is no fixed
	// secret substring to match; the structural hex-run scan guards against a
	// seed or private-key dump. "abandon" must not appear (the example neither
	// uses nor prints that vector).
	assertNoSecrets(t, "create-wallet stdout", stdout, "abandon")
	assertNoSecrets(t, "create-wallet stderr", stderr, "abandon")
}

// TestWalletLifecycleVectors drives the full restore→verify path over every
// pinned scheme-201 vector: Restore, assert the public key hashes to the pinned
// public_key_sha256 (byte-for-byte oracle), Sign a demo message, and verify it.
// A second Restore with the same inputs must reproduce the same public key and
// fingerprint (the plan's "restored wallet reproduces the same public key").
func TestWalletLifecycleVectors(t *testing.T) {
	root := moduleRoot(t)
	cases := loadVectors(t, root)
	demo := []byte("chainpq e2e lifecycle message")

	for i, c := range cases {
		c := c
		t.Run(c.Path, func(t *testing.T) {
			t.Parallel()

			w, err := wallet.Restore(c.Mnemonic, c.Passphrase, paramsFor(c))
			if err != nil {
				t.Fatalf("case %d restore: %v", i, err)
			}
			defer w.Destroy()

			pub := w.PublicKey()
			if len(pub) != mldsa65PublicKeySize {
				t.Fatalf("case %d public key len=%d want %d", i, len(pub), mldsa65PublicKeySize)
			}
			gotSum := sha256.Sum256(pub)
			if got := hex.EncodeToString(gotSum[:]); got != c.PublicKeySHA256 {
				t.Fatalf("case %d public_key_sha256 mismatch:\n got %s\nwant %s", i, got, c.PublicKeySHA256)
			}

			sig, err := w.Sign(demo, nil)
			if err != nil {
				t.Fatalf("case %d sign: %v", i, err)
			}
			if len(sig) != mldsa65SignatureSize {
				t.Fatalf("case %d signature len=%d want %d", i, len(sig), mldsa65SignatureSize)
			}
			if err := signature.Verify(derivation.MLDSA65, pub, demo, sig, nil); err != nil {
				t.Fatalf("case %d verify own signature: %v", i, err)
			}

			// Restore again with identical inputs: same public key, same fingerprint.
			w2, err := wallet.Restore(c.Mnemonic, c.Passphrase, paramsFor(c))
			if err != nil {
				t.Fatalf("case %d second restore: %v", i, err)
			}
			defer w2.Destroy()
			if got, want := hex.EncodeToString(w2.PublicKey()), hex.EncodeToString(pub); got != want {
				t.Fatalf("case %d restore not deterministic: pubkey diverged", i)
			}
			if w2.Fingerprint() != w.Fingerprint() {
				t.Fatalf("case %d restore not deterministic: fingerprint %s != %s",
					i, w2.Fingerprint(), w.Fingerprint())
			}
		})
	}
}

// TestWalletLifecycleNegative covers the mandatory negative/property cases on the
// lifecycle: different params yield a different public key, a mutated message or
// signature fails verification, and a wrong public key fails verification.
func TestWalletLifecycleNegative(t *testing.T) {
	root := moduleRoot(t)
	base := loadVectors(t, root)[0]
	demo := []byte("chainpq e2e negative message")

	w, err := wallet.Restore(base.Mnemonic, base.Passphrase, paramsFor(base))
	if err != nil {
		t.Fatalf("restore base: %v", err)
	}
	defer w.Destroy()
	pub := w.PublicKey()
	sig, err := w.Sign(demo, nil)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	// Different derivation scope → different public key.
	alt := paramsFor(base)
	alt.Index = base.Index + 1
	wAlt, err := wallet.Restore(base.Mnemonic, base.Passphrase, alt)
	if err != nil {
		t.Fatalf("restore alt: %v", err)
	}
	defer wAlt.Destroy()
	if hex.EncodeToString(wAlt.PublicKey()) == hex.EncodeToString(pub) {
		t.Fatalf("different index produced identical public key")
	}

	// A valid signature must still verify (sanity for the negatives below).
	if err := signature.Verify(derivation.MLDSA65, pub, demo, sig, nil); err != nil {
		t.Fatalf("baseline verify failed: %v", err)
	}

	t.Run("mutated-message", func(t *testing.T) {
		bad := append([]byte(nil), demo...)
		bad[0] ^= 0xff
		if err := signature.Verify(derivation.MLDSA65, pub, bad, sig, nil); !errors.Is(err, chainpq.ErrVerification) {
			t.Fatalf("mutated message: got %v want ErrVerification", err)
		}
	})
	t.Run("mutated-signature", func(t *testing.T) {
		bad := append([]byte(nil), sig...)
		bad[0] ^= 0xff
		if err := signature.Verify(derivation.MLDSA65, pub, demo, bad, nil); !errors.Is(err, chainpq.ErrVerification) {
			t.Fatalf("mutated signature: got %v want ErrVerification", err)
		}
	})
	t.Run("wrong-public-key", func(t *testing.T) {
		if err := signature.Verify(derivation.MLDSA65, wAlt.PublicKey(), demo, sig, nil); !errors.Is(err, chainpq.ErrVerification) {
			t.Fatalf("wrong public key: got %v want ErrVerification", err)
		}
	})
}

// TestWalletCreateRoundTrip exercises the Create path end to end: generate a
// fresh wallet, sign and verify a message, then Destroy and confirm signing
// afterwards fails with ErrWalletDestroyed and the public key is gone.
func TestWalletCreateRoundTrip(t *testing.T) {
	params := derivation.Params{CoinType: 1, Scheme: derivation.MLDSA65, Account: 0, Index: 0}
	w, err := wallet.Create("", params)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	demo := []byte("chainpq e2e create round-trip")

	sig, err := w.Sign(demo, nil)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	pub := w.PublicKey()
	if len(pub) != mldsa65PublicKeySize {
		t.Fatalf("public key len=%d want %d", len(pub), mldsa65PublicKeySize)
	}
	if err := signature.Verify(derivation.MLDSA65, pub, demo, sig, nil); err != nil {
		t.Fatalf("verify: %v", err)
	}

	w.Destroy()
	if _, err := w.Sign(demo, nil); !errors.Is(err, chainpq.ErrWalletDestroyed) {
		t.Fatalf("sign after destroy: got %v want ErrWalletDestroyed", err)
	}
	if w.PublicKey() != nil {
		t.Fatalf("public key available after destroy")
	}
	if w.Fingerprint() != "" {
		t.Fatalf("fingerprint available after destroy")
	}
	// Destroy must be idempotent.
	w.Destroy()
}
