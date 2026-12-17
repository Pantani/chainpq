package solana_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/adapters/solana"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/signature"
)

// vectorFile is the pinned PQHD v0.1.0 ML-DSA-65 vector set. Its inputs.xi values
// are the 32-byte seeds used to build signing keys. The xi are secret material:
// no test in this file logs or prints them (see TestSecretHygiene).
const vectorFile = "../../testdata/pqhd-v0.1.0/201.json"

// vectors mirrors the fields of 201.json this suite consumes. Only inputs.xi is
// read; the derivation intermediates are covered by the pqhdv010 package tests.
type vectors struct {
	Cases []struct {
		Inputs struct {
			Xi string `json:"xi"`
		} `json:"inputs"`
	} `json:"cases"`
}

// loadXis decodes every inputs.xi from the pinned vector file into 32-byte seeds.
func loadXis(t *testing.T) [][]byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Clean(vectorFile))
	if err != nil {
		t.Fatalf("read vector file: %v", err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("decode vector file: %v", err)
	}
	if len(v.Cases) == 0 {
		t.Fatal("vector file has no cases")
	}
	xis := make([][]byte, 0, len(v.Cases))
	for i, c := range v.Cases {
		xi, err := hex.DecodeString(c.Inputs.Xi)
		if err != nil {
			t.Fatalf("case %d: decode xi: %v", i, err)
		}
		if len(xi) != 32 {
			t.Fatalf("case %d: xi is %d bytes, want 32", i, len(xi))
		}
		xis = append(xis, xi)
	}
	return xis
}

// keyFromXi builds a signing key from a 32-byte xi seed. The seed is never logged.
func keyFromXi(t *testing.T, xi []byte) *signature.Key {
	t.Helper()
	key, err := signature.NewFromSeed(derivation.MLDSA65, xi)
	if err != nil {
		t.Fatalf("NewFromSeed: %v", err)
	}
	return key
}

// baseOp returns a fixed, non-zero Operation used across tests. Its byte values
// are the ones the golden digest below was computed from: GenesisHash = 0x01..0x20,
// Program = 0x11×32, Signer = 0x22×32, Nonce = 7, MessageHash = 0xcafebabe||0…0.
func baseOp() solana.Operation {
	var op solana.Operation
	for i := range op.GenesisHash {
		op.GenesisHash[i] = byte(i + 1)
	}
	for i := range op.Program {
		op.Program[i] = 0x11
	}
	for i := range op.Signer {
		op.Signer[i] = 0x22
	}
	op.Nonce = 7
	op.MessageHash = [32]byte{0xca, 0xfe, 0xba, 0xbe}
	return op
}

// goldenBaseDigest is the prototype digest of baseOp, computed outside this
// package from the documented type strings alone:
//
//	domainTypeHash = sha256("ChainpqSolanaDomain(bytes32 genesisHash,bytes32 program)")
//	opTypeHash     = sha256("Operation(bytes32 signer,uint64 nonce,bytes32 messageHash)")
//	domainSep      = sha256(domainTypeHash || genesisHash || program)
//	structHash     = sha256(opTypeHash || signer || nonce_le64 || messageHash)
//	digest         = sha256(0x70 0x71 || domainSep || structHash)
//
// nonce is encoded as 8 little-endian bytes (Borsh u64). It is a fixed constant,
// so it does not depend on the implementation under test.
const goldenBaseDigest = "9d03dfa993f7b50073cd1396e4f8bcafdacacfb58d3ee39a42c9d7b7a2a92358"

// TestDigestGoldenVector pins Digest(baseOp) to the independently computed value.
func TestDigestGoldenVector(t *testing.T) {
	t.Parallel()
	got := hex.EncodeToString(solana.Digest(baseOp()))
	if got != goldenBaseDigest {
		t.Fatalf("Digest(baseOp) = %s, want %s", got, goldenBaseDigest)
	}
}

// --- 1. Digest determinism -------------------------------------------------

func TestDigestDeterministic(t *testing.T) {
	t.Parallel()
	op := baseOp()
	first := solana.Digest(op)
	if len(first) != 32 {
		t.Fatalf("Digest length = %d, want 32", len(first))
	}
	for i := 0; i < 8; i++ {
		got := solana.Digest(op)
		if !bytes.Equal(first, got) {
			t.Fatalf("Digest call %d differs: %x vs %x", i, first, got)
		}
		if len(got) != 32 {
			t.Fatalf("Digest call %d length = %d, want 32", i, len(got))
		}
	}
}

// --- 2. Domain separation (each of the 5 fields) ---------------------------

func TestDigestDomainSeparation(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		mutate func(op *solana.Operation)
	}{
		{"GenesisHash", func(op *solana.Operation) { op.GenesisHash[0] ^= 0x01 }},
		{"Program", func(op *solana.Operation) { op.Program[31] ^= 0x01 }},
		{"Signer", func(op *solana.Operation) { op.Signer[0] ^= 0x01 }},
		{"Nonce", func(op *solana.Operation) { op.Nonce = 8 }},
		{"MessageHash", func(op *solana.Operation) { op.MessageHash[0] ^= 0x01 }},
	}
	base := solana.Digest(baseOp())
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			op := baseOp()
			tc.mutate(&op)
			got := solana.Digest(op)
			if len(got) != 32 {
				t.Fatalf("mutated digest length = %d, want 32", len(got))
			}
			if bytes.Equal(base, got) {
				t.Fatalf("mutating %s did not change the digest (%x)", tc.name, got)
			}
		})
	}
}

// --- 3. Sign / verify round-trip (multiple xi) -----------------------------

func TestSignVerifyRoundTrip(t *testing.T) {
	t.Parallel()
	xis := loadXis(t)
	op := baseOp()
	for i, xi := range xis {
		xi := xi
		i := i
		t.Run("xi-"+itoa(i), func(t *testing.T) {
			t.Parallel()
			key := keyFromXi(t, xi)
			sig, digest, err := solana.SignOperation(key, op)
			if err != nil {
				t.Fatalf("SignOperation: %v", err)
			}
			if len(sig) != solana.SignatureSize {
				t.Fatalf("signature length = %d, want %d", len(sig), solana.SignatureSize)
			}
			if want := solana.Digest(op); !bytes.Equal(digest, want) {
				t.Fatalf("returned digest %x != Digest(op) %x", digest, want)
			}
			pub := key.PublicKey()
			if len(pub) != solana.PubKeySize {
				t.Fatalf("public key length = %d, want %d", len(pub), solana.PubKeySize)
			}
			if err := solana.VerifyOperation(pub, op, sig); err != nil {
				t.Fatalf("VerifyOperation: %v", err)
			}
		})
	}
}

// --- 4. Randomized signing control -----------------------------------------

func TestSignRandomizedButVerifies(t *testing.T) {
	t.Parallel()
	xis := loadXis(t)
	key := keyFromXi(t, xis[0])
	op := baseOp()

	sig1, _, err := solana.SignOperation(key, op)
	if err != nil {
		t.Fatalf("SignOperation #1: %v", err)
	}
	sig2, _, err := solana.SignOperation(key, op)
	if err != nil {
		t.Fatalf("SignOperation #2: %v", err)
	}

	// ML-DSA signing is randomized: two signatures over the same key+op must
	// differ in their bytes.
	if bytes.Equal(sig1, sig2) {
		t.Fatal("two signatures over the same key+op are byte-identical; signing is not randomized")
	}
	// Both must nonetheless verify.
	pub := key.PublicKey()
	if err := solana.VerifyOperation(pub, op, sig1); err != nil {
		t.Fatalf("VerifyOperation(sig1): %v", err)
	}
	if err := solana.VerifyOperation(pub, op, sig2); err != nil {
		t.Fatalf("VerifyOperation(sig2): %v", err)
	}
}

// --- 5a. Tamper negatives: verifying against a mutated op --------------------

func TestVerifyMutatedOperation(t *testing.T) {
	t.Parallel()
	xis := loadXis(t)
	key := keyFromXi(t, xis[0])
	pub := key.PublicKey()
	op := baseOp()
	sig, _, err := solana.SignOperation(key, op)
	if err != nil {
		t.Fatalf("SignOperation: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(op *solana.Operation)
	}{
		{"GenesisHash", func(op *solana.Operation) { op.GenesisHash[0] ^= 0x01 }},
		{"Program", func(op *solana.Operation) { op.Program[31] ^= 0x01 }},
		{"Signer", func(op *solana.Operation) { op.Signer[0] ^= 0x01 }},
		{"Nonce", func(op *solana.Operation) { op.Nonce = 8 }},
		{"MessageHash", func(op *solana.Operation) { op.MessageHash[0] ^= 0x01 }},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			mutated := baseOp()
			tc.mutate(&mutated)
			err := solana.VerifyOperation(pub, mutated, sig)
			if !errors.Is(err, chainpq.ErrVerification) {
				t.Fatalf("VerifyOperation(mutated %s) = %v, want chainpq.ErrVerification", tc.name, err)
			}
		})
	}
}

// --- 5b. Tamper negatives: mutated signature & wrong pubkey ------------------

func TestVerifyTamperedSignatureAndPubKey(t *testing.T) {
	t.Parallel()
	xis := loadXis(t)
	key := keyFromXi(t, xis[0])
	other := keyFromXi(t, xis[1])
	pub := key.PublicKey()
	op := baseOp()
	sig, _, err := solana.SignOperation(key, op)
	if err != nil {
		t.Fatalf("SignOperation: %v", err)
	}

	t.Run("mutated-signature", func(t *testing.T) {
		t.Parallel()
		bad := append([]byte(nil), sig...)
		bad[0] ^= 0x01
		if err := solana.VerifyOperation(pub, op, bad); !errors.Is(err, chainpq.ErrVerification) {
			t.Fatalf("VerifyOperation(mutated sig) = %v, want chainpq.ErrVerification", err)
		}
	})
	t.Run("mutated-signature-tail", func(t *testing.T) {
		t.Parallel()
		bad := append([]byte(nil), sig...)
		bad[len(bad)-1] ^= 0x80
		if err := solana.VerifyOperation(pub, op, bad); !errors.Is(err, chainpq.ErrVerification) {
			t.Fatalf("VerifyOperation(mutated sig tail) = %v, want chainpq.ErrVerification", err)
		}
	})
	t.Run("wrong-pubkey", func(t *testing.T) {
		t.Parallel()
		wrong := other.PublicKey()
		if len(wrong) != solana.PubKeySize {
			t.Fatalf("control pubkey length = %d, want %d", len(wrong), solana.PubKeySize)
		}
		if err := solana.VerifyOperation(wrong, op, sig); !errors.Is(err, chainpq.ErrVerification) {
			t.Fatalf("VerifyOperation(wrong pubkey) = %v, want chainpq.ErrVerification", err)
		}
	})
}

// --- 5c. Sentinel error paths (nil key, bad lengths) ------------------------

func TestSignOperationNilKey(t *testing.T) {
	t.Parallel()
	sig, digest, err := solana.SignOperation(nil, baseOp())
	if !errors.Is(err, solana.ErrNilKey) {
		t.Fatalf("SignOperation(nil) err = %v, want ErrNilKey", err)
	}
	if sig != nil || digest != nil {
		t.Fatalf("SignOperation(nil) returned non-nil sig/digest: %v %v", sig, digest)
	}
}

// TestSignOperationWrongScheme guards the fact that signature.Key is
// scheme-tagged: a key built for ML-DSA-44 or
// ML-DSA-87 is assignable to SignOperation, so the adapter must reject it rather
// than emit a wrong-size signature its own VerifyOperation would then refuse.
func TestSignOperationWrongScheme(t *testing.T) {
	t.Parallel()
	xis := loadXis(t)
	for _, scheme := range []derivation.Scheme{derivation.MLDSA44, derivation.MLDSA87} {
		scheme := scheme
		t.Run(scheme.String(), func(t *testing.T) {
			t.Parallel()
			key, err := signature.NewFromSeed(scheme, xis[0])
			if err != nil {
				t.Fatalf("NewFromSeed(%s): %v", scheme, err)
			}
			sig, digest, err := solana.SignOperation(key, baseOp())
			if !errors.Is(err, chainpq.ErrUnsupportedScheme) {
				t.Fatalf("SignOperation(%s) err = %v, want chainpq.ErrUnsupportedScheme", scheme, err)
			}
			if sig != nil || digest != nil {
				t.Fatalf("SignOperation(%s) returned non-nil sig/digest: %v %v", scheme, sig, digest)
			}
		})
	}
}

func TestVerifyOperationBadLengths(t *testing.T) {
	t.Parallel()
	xis := loadXis(t)
	key := keyFromXi(t, xis[0])
	op := baseOp()
	pub := key.PublicKey()
	sig, _, err := solana.SignOperation(key, op)
	if err != nil {
		t.Fatalf("SignOperation: %v", err)
	}

	tests := []struct {
		name   string
		pubKey []byte
		sig    []byte
		want   error
	}{
		{"pubkey-empty", nil, sig, solana.ErrInvalidPubKey},
		{"pubkey-short", make([]byte, solana.PubKeySize-1), sig, solana.ErrInvalidPubKey},
		{"pubkey-long", make([]byte, solana.PubKeySize+1), sig, solana.ErrInvalidPubKey},
		{"sig-empty", pub, nil, solana.ErrInvalidSignature},
		{"sig-short", pub, make([]byte, solana.SignatureSize-1), solana.ErrInvalidSignature},
		{"sig-long", pub, make([]byte, solana.SignatureSize+1), solana.ErrInvalidSignature},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := solana.VerifyOperation(tc.pubKey, op, tc.sig)
			if !errors.Is(err, tc.want) {
				t.Fatalf("VerifyOperation(%s) = %v, want %v", tc.name, err, tc.want)
			}
		})
	}
}

// --- 6. EstimateInstructionBytes / FitsInSingleTransaction ------------------

func TestEstimateInstructionBytes(t *testing.T) {
	t.Parallel()
	// Documented contract: pubKeyLen + sigLen, negatives clamped to zero. For
	// the real ML-DSA-65 sizes this is 1952 + 3309 = 5261.
	tests := []struct {
		name   string
		pubLen int
		sigLen int
		want   int
	}{
		{"mldsa65-sizes", solana.PubKeySize, solana.SignatureSize, 5261},
		{"explicit-sizes", 1952, 3309, 5261},
		{"zero", 0, 0, 0},
		{"one-each", 1, 1, 2},
		{"pubkey-only", 100, 0, 100},
		{"sig-only", 0, 100, 100},
		{"negative-pub", -1, 10, 10},
		{"negative-sig", 10, -1, 10},
		{"both-negative", -5, -5, 0},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := solana.EstimateInstructionBytes(tc.pubLen, tc.sigLen); got != tc.want {
				t.Fatalf("EstimateInstructionBytes(%d,%d) = %d, want %d", tc.pubLen, tc.sigLen, got, tc.want)
			}
		})
	}
}

func TestEstimateInstructionBytesScales(t *testing.T) {
	t.Parallel()
	small := solana.EstimateInstructionBytes(100, 100)
	large := solana.EstimateInstructionBytes(200, 200)
	if large <= small {
		t.Fatalf("byte count did not scale with input size: small=%d large=%d", small, large)
	}
	if large != 2*small {
		t.Fatalf("byte count is not linear: small=%d large=%d (want large=2*small)", small, large)
	}
}

func TestFitsInSingleTransaction(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		pubLen int
		sigLen int
		want   bool
	}{
		// The whole point: the real ML-DSA-65 artifacts do NOT fit.
		{"mldsa65-does-not-fit", solana.PubKeySize, solana.SignatureSize, false},
		{"exactly-at-limit", solana.MaxTransactionBytes, 0, true},
		{"one-over-limit", solana.MaxTransactionBytes + 1, 0, false},
		{"split-at-limit", solana.MaxTransactionBytes - 1, 1, true},
		{"small", 10, 10, true},
		{"zero", 0, 0, true},
		{"negatives-fit", -100, -100, true},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := solana.FitsInSingleTransaction(tc.pubLen, tc.sigLen); got != tc.want {
				t.Fatalf("FitsInSingleTransaction(%d,%d) = %v, want %v", tc.pubLen, tc.sigLen, got, tc.want)
			}
		})
	}
}

// --- 7. Secret hygiene ------------------------------------------------------

// TestSecretHygiene is a structural guard: the public API (Digest, SignOperation
// returning sig+digest, VerifyOperation, PublicKey) only exposes public material
// (digest, public key, signature). Private key / xi material is never returned by
// any adapter function, so there is nothing secret for a caller or this test to
// print. We assert the handle's String form stays redacted.
func TestSecretHygiene(t *testing.T) {
	t.Parallel()
	xis := loadXis(t)
	key := keyFromXi(t, xis[0])

	// The key handle must never render its secret bytes.
	s := key.String()
	if strings.Contains(s, hex.EncodeToString(xis[0])) {
		t.Fatal("key String() leaked the xi seed")
	}
	if !strings.Contains(strings.ToLower(s), "redacted") {
		t.Fatalf("key String() = %q, expected a redacted form", s)
	}

	// Signing yields only public artifacts. Confirm they are the public sizes so
	// there is no accidental private-key-sized blob in the returned values.
	op := baseOp()
	sig, digest, err := solana.SignOperation(key, op)
	if err != nil {
		t.Fatalf("SignOperation: %v", err)
	}
	if len(digest) != 32 || len(sig) != solana.SignatureSize {
		t.Fatalf("unexpected public artifact sizes: digest=%d sig=%d", len(digest), len(sig))
	}
}

// itoa is a tiny int-to-string helper for subtest names (avoids importing strconv
// for one call site).
func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b [20]byte
	pos := len(b)
	for i > 0 {
		pos--
		b[pos] = byte('0' + i%10)
		i /= 10
	}
	return string(b[pos:])
}

// --- Domain separation (A3/A4) ---------------------------------------------

// TestOperationSignatureNotValidUnderEmptyContext proves a signature from
// SignOperation (bound to OperationContext) does not verify under the empty
// FIPS 204 context, so it cannot be replayed as a bare digest signature.
func TestOperationSignatureNotValidUnderEmptyContext(t *testing.T) {
	t.Parallel()
	key := keyFromXi(t, loadXis(t)[0])
	op := baseOp()
	sig, digest, err := solana.SignOperation(key, op)
	if err != nil {
		t.Fatalf("SignOperation: %v", err)
	}
	if err := signature.Verify(derivation.MLDSA65, key.PublicKey(), digest, sig, nil); !errors.Is(err, chainpq.ErrVerification) {
		t.Fatalf("verify under empty context: err = %v, want ErrVerification", err)
	}
}

// TestCrossAdapterReplayRejected emulates a raw signer (or another adapter,
// which binds a different context): a bare signature over this adapter's
// digest under the empty context must not verify as an operation.
func TestCrossAdapterReplayRejected(t *testing.T) {
	t.Parallel()
	key := keyFromXi(t, loadXis(t)[0])
	op := baseOp()
	rawSig, err := key.Sign(solana.Digest(op), nil)
	if err != nil {
		t.Fatalf("raw Sign: %v", err)
	}
	if err := solana.VerifyOperation(key.PublicKey(), op, rawSig); !errors.Is(err, chainpq.ErrVerification) {
		t.Fatalf("VerifyOperation on raw signature: err = %v, want ErrVerification", err)
	}
}
