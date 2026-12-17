package bitcoin_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/adapters/bitcoin"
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
// are the ones the golden digest below was computed from:
// NetworkMagic = f9 be b4 d9 (mainnet), PrevTxID = 0x01..0x20, PrevVout = 0,
// ScriptHash = 0x22×32, Amount = 100000000 (1 BTC), Sequence = 0xfffffffe,
// LockTime = 800000.
func baseOp() bitcoin.Operation {
	var op bitcoin.Operation
	op.NetworkMagic = [4]byte{0xf9, 0xbe, 0xb4, 0xd9}
	for i := range op.PrevTxID {
		op.PrevTxID[i] = byte(i + 1)
	}
	op.PrevVout = 0
	for i := range op.ScriptHash {
		op.ScriptHash[i] = 0x22
	}
	op.Amount = 100000000
	op.Sequence = 0xfffffffe
	op.LockTime = 800000
	return op
}

// goldenBaseDigest is Digest(baseOp) computed INDEPENDENTLY of the code under
// test, with python3 -I and hashlib.sha256 reproducing the BIP-340 tagged hash:
//
//	tag       = "chainpq/bitcoin/op"
//	tagHash   = sha256(tag)
//	preimage  = networkMagic(4) || prevTxID(32) || u32_le(prevVout)
//	         || scriptHash(32) || u64_le(amount) || u32_le(sequence)
//	         || u32_le(lockTime)                              # 88 bytes
//	digest    = sha256(tagHash || tagHash || preimage)
//
// Every integer is little-endian (Bitcoin convention). It is a fixed constant
// assembled from the documented layout, so it does not depend on the
// implementation under test.
const goldenBaseDigest = "1352a75b46298ffcaddcecd63af5b91ab26c648a7492af018747e08936fabc06"

// wantDigestLen is the fixed length of every digest (a SHA-256 output).
const wantDigestLen = 32

// TestDigestGoldenVector pins Digest(baseOp) to the independently computed value.
func TestDigestGoldenVector(t *testing.T) {
	t.Parallel()
	got := hex.EncodeToString(bitcoin.Digest(baseOp()))
	if got != goldenBaseDigest {
		t.Fatalf("Digest(baseOp) = %s, want %s", got, goldenBaseDigest)
	}
}

// --- 1. Digest determinism -------------------------------------------------

func TestDigestDeterministic(t *testing.T) {
	t.Parallel()
	op := baseOp()
	first := bitcoin.Digest(op)
	if len(first) != wantDigestLen {
		t.Fatalf("Digest length = %d, want %d", len(first), wantDigestLen)
	}
	for i := 0; i < 8; i++ {
		got := bitcoin.Digest(op)
		if !bytes.Equal(first, got) {
			t.Fatalf("Digest call %d differs: %x vs %x", i, first, got)
		}
		if len(got) != wantDigestLen {
			t.Fatalf("Digest call %d length = %d, want %d", i, len(got), wantDigestLen)
		}
	}
}

// --- 2. Domain separation (each of the 7 fields) ---------------------------

// fieldMutations returns one mutation per Operation field; each must change the
// digest. Shared by the domain-separation and mutated-verify tests.
func fieldMutations() []struct {
	name   string
	mutate func(op *bitcoin.Operation)
} {
	return []struct {
		name   string
		mutate func(op *bitcoin.Operation)
	}{
		{"NetworkMagic", func(op *bitcoin.Operation) { op.NetworkMagic[0] ^= 0x01 }},
		{"PrevTxID", func(op *bitcoin.Operation) { op.PrevTxID[0] ^= 0x01 }},
		{"PrevVout", func(op *bitcoin.Operation) { op.PrevVout = 1 }},
		{"ScriptHash", func(op *bitcoin.Operation) { op.ScriptHash[31] ^= 0x01 }},
		{"Amount", func(op *bitcoin.Operation) { op.Amount = 100000001 }},
		{"Sequence", func(op *bitcoin.Operation) { op.Sequence = 0xffffffff }},
		{"LockTime", func(op *bitcoin.Operation) { op.LockTime = 800001 }},
	}
}

func TestDigestDomainSeparation(t *testing.T) {
	t.Parallel()
	base := bitcoin.Digest(baseOp())
	for _, tc := range fieldMutations() {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			op := baseOp()
			tc.mutate(&op)
			got := bitcoin.Digest(op)
			if len(got) != wantDigestLen {
				t.Fatalf("mutated digest length = %d, want %d", len(got), wantDigestLen)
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
		t.Run("xi-"+strconv.Itoa(i), func(t *testing.T) {
			t.Parallel()
			key := keyFromXi(t, xi)
			sig, digest, err := bitcoin.SignOperation(key, op)
			if err != nil {
				t.Fatalf("SignOperation: %v", err)
			}
			if len(sig) != bitcoin.SignatureSize {
				t.Fatalf("signature length = %d, want %d", len(sig), bitcoin.SignatureSize)
			}
			if want := bitcoin.Digest(op); !bytes.Equal(digest, want) {
				t.Fatalf("returned digest %x != Digest(op) %x", digest, want)
			}
			pub := key.PublicKey()
			if len(pub) != bitcoin.PubKeySize {
				t.Fatalf("public key length = %d, want %d", len(pub), bitcoin.PubKeySize)
			}
			if err := bitcoin.VerifyOperation(pub, op, sig); err != nil {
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

	sig1, _, err := bitcoin.SignOperation(key, op)
	if err != nil {
		t.Fatalf("SignOperation #1: %v", err)
	}
	sig2, _, err := bitcoin.SignOperation(key, op)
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
	if err := bitcoin.VerifyOperation(pub, op, sig1); err != nil {
		t.Fatalf("VerifyOperation(sig1): %v", err)
	}
	if err := bitcoin.VerifyOperation(pub, op, sig2); err != nil {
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
	sig, _, err := bitcoin.SignOperation(key, op)
	if err != nil {
		t.Fatalf("SignOperation: %v", err)
	}

	for _, tc := range fieldMutations() {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			mutated := baseOp()
			tc.mutate(&mutated)
			err := bitcoin.VerifyOperation(pub, mutated, sig)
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
	sig, _, err := bitcoin.SignOperation(key, op)
	if err != nil {
		t.Fatalf("SignOperation: %v", err)
	}

	t.Run("mutated-signature", func(t *testing.T) {
		t.Parallel()
		bad := append([]byte(nil), sig...)
		bad[0] ^= 0x01
		if err := bitcoin.VerifyOperation(pub, op, bad); !errors.Is(err, chainpq.ErrVerification) {
			t.Fatalf("VerifyOperation(mutated sig) = %v, want chainpq.ErrVerification", err)
		}
	})
	t.Run("mutated-signature-tail", func(t *testing.T) {
		t.Parallel()
		bad := append([]byte(nil), sig...)
		bad[len(bad)-1] ^= 0x80
		if err := bitcoin.VerifyOperation(pub, op, bad); !errors.Is(err, chainpq.ErrVerification) {
			t.Fatalf("VerifyOperation(mutated sig tail) = %v, want chainpq.ErrVerification", err)
		}
	})
	t.Run("wrong-pubkey", func(t *testing.T) {
		t.Parallel()
		wrong := other.PublicKey()
		if len(wrong) != bitcoin.PubKeySize {
			t.Fatalf("control pubkey length = %d, want %d", len(wrong), bitcoin.PubKeySize)
		}
		if err := bitcoin.VerifyOperation(wrong, op, sig); !errors.Is(err, chainpq.ErrVerification) {
			t.Fatalf("VerifyOperation(wrong pubkey) = %v, want chainpq.ErrVerification", err)
		}
	})
}

// --- 5c. Sentinel error paths (nil key, wrong scheme, bad lengths) ----------

func TestSignOperationNilKey(t *testing.T) {
	t.Parallel()
	sig, digest, err := bitcoin.SignOperation(nil, baseOp())
	if !errors.Is(err, bitcoin.ErrNilKey) {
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
			sig, digest, err := bitcoin.SignOperation(key, baseOp())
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
	sig, _, err := bitcoin.SignOperation(key, op)
	if err != nil {
		t.Fatalf("SignOperation: %v", err)
	}

	tests := []struct {
		name   string
		pubKey []byte
		sig    []byte
		want   error
	}{
		{"pubkey-empty", nil, sig, bitcoin.ErrInvalidPubKey},
		{"pubkey-short", make([]byte, bitcoin.PubKeySize-1), sig, bitcoin.ErrInvalidPubKey},
		{"pubkey-long", make([]byte, bitcoin.PubKeySize+1), sig, bitcoin.ErrInvalidPubKey},
		{"sig-empty", pub, nil, bitcoin.ErrInvalidSignature},
		{"sig-short", pub, make([]byte, bitcoin.SignatureSize-1), bitcoin.ErrInvalidSignature},
		{"sig-long", pub, make([]byte, bitcoin.SignatureSize+1), bitcoin.ErrInvalidSignature},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := bitcoin.VerifyOperation(tc.pubKey, op, tc.sig)
			if !errors.Is(err, tc.want) {
				t.Fatalf("VerifyOperation(%s) = %v, want %v", tc.name, err, tc.want)
			}
		})
	}
}

// --- 6. EstimateWitnessBytes ------------------------------------------------

func TestEstimateWitnessBytes(t *testing.T) {
	t.Parallel()
	// Documented contract: pubKeyLen + sigLen, negatives clamped to zero. For
	// the real ML-DSA-65 sizes this is 1952 + 3309 = 5261.
	tests := []struct {
		name   string
		pubLen int
		sigLen int
		want   int
	}{
		{"mldsa65-sizes", bitcoin.PubKeySize, bitcoin.SignatureSize, 5261},
		{"explicit-sizes", 1952, 3309, 5261},
		{"schnorr-baseline", 0, bitcoin.SchnorrSignatureSize, 64},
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
			if got := bitcoin.EstimateWitnessBytes(tc.pubLen, tc.sigLen); got != tc.want {
				t.Fatalf("EstimateWitnessBytes(%d,%d) = %d, want %d", tc.pubLen, tc.sigLen, got, tc.want)
			}
		})
	}
}

// TestWitnessSizeVsSchnorr documents the size gap: the ML-DSA-65 pubkey+sig
// footprint dwarfs a BIP-340 Schnorr signature. It is a byte count, not a weight
// or fee.
func TestWitnessSizeVsSchnorr(t *testing.T) {
	t.Parallel()
	mldsa := bitcoin.EstimateWitnessBytes(bitcoin.PubKeySize, bitcoin.SignatureSize)
	schnorr := bitcoin.EstimateWitnessBytes(0, bitcoin.SchnorrSignatureSize)
	if mldsa != 5261 {
		t.Fatalf("ML-DSA-65 footprint = %d, want 5261", mldsa)
	}
	if schnorr != 64 {
		t.Fatalf("Schnorr footprint = %d, want 64", schnorr)
	}
	if mldsa <= schnorr {
		t.Fatalf("ML-DSA footprint (%d) is not larger than Schnorr (%d)", mldsa, schnorr)
	}
}

func TestEstimateWitnessBytesScales(t *testing.T) {
	t.Parallel()
	small := bitcoin.EstimateWitnessBytes(100, 100)
	large := bitcoin.EstimateWitnessBytes(200, 200)
	if large <= small {
		t.Fatalf("size did not scale with input: small=%d large=%d", small, large)
	}
	if large != 2*small {
		t.Fatalf("size is not linear: small=%d large=%d (want large=2*small)", small, large)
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
	sig, digest, err := bitcoin.SignOperation(key, op)
	if err != nil {
		t.Fatalf("SignOperation: %v", err)
	}
	if len(digest) != wantDigestLen || len(sig) != bitcoin.SignatureSize {
		t.Fatalf("unexpected public artifact sizes: digest=%d sig=%d", len(digest), len(sig))
	}
}

// --- Domain separation (A3/A4) ---------------------------------------------

// TestOperationSignatureNotValidUnderEmptyContext proves a signature from
// SignOperation (bound to OperationContext) does not verify under the empty
// FIPS 204 context, so it cannot be replayed as a bare digest signature.
func TestOperationSignatureNotValidUnderEmptyContext(t *testing.T) {
	t.Parallel()
	key := keyFromXi(t, loadXis(t)[0])
	op := baseOp()
	sig, digest, err := bitcoin.SignOperation(key, op)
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
	rawSig, err := key.Sign(bitcoin.Digest(op), nil)
	if err != nil {
		t.Fatalf("raw Sign: %v", err)
	}
	if err := bitcoin.VerifyOperation(key.PublicKey(), op, rawSig); !errors.Is(err, chainpq.ErrVerification) {
		t.Fatalf("VerifyOperation on raw signature: err = %v, want ErrVerification", err)
	}
}
