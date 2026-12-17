package substrate_test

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
	"github.com/Pantani/chainpq/adapters/substrate"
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

// mustArr32 decodes a 32-byte hex constant used to build a fixed test Operation.
// It panics on a malformed constant, which is a programmer error in this file.
func mustArr32(s string) [32]byte {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		panic("substrate_test: bad 32-byte hex constant: " + s)
	}
	var a [32]byte
	copy(a[:], b)
	return a
}

// Fixed, public field values for baseOp. The genesis/block hashes and signer are
// real public chain data (Polkadot/Kusama genesis, the well-known Alice
// AccountId32) used only as opaque fixed bytes.
var (
	baseGenesis = mustArr32("91b171bb158e2d3848fa23a9f1c25182fb8e20313b2c1eb49219da7a70ce90c3")
	baseSigner  = mustArr32("d43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d")
	baseBlock   = mustArr32("b0a8d493285c2df73290dfb7e61f870f17b41801197a149ca93654499ea3dafe")
	baseCall    = mustArr32("cafebabecafebabecafebabecafebabecafebabecafebabecafebabecafebabe")
)

// wantPayloadLen is the fixed length of every signed payload this type builds:
// 32 + 4 + 4 + 32 + 4 + 8 + 2 + 32 + 32 = 150 bytes.
const wantPayloadLen = 150

// baseOp returns a fixed, non-zero Operation used across tests.
func baseOp() substrate.Operation {
	return substrate.Operation{
		GenesisHash:        baseGenesis,
		SpecVersion:        1000,
		TransactionVersion: 24,
		Signer:             baseSigner,
		Nonce:              7,
		Tip:                0,
		MortalityEra:       [2]byte{0x00, 0x00},
		BlockHash:          baseBlock,
		CallHash:           baseCall,
	}
}

// goldenBaseDigest is Digest(baseOp) computed INDEPENDENTLY of the code under
// test, with python3 -I and hashlib.blake2b(digest_size=32):
//
//	payload = genesisHash(32)
//	   || u32_le(specVersion) || u32_le(transactionVersion)
//	   || signer(32) || u32_le(nonce) || u64_le(tip)
//	   || mortalityEra(2) || blockHash(32) || callHash(32)
//	digest  = payload              # len(payload) = 150 <= 256, so signed raw
//
// It is a fixed constant assembled from the documented SCALE little-endian field
// layout, so it does not depend on the implementation under test.
const goldenBaseDigest = "91b171bb158e2d3848fa23a9f1c25182fb8e20313b2c1eb49219da7a70ce90c3" +
	"e803000018000000" +
	"d43593c715fdd31c61141abd04a99fd6822c8558854ccde39a5684e7a56da27d" +
	"07000000" +
	"0000000000000000" +
	"0000" +
	"b0a8d493285c2df73290dfb7e61f870f17b41801197a149ca93654499ea3dafe" +
	"cafebabecafebabecafebabecafebabecafebabecafebabecafebabecafebabe"

// TestDigestGoldenVector pins Digest(baseOp) to the independently computed value.
func TestDigestGoldenVector(t *testing.T) {
	t.Parallel()
	got := hex.EncodeToString(substrate.Digest(baseOp()))
	if got != goldenBaseDigest {
		t.Fatalf("Digest(baseOp) = %s, want %s", got, goldenBaseDigest)
	}
}

// --- 1. Digest determinism -------------------------------------------------

func TestDigestDeterministic(t *testing.T) {
	t.Parallel()
	op := baseOp()
	first := substrate.Digest(op)
	if len(first) != wantPayloadLen {
		t.Fatalf("Digest length = %d, want %d", len(first), wantPayloadLen)
	}
	for i := 0; i < 8; i++ {
		got := substrate.Digest(op)
		if !bytes.Equal(first, got) {
			t.Fatalf("Digest call %d differs: %x vs %x", i, first, got)
		}
		if len(got) != wantPayloadLen {
			t.Fatalf("Digest call %d length = %d, want %d", i, len(got), wantPayloadLen)
		}
	}
}

// --- 2. Domain separation (each of the 9 fields) ---------------------------

func TestDigestDomainSeparation(t *testing.T) {
	t.Parallel()
	tests := fieldMutations()
	base := substrate.Digest(baseOp())
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			op := baseOp()
			tc.mutate(&op)
			got := substrate.Digest(op)
			if len(got) != wantPayloadLen {
				t.Fatalf("mutated digest length = %d, want %d", len(got), wantPayloadLen)
			}
			if bytes.Equal(base, got) {
				t.Fatalf("mutating %s did not change the digest (%x)", tc.name, got)
			}
		})
	}
}

// fieldMutations returns one mutation per Operation field; each must change the
// digest. Shared by the domain-separation and mutated-verify tests.
func fieldMutations() []struct {
	name   string
	mutate func(op *substrate.Operation)
} {
	return []struct {
		name   string
		mutate func(op *substrate.Operation)
	}{
		{"GenesisHash", func(op *substrate.Operation) { op.GenesisHash[0] ^= 0x01 }},
		{"SpecVersion", func(op *substrate.Operation) { op.SpecVersion = 1001 }},
		{"TransactionVersion", func(op *substrate.Operation) { op.TransactionVersion = 25 }},
		{"Signer", func(op *substrate.Operation) { op.Signer[31] ^= 0x01 }},
		{"Nonce", func(op *substrate.Operation) { op.Nonce = 8 }},
		{"Tip", func(op *substrate.Operation) { op.Tip = 1 }},
		{"MortalityEra", func(op *substrate.Operation) { op.MortalityEra[0] ^= 0x01 }},
		{"BlockHash", func(op *substrate.Operation) { op.BlockHash[0] ^= 0x01 }},
		{"CallHash", func(op *substrate.Operation) { op.CallHash[0] ^= 0x01 }},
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
			sig, digest, err := substrate.SignOperation(key, op)
			if err != nil {
				t.Fatalf("SignOperation: %v", err)
			}
			if len(sig) != substrate.SignatureSize {
				t.Fatalf("signature length = %d, want %d", len(sig), substrate.SignatureSize)
			}
			if want := substrate.Digest(op); !bytes.Equal(digest, want) {
				t.Fatalf("returned digest %x != Digest(op) %x", digest, want)
			}
			pub := key.PublicKey()
			if len(pub) != substrate.PubKeySize {
				t.Fatalf("public key length = %d, want %d", len(pub), substrate.PubKeySize)
			}
			if err := substrate.VerifyOperation(pub, op, sig); err != nil {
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

	sig1, _, err := substrate.SignOperation(key, op)
	if err != nil {
		t.Fatalf("SignOperation #1: %v", err)
	}
	sig2, _, err := substrate.SignOperation(key, op)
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
	if err := substrate.VerifyOperation(pub, op, sig1); err != nil {
		t.Fatalf("VerifyOperation(sig1): %v", err)
	}
	if err := substrate.VerifyOperation(pub, op, sig2); err != nil {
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
	sig, _, err := substrate.SignOperation(key, op)
	if err != nil {
		t.Fatalf("SignOperation: %v", err)
	}

	for _, tc := range fieldMutations() {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			mutated := baseOp()
			tc.mutate(&mutated)
			err := substrate.VerifyOperation(pub, mutated, sig)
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
	sig, _, err := substrate.SignOperation(key, op)
	if err != nil {
		t.Fatalf("SignOperation: %v", err)
	}

	t.Run("mutated-signature", func(t *testing.T) {
		t.Parallel()
		bad := append([]byte(nil), sig...)
		bad[0] ^= 0x01
		if err := substrate.VerifyOperation(pub, op, bad); !errors.Is(err, chainpq.ErrVerification) {
			t.Fatalf("VerifyOperation(mutated sig) = %v, want chainpq.ErrVerification", err)
		}
	})
	t.Run("mutated-signature-tail", func(t *testing.T) {
		t.Parallel()
		bad := append([]byte(nil), sig...)
		bad[len(bad)-1] ^= 0x80
		if err := substrate.VerifyOperation(pub, op, bad); !errors.Is(err, chainpq.ErrVerification) {
			t.Fatalf("VerifyOperation(mutated sig tail) = %v, want chainpq.ErrVerification", err)
		}
	})
	t.Run("wrong-pubkey", func(t *testing.T) {
		t.Parallel()
		wrong := other.PublicKey()
		if len(wrong) != substrate.PubKeySize {
			t.Fatalf("control pubkey length = %d, want %d", len(wrong), substrate.PubKeySize)
		}
		if err := substrate.VerifyOperation(wrong, op, sig); !errors.Is(err, chainpq.ErrVerification) {
			t.Fatalf("VerifyOperation(wrong pubkey) = %v, want chainpq.ErrVerification", err)
		}
	})
}

// --- 5c. Sentinel error paths (nil key, bad lengths) ------------------------

func TestSignOperationNilKey(t *testing.T) {
	t.Parallel()
	sig, digest, err := substrate.SignOperation(nil, baseOp())
	if !errors.Is(err, substrate.ErrNilKey) {
		t.Fatalf("SignOperation(nil) err = %v, want ErrNilKey", err)
	}
	if sig != nil || digest != nil {
		t.Fatalf("SignOperation(nil) returned non-nil sig/digest: %v %v", sig, digest)
	}
}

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
			sig, digest, err := substrate.SignOperation(key, baseOp())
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
	sig, _, err := substrate.SignOperation(key, op)
	if err != nil {
		t.Fatalf("SignOperation: %v", err)
	}

	tests := []struct {
		name   string
		pubKey []byte
		sig    []byte
		want   error
	}{
		{"pubkey-empty", nil, sig, substrate.ErrInvalidPubKey},
		{"pubkey-short", make([]byte, substrate.PubKeySize-1), sig, substrate.ErrInvalidPubKey},
		{"pubkey-long", make([]byte, substrate.PubKeySize+1), sig, substrate.ErrInvalidPubKey},
		{"sig-empty", pub, nil, substrate.ErrInvalidSignature},
		{"sig-short", pub, make([]byte, substrate.SignatureSize-1), substrate.ErrInvalidSignature},
		{"sig-long", pub, make([]byte, substrate.SignatureSize+1), substrate.ErrInvalidSignature},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := substrate.VerifyOperation(tc.pubKey, op, tc.sig)
			if !errors.Is(err, tc.want) {
				t.Fatalf("VerifyOperation(%s) = %v, want %v", tc.name, err, tc.want)
			}
		})
	}
}

// --- 6. EstimateExtrinsicBytes ----------------------------------------------

func TestEstimateExtrinsicBytes(t *testing.T) {
	t.Parallel()
	// Documented contract: pubKeyLen + sigLen, negatives clamped to zero. For
	// the real ML-DSA-65 sizes this is 1952 + 3309 = 5261.
	tests := []struct {
		name   string
		pubLen int
		sigLen int
		want   uint64
	}{
		{"mldsa65-sizes", substrate.PubKeySize, substrate.SignatureSize, 5261},
		{"explicit-sizes", 1952, 3309, 5261},
		{"sr25519-baseline", substrate.Sr25519PubKeySize, substrate.Sr25519SignatureSize, 96},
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
			if got := substrate.EstimateExtrinsicBytes(tc.pubLen, tc.sigLen); got != tc.want {
				t.Fatalf("EstimateExtrinsicBytes(%d,%d) = %d, want %d", tc.pubLen, tc.sigLen, got, tc.want)
			}
		})
	}
}

// TestExtrinsicSizeVsSr25519 documents the size gap: the ML-DSA-65 pubkey+sig
// footprint dwarfs sr25519's. It is a byte count, not a weight or fee.
func TestExtrinsicSizeVsSr25519(t *testing.T) {
	t.Parallel()
	mldsa := substrate.EstimateExtrinsicBytes(substrate.PubKeySize, substrate.SignatureSize)
	sr := substrate.EstimateExtrinsicBytes(substrate.Sr25519PubKeySize, substrate.Sr25519SignatureSize)
	if mldsa != 5261 {
		t.Fatalf("ML-DSA-65 footprint = %d, want 5261", mldsa)
	}
	if sr != 96 {
		t.Fatalf("sr25519 footprint = %d, want 96", sr)
	}
	if mldsa <= sr {
		t.Fatalf("ML-DSA footprint (%d) is not larger than sr25519 (%d)", mldsa, sr)
	}
}

func TestEstimateExtrinsicBytesScales(t *testing.T) {
	t.Parallel()
	small := substrate.EstimateExtrinsicBytes(100, 100)
	large := substrate.EstimateExtrinsicBytes(200, 200)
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
// (digest/payload, public key, signature). Private key / xi material is never
// returned by any adapter function, so there is nothing secret to print. We
// assert the handle's String form stays redacted.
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
	sig, digest, err := substrate.SignOperation(key, op)
	if err != nil {
		t.Fatalf("SignOperation: %v", err)
	}
	if len(digest) != wantPayloadLen || len(sig) != substrate.SignatureSize {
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
	sig, digest, err := substrate.SignOperation(key, op)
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
	rawSig, err := key.Sign(substrate.Digest(op), nil)
	if err != nil {
		t.Fatalf("raw Sign: %v", err)
	}
	if err := substrate.VerifyOperation(key.PublicKey(), op, rawSig); !errors.Is(err, chainpq.ErrVerification) {
		t.Fatalf("VerifyOperation on raw signature: err = %v, want ErrVerification", err)
	}
}
