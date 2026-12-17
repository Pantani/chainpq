package sui_test

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/adapters/sui"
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
// are the ones the golden digest below was computed from: Intent = {0,0,0}
// (TransactionData/V0/Sui), Sender = 0x01..0x20, GasBudget = 5000000,
// GasPrice = 1000, Epoch = 42, PayloadHash = 0xcafebabe||0…0.
func baseOp() sui.Operation {
	var op sui.Operation
	op.Intent = sui.TransactionIntent
	for i := range op.Sender {
		op.Sender[i] = byte(i + 1)
	}
	op.GasBudget = 5000000
	op.GasPrice = 1000
	op.Epoch = 42
	op.PayloadHash = [32]byte{0xca, 0xfe, 0xba, 0xbe}
	return op
}

// goldenBaseDigest is the prototype digest of baseOp, computed OUTSIDE this
// package with python3 -I and hashlib.blake2b(digest_size=32) from the documented
// layout alone:
//
//	message = OperationContext("chainpq/sui/op/v1") || intent(3) || sender(32)
//	       || u64_le(gasBudget) || u64_le(gasPrice)
//	       || u64_le(epoch) || payloadHash(32)              // 17 + 91 = 108 bytes
//	digest  = blake2b_256(message)
//
// Every integer is encoded little-endian (BCS-style). It is a fixed constant, so
// it does not depend on the implementation under test. The leading
// OperationContext tag is what keeps this prototype digest distinct from a
// native Sui TransactionDigest over the same inputs.
const goldenBaseDigest = "efb0decbef31ca7955a3217481d1e0e26b376df17bdcd4fe1a92af40628a56a7"

// TestDigestGoldenVector pins Digest(baseOp) to the independently computed value.
func TestDigestGoldenVector(t *testing.T) {
	t.Parallel()
	got := hex.EncodeToString(sui.Digest(baseOp()))
	if got != goldenBaseDigest {
		t.Fatalf("Digest(baseOp) = %s, want %s", got, goldenBaseDigest)
	}
}

// --- 1. Digest determinism -------------------------------------------------

func TestDigestDeterministic(t *testing.T) {
	t.Parallel()
	op := baseOp()
	first := sui.Digest(op)
	if len(first) != 32 {
		t.Fatalf("Digest length = %d, want 32", len(first))
	}
	for i := 0; i < 8; i++ {
		got := sui.Digest(op)
		if !bytes.Equal(first, got) {
			t.Fatalf("Digest call %d differs: %x vs %x", i, first, got)
		}
		if len(got) != 32 {
			t.Fatalf("Digest call %d length = %d, want 32", i, len(got))
		}
	}
}

// --- 2. Domain separation (each of the 6 fields) ---------------------------

func TestDigestDomainSeparation(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		mutate func(op *sui.Operation)
	}{
		{"Intent", func(op *sui.Operation) { op.Intent[0] ^= 0x01 }},
		{"Sender", func(op *sui.Operation) { op.Sender[0] ^= 0x01 }},
		{"GasBudget", func(op *sui.Operation) { op.GasBudget = 5000001 }},
		{"GasPrice", func(op *sui.Operation) { op.GasPrice = 1001 }},
		{"Epoch", func(op *sui.Operation) { op.Epoch = 43 }},
		{"PayloadHash", func(op *sui.Operation) { op.PayloadHash[31] ^= 0x01 }},
	}
	base := sui.Digest(baseOp())
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			op := baseOp()
			tc.mutate(&op)
			got := sui.Digest(op)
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
			sig, digest, err := sui.SignOperation(key, op)
			if err != nil {
				t.Fatalf("SignOperation: %v", err)
			}
			if len(sig) != sui.SignatureSize {
				t.Fatalf("signature length = %d, want %d", len(sig), sui.SignatureSize)
			}
			if want := sui.Digest(op); !bytes.Equal(digest, want) {
				t.Fatalf("returned digest %x != Digest(op) %x", digest, want)
			}
			pub := key.PublicKey()
			if len(pub) != sui.PubKeySize {
				t.Fatalf("public key length = %d, want %d", len(pub), sui.PubKeySize)
			}
			if err := sui.VerifyOperation(pub, op, sig); err != nil {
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

	sig1, _, err := sui.SignOperation(key, op)
	if err != nil {
		t.Fatalf("SignOperation #1: %v", err)
	}
	sig2, _, err := sui.SignOperation(key, op)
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
	if err := sui.VerifyOperation(pub, op, sig1); err != nil {
		t.Fatalf("VerifyOperation(sig1): %v", err)
	}
	if err := sui.VerifyOperation(pub, op, sig2); err != nil {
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
	sig, _, err := sui.SignOperation(key, op)
	if err != nil {
		t.Fatalf("SignOperation: %v", err)
	}

	tests := []struct {
		name   string
		mutate func(op *sui.Operation)
	}{
		{"Intent", func(op *sui.Operation) { op.Intent[0] ^= 0x01 }},
		{"Sender", func(op *sui.Operation) { op.Sender[0] ^= 0x01 }},
		{"GasBudget", func(op *sui.Operation) { op.GasBudget = 5000001 }},
		{"GasPrice", func(op *sui.Operation) { op.GasPrice = 1001 }},
		{"Epoch", func(op *sui.Operation) { op.Epoch = 43 }},
		{"PayloadHash", func(op *sui.Operation) { op.PayloadHash[31] ^= 0x01 }},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			mutated := baseOp()
			tc.mutate(&mutated)
			err := sui.VerifyOperation(pub, mutated, sig)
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
	sig, _, err := sui.SignOperation(key, op)
	if err != nil {
		t.Fatalf("SignOperation: %v", err)
	}

	t.Run("mutated-signature", func(t *testing.T) {
		t.Parallel()
		bad := append([]byte(nil), sig...)
		bad[0] ^= 0x01
		if err := sui.VerifyOperation(pub, op, bad); !errors.Is(err, chainpq.ErrVerification) {
			t.Fatalf("VerifyOperation(mutated sig) = %v, want chainpq.ErrVerification", err)
		}
	})
	t.Run("mutated-signature-tail", func(t *testing.T) {
		t.Parallel()
		bad := append([]byte(nil), sig...)
		bad[len(bad)-1] ^= 0x80
		if err := sui.VerifyOperation(pub, op, bad); !errors.Is(err, chainpq.ErrVerification) {
			t.Fatalf("VerifyOperation(mutated sig tail) = %v, want chainpq.ErrVerification", err)
		}
	})
	t.Run("wrong-pubkey", func(t *testing.T) {
		t.Parallel()
		wrong := other.PublicKey()
		if len(wrong) != sui.PubKeySize {
			t.Fatalf("control pubkey length = %d, want %d", len(wrong), sui.PubKeySize)
		}
		if err := sui.VerifyOperation(wrong, op, sig); !errors.Is(err, chainpq.ErrVerification) {
			t.Fatalf("VerifyOperation(wrong pubkey) = %v, want chainpq.ErrVerification", err)
		}
	})
}

// --- 5c. Sentinel error paths (nil key, wrong scheme, bad lengths) ----------

func TestSignOperationNilKey(t *testing.T) {
	t.Parallel()
	sig, digest, err := sui.SignOperation(nil, baseOp())
	if !errors.Is(err, sui.ErrNilKey) {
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
			sig, digest, err := sui.SignOperation(key, baseOp())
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
	sig, _, err := sui.SignOperation(key, op)
	if err != nil {
		t.Fatalf("SignOperation: %v", err)
	}

	tests := []struct {
		name   string
		pubKey []byte
		sig    []byte
		want   error
	}{
		{"pubkey-empty", nil, sig, sui.ErrInvalidPubKey},
		{"pubkey-short", make([]byte, sui.PubKeySize-1), sig, sui.ErrInvalidPubKey},
		{"pubkey-long", make([]byte, sui.PubKeySize+1), sig, sui.ErrInvalidPubKey},
		{"sig-empty", pub, nil, sui.ErrInvalidSignature},
		{"sig-short", pub, make([]byte, sui.SignatureSize-1), sui.ErrInvalidSignature},
		{"sig-long", pub, make([]byte, sui.SignatureSize+1), sui.ErrInvalidSignature},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := sui.VerifyOperation(tc.pubKey, op, tc.sig)
			if !errors.Is(err, tc.want) {
				t.Fatalf("VerifyOperation(%s) = %v, want %v", tc.name, err, tc.want)
			}
		})
	}
}

// --- 6. EstimateTxnBytes / FitsInMaxTxnSize ---------------------------------

func TestEstimateTxnBytes(t *testing.T) {
	t.Parallel()
	// Documented contract: pubKeyLen + sigLen, negatives clamped to zero. For
	// the real ML-DSA-65 sizes this is 1952 + 3309 = 5261.
	tests := []struct {
		name   string
		pubLen int
		sigLen int
		want   int
	}{
		{"mldsa65-sizes", sui.PubKeySize, sui.SignatureSize, 5261},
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
			if got := sui.EstimateTxnBytes(tc.pubLen, tc.sigLen); got != tc.want {
				t.Fatalf("EstimateTxnBytes(%d,%d) = %d, want %d", tc.pubLen, tc.sigLen, got, tc.want)
			}
		})
	}
}

// TestMLDSAArtifactsDwarfEd25519 pins the illustration motivating this adapter:
// the ML-DSA-65 pubkey+signature is far larger than Sui's 64-byte ed25519
// signature, yet still fits inside the default transaction-size limit.
func TestMLDSAArtifactsDwarfEd25519(t *testing.T) {
	t.Parallel()
	mldsa := sui.EstimateTxnBytes(sui.PubKeySize, sui.SignatureSize)
	if mldsa <= sui.Ed25519SignatureSize {
		t.Fatalf("ML-DSA-65 artifacts (%d B) are not larger than ed25519 (%d B)", mldsa, sui.Ed25519SignatureSize)
	}
	if mldsa/sui.Ed25519SignatureSize < 80 {
		t.Fatalf("ML-DSA-65 artifacts are only %d× ed25519; expected ~82×", mldsa/sui.Ed25519SignatureSize)
	}
}

func TestFitsInMaxTxnSize(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		pubLen int
		sigLen int
		want   bool
	}{
		// Like Aptos and unlike Solana, the real ML-DSA-65 artifacts DO fit.
		{"mldsa65-fits", sui.PubKeySize, sui.SignatureSize, true},
		{"exactly-at-limit", sui.MaxTransactionBytes, 0, true},
		{"one-over-limit", sui.MaxTransactionBytes + 1, 0, false},
		{"split-at-limit", sui.MaxTransactionBytes - 1, 1, true},
		{"small", 10, 10, true},
		{"zero", 0, 0, true},
		{"negatives-fit", -100, -100, true},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := sui.FitsInMaxTxnSize(tc.pubLen, tc.sigLen); got != tc.want {
				t.Fatalf("FitsInMaxTxnSize(%d,%d) = %v, want %v", tc.pubLen, tc.sigLen, got, tc.want)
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
	sig, digest, err := sui.SignOperation(key, op)
	if err != nil {
		t.Fatalf("SignOperation: %v", err)
	}
	if len(digest) != 32 || len(sig) != sui.SignatureSize {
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

// --- Domain separation (A1/A3/A4) ------------------------------------------

// TestPrototypeDigestNeverEqualsNativeDigest proves the OperationContext tag in
// the prototype preimage keeps Digest(op) from ever equaling the native
// TransactionDigest over the same 88-byte payload, closing A1.
func TestPrototypeDigestNeverEqualsNativeDigest(t *testing.T) {
	t.Parallel()
	for i := 0; i < 256; i++ {
		var payload [88]byte
		if _, err := rand.Read(payload[:]); err != nil {
			t.Fatalf("rand: %v", err)
		}
		var op sui.Operation
		op.Intent = sui.TransactionIntent
		copy(op.Sender[:], payload[0:32])
		op.GasBudget = binary.LittleEndian.Uint64(payload[32:40])
		op.GasPrice = binary.LittleEndian.Uint64(payload[40:48])
		op.Epoch = binary.LittleEndian.Uint64(payload[48:56])
		copy(op.PayloadHash[:], payload[56:88])
		proto := sui.Digest(op)
		native := sui.TransactionDigest(payload[:])
		if bytes.Equal(proto, native[:]) {
			t.Fatalf("prototype digest collided with native digest for payload %x", payload)
		}
	}
}

// TestPrototypeSignatureRejectedByNativeVerify builds a native 0x07 envelope
// from a prototype signature and asserts the native verifier rejects it: the
// tag and the FIPS 204 context both stand in the way.
func TestPrototypeSignatureRejectedByNativeVerify(t *testing.T) {
	t.Parallel()
	key := keyFromXi(t, loadXis(t)[0])
	op := baseOp()
	sig, _, err := sui.SignOperation(key, op)
	if err != nil {
		t.Fatalf("SignOperation: %v", err)
	}
	env, err := sui.SerializeSignature(sig, key.PublicKey())
	if err != nil {
		t.Fatalf("SerializeSignature: %v", err)
	}
	// Any txDataBCS: a prototype signature can never be a valid native one.
	txDataBCS := make([]byte, 88)
	if err := sui.VerifyTransaction(txDataBCS, env); !errors.Is(err, chainpq.ErrVerification) {
		t.Fatalf("native verify of prototype signature: err = %v, want ErrVerification", err)
	}
}

// TestOperationSignatureNotValidUnderEmptyContext proves a signature from
// SignOperation (bound to OperationContext) does not verify under the empty
// FIPS 204 context the native path uses.
func TestOperationSignatureNotValidUnderEmptyContext(t *testing.T) {
	t.Parallel()
	key := keyFromXi(t, loadXis(t)[0])
	op := baseOp()
	sig, digest, err := sui.SignOperation(key, op)
	if err != nil {
		t.Fatalf("SignOperation: %v", err)
	}
	if err := signature.Verify(derivation.MLDSA65, key.PublicKey(), digest, sig, nil); !errors.Is(err, chainpq.ErrVerification) {
		t.Fatalf("verify under empty context: err = %v, want ErrVerification", err)
	}
}

// TestCrossAdapterReplayRejected emulates a raw signer: a bare signature over
// the prototype digest under the empty context must not verify as an operation.
func TestCrossAdapterReplayRejected(t *testing.T) {
	t.Parallel()
	key := keyFromXi(t, loadXis(t)[0])
	op := baseOp()
	rawSig, err := key.Sign(sui.Digest(op), nil)
	if err != nil {
		t.Fatalf("raw Sign: %v", err)
	}
	if err := sui.VerifyOperation(key.PublicKey(), op, rawSig); !errors.Is(err, chainpq.ErrVerification) {
		t.Fatalf("VerifyOperation on raw signature: err = %v, want ErrVerification", err)
	}
}
