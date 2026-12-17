package cosmos

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	sdkmldsa "github.com/cosmos/cosmos-sdk/crypto/keys/mldsa65"

	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/signature"
)

// vectorsPath points from the submodule (adapters/cosmos) up to the pinned
// PQHD v0.1.0 ML-DSA-65 vectors at the repository root.
var vectorsPath = filepath.Join("..", "..", "testdata", "pqhd-v0.1.0", "201.json")

// vectorFile is the subset of the pinned 201.json vectors this suite consumes:
// the per-case 32-byte xi seed is the shared key-generation input that both the
// chainpq and Cosmos SDK ML-DSA-65 engines must map to the same key material.
type vectorFile struct {
	Cases []struct {
		Inputs struct {
			Xi string `json:"xi"`
		} `json:"inputs"`
	} `json:"cases"`
}

// xiCase is one table row: a human-readable name and the decoded 32-byte seed.
type xiCase struct {
	name string
	xi   []byte
}

// loadXiCases reads and decodes every xi seed from the pinned vectors. A missing
// or malformed vector is a hard failure: the vectors are the oracle, never
// adjusted to make a test pass.
func loadXiCases(t *testing.T) []xiCase {
	t.Helper()
	raw, err := os.ReadFile(vectorsPath)
	if err != nil {
		t.Fatalf("read vectors %s: %v", vectorsPath, err)
	}
	var vf vectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	if len(vf.Cases) == 0 {
		t.Fatalf("vectors contain no cases")
	}
	cases := make([]xiCase, 0, len(vf.Cases))
	for i, c := range vf.Cases {
		xi, err := hex.DecodeString(c.Inputs.Xi)
		if err != nil {
			t.Fatalf("case %d: decode xi hex: %v", i, err)
		}
		if len(xi) != SeedSize {
			t.Fatalf("case %d: xi length = %d, want %d", i, len(xi), SeedSize)
		}
		cases = append(cases, xiCase{name: caseName(i), xi: xi})
	}
	return cases
}

// caseName labels a vector row stably without echoing any seed bytes.
func caseName(i int) string {
	return "case-" + string(rune('0'+i))
}

// mustChainpqKey builds a chainpq key from a seed or fails the test.
func mustChainpqKey(t *testing.T, xi []byte) *signature.Key {
	t.Helper()
	k, err := signature.NewFromSeed(derivation.MLDSA65, xi)
	if err != nil {
		t.Fatalf("NewFromSeed: %v", err)
	}
	return k
}

// mustSDKKey derives the Cosmos SDK key from a seed or fails the test.
func mustSDKKey(t *testing.T, xi []byte) sdkmldsa.PrivKey {
	t.Helper()
	priv, err := sdkmldsa.GenPrivKeyFromSeed(xi)
	if err != nil {
		t.Fatalf("GenPrivKeyFromSeed: %v", err)
	}
	return priv
}

// TestKeygenParity is the core cross-implementation assertion: for every pinned
// xi, chainpq (Go stdlib crypto/mldsa) and the Cosmos SDK (CometBFT over
// cloudflare/circl) derive the SAME 1952-byte FIPS 204 public key, byte-for-byte.
func TestKeygenParity(t *testing.T) {
	t.Parallel()
	cases := loadXiCases(t)
	if len(cases) != 9 {
		t.Fatalf("expected 9 pinned xi cases, got %d", len(cases))
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			chainpqPub := mustChainpqKey(t, tc.xi).PublicKey()
			if len(chainpqPub) != PubKeySize {
				t.Fatalf("chainpq pub length = %d, want %d", len(chainpqPub), PubKeySize)
			}
			sdkPub := mustSDKKey(t, tc.xi).PubKey().Bytes()
			if len(sdkPub) != PubKeySize {
				t.Fatalf("sdk pub length = %d, want %d", len(sdkPub), PubKeySize)
			}
			if !bytes.Equal(chainpqPub, sdkPub) {
				t.Fatalf("keygen parity mismatch: chainpq pub != sdk pub for %s", tc.name)
			}
		})
	}
}

// crossVerifyMessages are a handful of distinct payloads exercised in both
// cross-verification directions.
var crossVerifyMessages = []struct {
	name string
	msg  []byte
}{
	{"empty", []byte{}},
	{"short", []byte("chainpq")},
	{"binary", []byte{0x00, 0xff, 0x10, 0x20, 0x7f, 0x80}},
	{"long", bytes.Repeat([]byte("pqhd-v0.1.0/"), 64)},
}

// TestCrossVerifyDirectionA signs with chainpq (randomized) and verifies with
// the Cosmos SDK verifier via VerifyWithCosmos. It must hold for every xi and
// every message.
func TestCrossVerifyDirectionA(t *testing.T) {
	t.Parallel()
	for _, tc := range loadXiCases(t) {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			key := mustChainpqKey(t, tc.xi)
			pub := key.PublicKey()
			for _, m := range crossVerifyMessages {
				m := m
				sig, err := key.Sign(m.msg, nil)
				if err != nil {
					t.Fatalf("%s: chainpq Sign: %v", m.name, err)
				}
				if len(sig) != SignatureSize {
					t.Fatalf("%s: sig length = %d, want %d", m.name, len(sig), SignatureSize)
				}
				if err := VerifyWithCosmos(pub, m.msg, sig); err != nil {
					t.Fatalf("%s: SDK rejected a valid chainpq signature: %v", m.name, err)
				}
			}
		})
	}
}

// TestCrossVerifyDirectionB signs with the Cosmos SDK (SignFromSeed,
// deterministic) and verifies with chainpq via signature.Verify(derivation.MLDSA65, …). The
// returned signature is 3309 bytes and the returned public key is 1952 bytes.
func TestCrossVerifyDirectionB(t *testing.T) {
	t.Parallel()
	for _, tc := range loadXiCases(t) {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for _, m := range crossVerifyMessages {
				m := m
				sig, pub, err := SignFromSeed(tc.xi, m.msg)
				if err != nil {
					t.Fatalf("%s: SignFromSeed: %v", m.name, err)
				}
				if len(sig) != SignatureSize {
					t.Fatalf("%s: sig length = %d, want %d", m.name, len(sig), SignatureSize)
				}
				if len(pub) != PubKeySize {
					t.Fatalf("%s: pub length = %d, want %d", m.name, len(pub), PubKeySize)
				}
				if err := signature.Verify(derivation.MLDSA65, pub, m.msg, sig, nil); err != nil {
					t.Fatalf("%s: chainpq rejected a valid SDK signature: %v", m.name, err)
				}
				// The SDK-returned public key matches the chainpq-derived key.
				if want := mustChainpqKey(t, tc.xi).PublicKey(); !bytes.Equal(pub, want) {
					t.Fatalf("%s: SDK pub != chainpq pub", m.name)
				}
			}
		})
	}
}

// TestConversionRoundTrips checks that ToCosmosPubKey, FromCosmosPubKey and
// PubKeyFromKey are mutually consistent and preserve the 1952 bytes, and
// that conversions copy rather than alias the caller's slice.
func TestConversionRoundTrips(t *testing.T) {
	t.Parallel()
	for _, tc := range loadXiCases(t) {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			key := mustChainpqKey(t, tc.xi)
			pub := key.PublicKey()

			// bytes -> cosmos -> bytes
			cpk, err := ToCosmosPubKey(pub)
			if err != nil {
				t.Fatalf("ToCosmosPubKey: %v", err)
			}
			back, err := FromCosmosPubKey(cpk)
			if err != nil {
				t.Fatalf("FromCosmosPubKey: %v", err)
			}
			if !bytes.Equal(back, pub) {
				t.Fatalf("round-trip bytes mismatch")
			}

			// key -> cosmos must equal bytes -> cosmos
			fromKey, err := PubKeyFromKey(key)
			if err != nil {
				t.Fatalf("PubKeyFromKey: %v", err)
			}
			if !bytes.Equal(fromKey.Key, cpk.Key) {
				t.Fatalf("PubKeyFromKey != ToCosmosPubKey")
			}
			if !bytes.Equal(fromKey.Bytes(), pub) {
				t.Fatalf("PubKeyFromKey bytes mismatch")
			}

			// Non-aliasing: mutating the source must not change the wrapped key.
			src := append([]byte(nil), pub...)
			cpk2, err := ToCosmosPubKey(src)
			if err != nil {
				t.Fatalf("ToCosmosPubKey(copy): %v", err)
			}
			src[0] ^= 0xff
			if cpk2.Key[0] == src[0] {
				t.Fatalf("ToCosmosPubKey aliased the caller slice")
			}
			out, err := FromCosmosPubKey(cpk2)
			if err != nil {
				t.Fatalf("FromCosmosPubKey(copy): %v", err)
			}
			out[0] ^= 0xff
			if cpk2.Key[0] == out[0] {
				t.Fatalf("FromCosmosPubKey aliased the stored key")
			}
		})
	}
}

// TestNegativeTamper proves that a tampered message or signature is rejected by
// BOTH engines, and a wrong public key fails verification.
func TestNegativeTamper(t *testing.T) {
	t.Parallel()
	cases := loadXiCases(t)
	xi := cases[0].xi
	otherPub := mustChainpqKey(t, cases[1].xi).PublicKey()

	key := mustChainpqKey(t, xi)
	pub := key.PublicKey()
	msg := []byte("transfer 10 atom")
	sig, err := key.Sign(msg, nil)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	// Sanity: untampered signature verifies in both engines.
	if err := VerifyWithCosmos(pub, msg, sig); err != nil {
		t.Fatalf("baseline SDK verify failed: %v", err)
	}
	if err := signature.Verify(derivation.MLDSA65, pub, msg, sig, nil); err != nil {
		t.Fatalf("baseline chainpq verify failed: %v", err)
	}

	t.Run("tampered-message", func(t *testing.T) {
		t.Parallel()
		bad := append([]byte(nil), msg...)
		bad[0] ^= 0x01
		if err := VerifyWithCosmos(pub, bad, sig); !errors.Is(err, ErrVerification) {
			t.Fatalf("SDK verify of a tampered message = %v, want ErrVerification", err)
		}
		if err := signature.Verify(derivation.MLDSA65, pub, bad, sig, nil); err == nil {
			t.Fatalf("chainpq accepted a tampered message")
		}
	})

	t.Run("tampered-signature", func(t *testing.T) {
		t.Parallel()
		bad := append([]byte(nil), sig...)
		bad[len(bad)-1] ^= 0x01
		if err := VerifyWithCosmos(pub, msg, bad); !errors.Is(err, ErrVerification) {
			t.Fatalf("SDK verify of a tampered signature = %v, want ErrVerification", err)
		}
		if err := signature.Verify(derivation.MLDSA65, pub, msg, bad, nil); err == nil {
			t.Fatalf("chainpq accepted a tampered signature")
		}
	})

	t.Run("wrong-pubkey", func(t *testing.T) {
		t.Parallel()
		if err := VerifyWithCosmos(otherPub, msg, sig); !errors.Is(err, ErrVerification) {
			t.Fatalf("SDK verify under the wrong key = %v, want ErrVerification", err)
		}
		if err := signature.Verify(derivation.MLDSA65, otherPub, msg, sig, nil); err == nil {
			t.Fatalf("chainpq accepted a signature under the wrong key")
		}
	})
}

// TestErrorSentinels covers every documented error path with the exact sentinel.
func TestErrorSentinels(t *testing.T) {
	t.Parallel()
	valid := mustChainpqKey(t, loadXiCases(t)[0].xi).PublicKey()

	t.Run("ToCosmosPubKey-short", func(t *testing.T) {
		t.Parallel()
		if _, err := ToCosmosPubKey(valid[:PubKeySize-1]); !errors.Is(err, ErrInvalidPubKey) {
			t.Fatalf("got %v, want ErrInvalidPubKey", err)
		}
	})
	t.Run("ToCosmosPubKey-long", func(t *testing.T) {
		t.Parallel()
		if _, err := ToCosmosPubKey(append(append([]byte(nil), valid...), 0x00)); !errors.Is(err, ErrInvalidPubKey) {
			t.Fatalf("got %v, want ErrInvalidPubKey", err)
		}
	})
	t.Run("ToCosmosPubKey-nil", func(t *testing.T) {
		t.Parallel()
		if _, err := ToCosmosPubKey(nil); !errors.Is(err, ErrInvalidPubKey) {
			t.Fatalf("got %v, want ErrInvalidPubKey", err)
		}
	})
	t.Run("PubKeyFromKey-nil", func(t *testing.T) {
		t.Parallel()
		if _, err := PubKeyFromKey(nil); !errors.Is(err, ErrNilKey) {
			t.Fatalf("got %v, want ErrNilKey", err)
		}
	})
	t.Run("FromCosmosPubKey-nil", func(t *testing.T) {
		t.Parallel()
		if _, err := FromCosmosPubKey(nil); !errors.Is(err, ErrNilPubKey) {
			t.Fatalf("got %v, want ErrNilPubKey", err)
		}
	})
	t.Run("FromCosmosPubKey-badlen", func(t *testing.T) {
		t.Parallel()
		if _, err := FromCosmosPubKey(&sdkmldsa.PubKey{Key: []byte{0x01, 0x02}}); !errors.Is(err, ErrInvalidPubKey) {
			t.Fatalf("got %v, want ErrInvalidPubKey", err)
		}
	})
	t.Run("VerifyWithCosmos-badpub", func(t *testing.T) {
		t.Parallel()
		if err := VerifyWithCosmos(valid[:10], []byte("m"), make([]byte, SignatureSize)); !errors.Is(err, ErrInvalidPubKey) {
			t.Fatalf("got %v, want ErrInvalidPubKey", err)
		}
	})
	t.Run("VerifyWithCosmos-invalid-sig", func(t *testing.T) {
		t.Parallel()
		// A well-formed public key with a wrong (but correct-length) signature
		// must report ErrVerification, never a nil error. This is the regression
		// guard for the error-only convention: a caller testing only err must not
		// treat a rejected signature as valid.
		if err := VerifyWithCosmos(valid, []byte("m"), make([]byte, SignatureSize)); !errors.Is(err, ErrVerification) {
			t.Fatalf("got %v, want ErrVerification", err)
		}
	})
	t.Run("SignFromSeed-badseed", func(t *testing.T) {
		t.Parallel()
		if _, _, err := SignFromSeed([]byte{0x01, 0x02, 0x03}, []byte("m")); err == nil {
			t.Fatalf("SignFromSeed accepted a short seed")
		}
	})
}

// TestDeterminismControl asserts the engine distinction explicitly: the Cosmos
// SDK signer (SignFromSeed) is deterministic — same xi+msg yields identical
// signature bytes — while chainpq's signer is randomized — two signatures over
// the same input differ — yet BOTH signatures verify under both engines.
func TestDeterminismControl(t *testing.T) {
	t.Parallel()
	xi := loadXiCases(t)[0].xi
	msg := []byte("determinism control vector")

	// SDK: deterministic.
	sig1, pub1, err := SignFromSeed(xi, msg)
	if err != nil {
		t.Fatalf("SignFromSeed #1: %v", err)
	}
	sig2, pub2, err := SignFromSeed(xi, msg)
	if err != nil {
		t.Fatalf("SignFromSeed #2: %v", err)
	}
	if !bytes.Equal(sig1, sig2) {
		t.Fatalf("SDK signatures differ: expected deterministic signing")
	}
	if !bytes.Equal(pub1, pub2) {
		t.Fatalf("SDK public keys differ across calls")
	}

	// chainpq: randomized.
	key := mustChainpqKey(t, xi)
	csig1, err := key.Sign(msg, nil)
	if err != nil {
		t.Fatalf("chainpq Sign #1: %v", err)
	}
	csig2, err := key.Sign(msg, nil)
	if err != nil {
		t.Fatalf("chainpq Sign #2: %v", err)
	}
	if bytes.Equal(csig1, csig2) {
		t.Fatalf("chainpq signatures identical: expected randomized signing")
	}

	// Both randomized chainpq signatures verify under the SDK engine.
	for i, s := range [][]byte{csig1, csig2} {
		if err := VerifyWithCosmos(pub1, msg, s); err != nil {
			t.Fatalf("chainpq sig #%d failed SDK verify: %v", i+1, err)
		}
	}
	// The deterministic SDK signature verifies under chainpq.
	if err := signature.Verify(derivation.MLDSA65, pub1, msg, sig1, nil); err != nil {
		t.Fatalf("SDK sig failed chainpq verify: %v", err)
	}
}

// TestVerifyWithCosmosRejectsWrongLengthSignature proves a signature whose
// length is not SignatureSize is rejected as ErrVerification, without panicking,
// before it reaches the SDK verifier (A6).
func TestVerifyWithCosmosRejectsWrongLengthSignature(t *testing.T) {
	t.Parallel()
	tc := loadXiCases(t)[0]
	msg := []byte("length-check")
	sig, pub, err := SignFromSeed(tc.xi, msg)
	if err != nil {
		t.Fatalf("SignFromSeed: %v", err)
	}
	if err := VerifyWithCosmos(pub, msg, sig); err != nil {
		t.Fatalf("valid signature unexpectedly rejected: %v", err)
	}
	for _, n := range []int{0, SignatureSize - 1, SignatureSize + 1} {
		if err := VerifyWithCosmos(pub, msg, make([]byte, n)); !errors.Is(err, ErrVerification) {
			t.Fatalf("len %d: err = %v, want ErrVerification", n, err)
		}
	}
}
