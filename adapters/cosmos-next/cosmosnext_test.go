package cosmosnext

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"

	"github.com/cosmos/cosmos-sdk/types/bech32"

	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/signature"
)

// vectorsPath points from this submodule up to the pinned PQHD v0.1.0 vectors.
var vectorsPath = filepath.Join("..", "..", "testdata", "pqhd-v0.1.0", "201.json")

// Golden case-0 account address, identical to adapters/cosmos: the address
// scheme (SHA256(pub)[:20]) is byte-stable across the v0.55.1 and v0.55.2 SDKs.
const (
	goldenAddrCase0Hex = "5081640742ee9dbd3d277b107a642979fb8d251e"
	goldenBech32Case0  = "cosmos12zqkgp6za6wm60f80vg85epf08ac6fg7l4rnn5"
)

type vectorFile struct {
	Cases []struct {
		Inputs struct {
			Xi string `json:"xi"`
		} `json:"inputs"`
	} `json:"cases"`
}

type xiCase struct {
	name string
	xi   []byte
}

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
			t.Fatalf("case %d: decode xi: %v", i, err)
		}
		if len(xi) != SeedSize {
			t.Fatalf("case %d: xi length = %d, want %d", i, len(xi), SeedSize)
		}
		cases = append(cases, xiCase{name: "case-" + string(rune('0'+i)), xi: xi})
	}
	return cases
}

func mustChainpqPub(t *testing.T, xi []byte) []byte {
	t.Helper()
	k, err := signature.NewFromSeed(derivation.MLDSA65, xi)
	if err != nil {
		t.Fatalf("NewFromSeed: %v", err)
	}
	return k.PublicKey()
}

var parityMessages = []struct {
	name string
	msg  []byte
}{
	{"empty", []byte{}},
	{"short", []byte("chainpq")},
	{"binary", []byte{0x00, 0xff, 0x10, 0x7f, 0x80}},
	{"long", bytes.Repeat([]byte("pqhd-v0.1.0/"), 64)},
}

// TestLinkedSDKVersion fails unless the cosmos-sdk this test binary is linked
// against really is PinnedSDKVersion (v0.55.2). This is the honesty anchor: the
// version matrix in the docs cannot claim a release that was not actually built.
func TestLinkedSDKVersion(t *testing.T) {
	t.Parallel()
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("no build info available")
	}
	var got string
	for _, d := range bi.Deps {
		if d.Path == "github.com/cosmos/cosmos-sdk" {
			got = d.Version
			if d.Replace != nil {
				got = d.Replace.Version
			}
			break
		}
	}
	if got == "" {
		t.Fatal("cosmos-sdk not found in build deps")
	}
	if got != PinnedSDKVersion {
		t.Fatalf("linked cosmos-sdk = %q, want %q", got, PinnedSDKVersion)
	}
}

// TestKeygenParity: the same xi yields the SAME 1952-byte public key under
// chainpq (stdlib crypto/mldsa) and the v0.55.2 SDK (circl backend).
func TestKeygenParity(t *testing.T) {
	t.Parallel()
	for _, tc := range loadXiCases(t) {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			chainpqPub := mustChainpqPub(t, tc.xi)
			sdkPub, err := PubFromSeed(tc.xi)
			if err != nil {
				t.Fatalf("PubFromSeed: %v", err)
			}
			if len(sdkPub) != PubKeySize {
				t.Fatalf("sdk pub length = %d, want %d", len(sdkPub), PubKeySize)
			}
			if !bytes.Equal(chainpqPub, sdkPub) {
				t.Fatalf("keygen parity mismatch for %s", tc.name)
			}
		})
	}
}

// TestCrossVerifyDirectionA signs with chainpq (randomized) and verifies with the
// v0.55.2 SDK. Includes the empty message => empty FIPS 204 context on both sides.
func TestCrossVerifyDirectionA(t *testing.T) {
	t.Parallel()
	for _, tc := range loadXiCases(t) {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			k, err := signature.NewFromSeed(derivation.MLDSA65, tc.xi)
			if err != nil {
				t.Fatalf("NewFromSeed: %v", err)
			}
			pub := k.PublicKey()
			for _, m := range parityMessages {
				sig, err := k.Sign(m.msg, nil)
				if err != nil {
					t.Fatalf("%s: chainpq Sign: %v", m.name, err)
				}
				if len(sig) != SignatureSize {
					t.Fatalf("%s: sig length = %d, want %d", m.name, len(sig), SignatureSize)
				}
				if err := Verify(pub, m.msg, sig); err != nil {
					t.Fatalf("%s: v0.55.2 SDK rejected a valid chainpq signature: %v", m.name, err)
				}
			}
		})
	}
}

// TestCrossVerifyDirectionB signs with the v0.55.2 SDK and verifies with chainpq.
func TestCrossVerifyDirectionB(t *testing.T) {
	t.Parallel()
	for _, tc := range loadXiCases(t) {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for _, m := range parityMessages {
				sig, pub, err := SignFromSeed(tc.xi, m.msg)
				if err != nil {
					t.Fatalf("%s: SignFromSeed: %v", m.name, err)
				}
				if len(sig) != SignatureSize || len(pub) != PubKeySize {
					t.Fatalf("%s: sizes sig=%d pub=%d", m.name, len(sig), len(pub))
				}
				if err := signature.Verify(derivation.MLDSA65, pub, m.msg, sig, nil); err != nil {
					t.Fatalf("%s: chainpq rejected a valid v0.55.2 SDK signature: %v", m.name, err)
				}
				if want := mustChainpqPub(t, tc.xi); !bytes.Equal(pub, want) {
					t.Fatalf("%s: SDK pub != chainpq pub", m.name)
				}
			}
		})
	}
}

// TestTamperRejectedByBoth proves a tampered message is rejected by both engines.
func TestTamperRejectedByBoth(t *testing.T) {
	t.Parallel()
	cases := loadXiCases(t)
	k, err := signature.NewFromSeed(derivation.MLDSA65, cases[0].xi)
	if err != nil {
		t.Fatalf("NewFromSeed: %v", err)
	}
	pub := k.PublicKey()
	msg := []byte("transfer 10 atom")
	sig, err := k.Sign(msg, nil)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := Verify(pub, msg, sig); err != nil {
		t.Fatalf("baseline v0.55.2 verify failed: %v", err)
	}
	if err := signature.Verify(derivation.MLDSA65, pub, msg, sig, nil); err != nil {
		t.Fatalf("baseline chainpq verify failed: %v", err)
	}

	bad := append([]byte(nil), msg...)
	bad[0] ^= 0x01
	if err := Verify(pub, bad, sig); !errors.Is(err, ErrVerification) {
		t.Fatalf("v0.55.2 SDK verify of a tampered message = %v, want ErrVerification", err)
	}
	if err := signature.Verify(derivation.MLDSA65, pub, bad, sig, nil); err == nil {
		t.Fatalf("chainpq accepted a tampered message")
	}
}

// TestAccountAddressGolden proves the v0.55.2-derived address equals the
// golden (and the bech32 round-trips). The golden was established against v0.55.1
// and is byte-stable; v0.55.1 and v0.55.2 ship identical address derivation.
func TestAccountAddressGolden(t *testing.T) {
	t.Parallel()
	pub := mustChainpqPub(t, loadXiCases(t)[0].xi)

	golden, err := hex.DecodeString(goldenAddrCase0Hex)
	if err != nil {
		t.Fatalf("decode golden: %v", err)
	}
	addr, err := AccountAddress(pub)
	if err != nil {
		t.Fatalf("AccountAddress: %v", err)
	}
	if !bytes.Equal(addr, golden) {
		t.Fatalf("v0.55.2 AccountAddress=%x != golden %x", addr, golden)
	}

	got, err := bech32.ConvertAndEncode("cosmos", addr)
	if err != nil {
		t.Fatalf("ConvertAndEncode: %v", err)
	}
	if got != goldenBech32Case0 {
		t.Fatalf("bech32=%q != golden %q", got, goldenBech32Case0)
	}
	hrp, decoded, err := bech32.DecodeAndConvert(got)
	if err != nil {
		t.Fatalf("DecodeAndConvert: %v", err)
	}
	if hrp != "cosmos" || !bytes.Equal(decoded, addr) {
		t.Fatalf("bech32 round-trip mismatch")
	}
}

// TestErrorPaths covers the wrong-length public-key error on Verify and
// AccountAddress.
func TestErrorPaths(t *testing.T) {
	t.Parallel()
	valid := mustChainpqPub(t, loadXiCases(t)[0].xi)

	if _, err := AccountAddress(valid[:10]); !errors.Is(err, ErrInvalidPubKey) {
		t.Fatalf("AccountAddress short: got %v, want ErrInvalidPubKey", err)
	}
	if _, err := AccountAddress(nil); !errors.Is(err, ErrInvalidPubKey) {
		t.Fatalf("AccountAddress nil: got %v, want ErrInvalidPubKey", err)
	}
	if err := Verify(valid[:10], []byte("m"), make([]byte, SignatureSize)); !errors.Is(err, ErrInvalidPubKey) {
		t.Fatalf("Verify short: got %v, want ErrInvalidPubKey", err)
	}
	// A well-formed key with a wrong (correct-length) signature must report
	// ErrVerification, never a nil error — the error-only convention guard.
	if err := Verify(valid, []byte("m"), make([]byte, SignatureSize)); !errors.Is(err, ErrVerification) {
		t.Fatalf("Verify invalid-sig: got %v, want ErrVerification", err)
	}
}

// TestBadSeedRejected covers the seed-derivation error path in PubFromSeed and
// SignFromSeed: a wrong-length seed is rejected by the SDK keygen.
func TestBadSeedRejected(t *testing.T) {
	t.Parallel()
	bad := []byte{0x01, 0x02, 0x03}
	if _, err := PubFromSeed(bad); err == nil {
		t.Fatal("PubFromSeed accepted a short seed")
	}
	if _, _, err := SignFromSeed(bad, []byte("m")); err == nil {
		t.Fatal("SignFromSeed accepted a short seed")
	}
}

// TestVerifyRejectsWrongLengthSignature proves a signature whose length is not
// SignatureSize is rejected as ErrVerification, without panicking, before it
// reaches the SDK verifier (A6).
func TestVerifyRejectsWrongLengthSignature(t *testing.T) {
	t.Parallel()
	tc := loadXiCases(t)[0]
	msg := []byte("length-check")
	sig, pub, err := SignFromSeed(tc.xi, msg)
	if err != nil {
		t.Fatalf("SignFromSeed: %v", err)
	}
	if err := Verify(pub, msg, sig); err != nil {
		t.Fatalf("valid signature unexpectedly rejected: %v", err)
	}
	for _, n := range []int{0, SignatureSize - 1, SignatureSize + 1} {
		if err := Verify(pub, msg, make([]byte, n)); !errors.Is(err, ErrVerification) {
			t.Fatalf("len %d: err = %v, want ErrVerification", n, err)
		}
	}
}
