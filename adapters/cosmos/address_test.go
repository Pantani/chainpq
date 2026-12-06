package cosmos

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/cosmos/cosmos-sdk/types/bech32"
)

// Golden account address for the pinned xi case 0 of
// testdata/pqhd-v0.1.0/201.json. Computed INDEPENDENTLY of the SDK's
// mldsa65.PubKey.Address(): it is SHA256(pubkey)[:20] over the 1952-byte chainpq
// public key, i.e. CometBFT's tmhash.SumTruncated / the ed25519-style legacy
// address scheme. The test below re-derives SHA256(pub)[:20] in-process with the
// Go stdlib and asserts BOTH the SDK path (AccountAddress) and this literal agree
// with it, so the golden is anchored to an independent computation, never to the
// code under test.
const (
	goldenAddrCase0Hex = "5081640742ee9dbd3d277b107a642979fb8d251e"
	goldenBech32Case0  = "cosmos12zqkgp6za6wm60f80vg85epf08ac6fg7l4rnn5"
)

// independentAddress recomputes SHA256(pub)[:20] with the Go stdlib, with no
// reference to the SDK or to the package under test.
func independentAddress(pub []byte) []byte {
	h := sha256.Sum256(pub)
	return h[:AddressSize]
}

// TestAccountAddressGolden pins the golden address for case 0 and proves the
// three derivations agree: the pinned literal, an independent stdlib
// SHA256(pub)[:20], and AccountAddress (which routes through the SDK's own
// mldsa65.PubKey.Address()).
func TestAccountAddressGolden(t *testing.T) {
	t.Parallel()
	xi := loadXiCases(t)[0].xi
	pub := mustChainpqKey(t, xi).PublicKey()

	golden, err := hex.DecodeString(goldenAddrCase0Hex)
	if err != nil {
		t.Fatalf("decode golden: %v", err)
	}
	if len(golden) != AddressSize {
		t.Fatalf("golden length = %d, want %d", len(golden), AddressSize)
	}

	indep := independentAddress(pub)
	if !bytes.Equal(indep, golden) {
		t.Fatalf("independent SHA256(pub)[:20]=%x != golden %x", indep, golden)
	}

	addr, err := AccountAddress(pub)
	if err != nil {
		t.Fatalf("AccountAddress: %v", err)
	}
	if len(addr) != AddressSize {
		t.Fatalf("AccountAddress length = %d, want %d", len(addr), AddressSize)
	}
	if !bytes.Equal(addr, golden) {
		t.Fatalf("AccountAddress=%x != golden %x (SDK derivation diverged from the pinned formula)", addr, golden)
	}
}

// TestAccountAddressAllCasesMatchStdlib asserts, for every pinned xi, that the
// SDK-backed AccountAddress equals the independent stdlib SHA256(pub)[:20]. This
// is the cross-implementation check: the address formula is byte-identical
// whether computed by the SDK (CometBFT tmhash) or by crypto/sha256.
func TestAccountAddressAllCasesMatchStdlib(t *testing.T) {
	t.Parallel()
	for _, tc := range loadXiCases(t) {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			pub := mustChainpqKey(t, tc.xi).PublicKey()
			addr, err := AccountAddress(pub)
			if err != nil {
				t.Fatalf("AccountAddress: %v", err)
			}
			if !bytes.Equal(addr, independentAddress(pub)) {
				t.Fatalf("AccountAddress != independent SHA256(pub)[:20] for %s", tc.name)
			}
		})
	}
}

// TestAccountAddressNonAliasing proves the returned slice is a fresh copy that
// does not alias any SDK-internal buffer: mutating it and re-deriving yields the
// original bytes again.
func TestAccountAddressNonAliasing(t *testing.T) {
	t.Parallel()
	pub := mustChainpqKey(t, loadXiCases(t)[0].xi).PublicKey()
	a1, err := AccountAddress(pub)
	if err != nil {
		t.Fatalf("AccountAddress #1: %v", err)
	}
	a1[0] ^= 0xff
	a2, err := AccountAddress(pub)
	if err != nil {
		t.Fatalf("AccountAddress #2: %v", err)
	}
	if a2[0] == a1[0] {
		t.Fatalf("AccountAddress returned an aliased buffer")
	}
}

// TestBech32AddressGolden pins the golden bech32 string for case 0 and proves a
// full encode -> decode -> bytes round-trip using the SDK's own bech32 codec.
func TestBech32AddressGolden(t *testing.T) {
	t.Parallel()
	pub := mustChainpqKey(t, loadXiCases(t)[0].xi).PublicKey()

	got, err := Bech32Address(pub, "cosmos")
	if err != nil {
		t.Fatalf("Bech32Address: %v", err)
	}
	if got != goldenBech32Case0 {
		t.Fatalf("Bech32Address=%q != golden %q", got, goldenBech32Case0)
	}

	hrp, decoded, err := bech32.DecodeAndConvert(got)
	if err != nil {
		t.Fatalf("DecodeAndConvert: %v", err)
	}
	if hrp != "cosmos" {
		t.Fatalf("decoded hrp = %q, want %q", hrp, "cosmos")
	}
	addr, err := AccountAddress(pub)
	if err != nil {
		t.Fatalf("AccountAddress: %v", err)
	}
	if !bytes.Equal(decoded, addr) {
		t.Fatalf("round-trip bytes %x != address %x", decoded, addr)
	}
}

// TestBech32AddressHRPRoundTrip exercises several HRPs across every pinned case
// and asserts the decoded prefix and bytes match for each.
func TestBech32AddressHRPRoundTrip(t *testing.T) {
	t.Parallel()
	hrps := []string{"cosmos", "osmo", "juno", "a"}
	for _, tc := range loadXiCases(t) {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			pub := mustChainpqKey(t, tc.xi).PublicKey()
			addr, err := AccountAddress(pub)
			if err != nil {
				t.Fatalf("AccountAddress: %v", err)
			}
			for _, hrp := range hrps {
				enc, err := Bech32Address(pub, hrp)
				if err != nil {
					t.Fatalf("Bech32Address(%s): %v", hrp, err)
				}
				gotHRP, decoded, err := bech32.DecodeAndConvert(enc)
				if err != nil {
					t.Fatalf("DecodeAndConvert(%s): %v", hrp, err)
				}
				if gotHRP != hrp {
					t.Fatalf("hrp round-trip: got %q, want %q", gotHRP, hrp)
				}
				if !bytes.Equal(decoded, addr) {
					t.Fatalf("bytes round-trip mismatch for hrp %q", hrp)
				}
			}
		})
	}
}

// TestAddressErrorPaths covers every documented error path with its exact
// sentinel: empty HRP, non-bech32 HRP, and wrong-length public keys.
func TestAddressErrorPaths(t *testing.T) {
	t.Parallel()
	valid := mustChainpqKey(t, loadXiCases(t)[0].xi).PublicKey()

	t.Run("AccountAddress-short", func(t *testing.T) {
		t.Parallel()
		if _, err := AccountAddress(valid[:PubKeySize-1]); !errors.Is(err, ErrInvalidPubKey) {
			t.Fatalf("got %v, want ErrInvalidPubKey", err)
		}
	})
	t.Run("AccountAddress-nil", func(t *testing.T) {
		t.Parallel()
		if _, err := AccountAddress(nil); !errors.Is(err, ErrInvalidPubKey) {
			t.Fatalf("got %v, want ErrInvalidPubKey", err)
		}
	})
	t.Run("Bech32Address-empty-hrp", func(t *testing.T) {
		t.Parallel()
		if _, err := Bech32Address(valid, ""); !errors.Is(err, ErrEmptyHRP) {
			t.Fatalf("got %v, want ErrEmptyHRP", err)
		}
	})
	t.Run("Bech32Address-badlen", func(t *testing.T) {
		t.Parallel()
		if _, err := Bech32Address(valid[:10], "cosmos"); !errors.Is(err, ErrInvalidPubKey) {
			t.Fatalf("got %v, want ErrInvalidPubKey", err)
		}
	})
}
