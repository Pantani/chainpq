package sui_test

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
	"github.com/Pantani/chainpq/adapters/sui"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/signature"
)

// nativeVectorFile is the adapter's pinned Sui vector set (address cases from the
// Sui CLI keystore; see its PROVENANCE.json).
const nativeVectorFile = "testdata/sui-mainnet-v1.85.3/vectors.json"

// addressVectors mirrors the address_cases this suite consumes.
type addressVectors struct {
	AddressCases []struct {
		SuiPrivKey string `json:"suiprivkey"`
		Address    string `json:"address"`
	} `json:"address_cases"`
}

// TransactionDigest goldens, computed OUTSIDE this package with
// python3 -I and hashlib.blake2b(digest_size=32) from the documented layout
// digest = blake2b_256(intent[0,0,0] || txDataBCS). They are fixed constants and
// do not depend on the implementation under test. txDataBCS is an OPAQUE example
// blob, not a decoded Sui TransactionData; the construction is what is pinned.
const (
	goldenDigestEmpty     = "ab29e6dc16755d0071eba349ebda225d15e4f910cb474549c47e95cb85ecc4d6"
	goldenDigestExample16 = "a59d6a9cb707213e1670d9cb3b6db33e35efbbb62bbe08285ccbe090c68fc686"
	exampleTxDataBCS      = "deadbeefcafebabe0011223344556677"
)

// bech32Payload decodes the data part of a bech32 string to 8-bit bytes without
// verifying the checksum: the test cross-checks the decoded seed against
// chainpq's own derivation, a stronger end-to-end check than the checksum.
func bech32Payload(t *testing.T, s string) []byte {
	t.Helper()
	const charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	i := strings.LastIndexByte(s, '1')
	if i < 0 || len(s)-i-1 < 6 {
		t.Fatalf("not a bech32 string: %q", s)
	}
	var acc, bits uint
	var out []byte
	for _, c := range s[i+1 : len(s)-6] {
		v := strings.IndexRune(charset, c)
		if v < 0 {
			t.Fatalf("bad bech32 char %q", c)
		}
		acc = acc<<5 | uint(v)
		bits += 5
		if bits >= 8 {
			bits -= 8
			out = append(out, byte(acc>>bits))
		}
	}
	return out
}

// keyFromSuiPrivKey decodes a suiprivkey (flag 0x07 || 32-byte seed) and rebuilds
// the ML-DSA-65 signing key from that seed, the same seed Sui's keystore holds.
func keyFromSuiPrivKey(t *testing.T, suiprivkey string) *signature.Key {
	t.Helper()
	blob := bech32Payload(t, suiprivkey)
	if len(blob) != 1+32 || blob[0] != sui.SchemeFlagMLDSA65 {
		t.Fatalf("suiprivkey shape len=%d flag=%#x", len(blob), blob[0])
	}
	key, err := signature.NewFromSeed(derivation.MLDSA65, blob[1:])
	if err != nil {
		t.Fatalf("NewMLDSA65FromSeed: %v", err)
	}
	return key
}

func loadAddressVectors(t *testing.T) addressVectors {
	t.Helper()
	raw, err := os.ReadFile(filepath.Clean(nativeVectorFile))
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var v addressVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	if len(v.AddressCases) != 3 {
		t.Fatalf("expected 3 address cases, got %d", len(v.AddressCases))
	}
	return v
}

// --- Address: parity with the Sui CLI keystore ------------------------------

// TestNativeAddressVectors is the Sui parity proof for the native address: for
// each pinned case the adapter rebuilds the key from the suiprivkey seed and
// AddressHex(pubkey) equals the Sui-CLI address. Sui's stack shares no code with
// chainpq, so a match is independent evidence the 0x07 address definition is right.
func TestNativeAddressVectors(t *testing.T) {
	t.Parallel()
	v := loadAddressVectors(t)
	for _, c := range v.AddressCases {
		key := keyFromSuiPrivKey(t, c.SuiPrivKey)
		got, err := sui.AddressHex(key.PublicKey())
		if err != nil {
			t.Fatalf("AddressHex: %v", err)
		}
		if got != c.Address {
			t.Fatalf("AddressHex = %s, want %s", got, c.Address)
		}
		raw, err := sui.Address(key.PublicKey())
		if err != nil {
			t.Fatalf("Address: %v", err)
		}
		if "0x"+hex.EncodeToString(raw[:]) != c.Address {
			t.Fatalf("Address bytes %x do not match %s", raw, c.Address)
		}
	}
}

func TestNativeAddressBadKey(t *testing.T) {
	t.Parallel()
	for _, n := range []int{0, sui.PubKeySize - 1, sui.PubKeySize + 1} {
		if _, err := sui.Address(make([]byte, n)); !errors.Is(err, chainpq.ErrInvalidPublicKey) {
			t.Fatalf("Address(%d bytes) err = %v, want ErrInvalidPublicKey", n, err)
		}
		if _, err := sui.AddressHex(make([]byte, n)); !errors.Is(err, chainpq.ErrInvalidPublicKey) {
			t.Fatalf("AddressHex(%d bytes) err = %v, want ErrInvalidPublicKey", n, err)
		}
	}
}

// --- TransactionDigest ------------------------------------------------------

func TestTransactionDigestGolden(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name, txHex, want string
	}{
		{"empty", "", goldenDigestEmpty},
		{"example16", exampleTxDataBCS, goldenDigestExample16},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			tx, err := hex.DecodeString(c.txHex)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			got := sui.TransactionDigest(tx)
			if hex.EncodeToString(got[:]) != c.want {
				t.Fatalf("TransactionDigest(%s) = %x, want %s", c.name, got, c.want)
			}
		})
	}
}

func TestTransactionDigestDomainSeparation(t *testing.T) {
	t.Parallel()
	base := sui.TransactionDigest([]byte("tx-one"))
	other := sui.TransactionDigest([]byte("tx-two"))
	if base == other {
		t.Fatal("distinct txDataBCS produced the same digest")
	}
	if len(base) != 32 {
		t.Fatalf("digest length = %d, want 32", len(base))
	}
}

// --- SerializeSignature / ParseSignature ------------------------------------

func TestSerializeParseRoundTrip(t *testing.T) {
	t.Parallel()
	sig := bytes.Repeat([]byte{0xAB}, sui.SignatureSize)
	pub := bytes.Repeat([]byte{0xCD}, sui.PubKeySize)
	env, err := sui.SerializeSignature(sig, pub)
	if err != nil {
		t.Fatalf("SerializeSignature: %v", err)
	}
	if len(env) != sui.EnvelopeSize {
		t.Fatalf("envelope length = %d, want %d", len(env), sui.EnvelopeSize)
	}
	if env[0] != sui.SchemeFlagMLDSA65 {
		t.Fatalf("flag byte = %#x, want %#x", env[0], sui.SchemeFlagMLDSA65)
	}
	gotSig, gotPub, err := sui.ParseSignature(env)
	if err != nil {
		t.Fatalf("ParseSignature: %v", err)
	}
	if !bytes.Equal(gotSig, sig) || !bytes.Equal(gotPub, pub) {
		t.Fatal("round-trip did not preserve signature/public key")
	}
}

func TestSerializeSignatureBadLengths(t *testing.T) {
	t.Parallel()
	goodSig := make([]byte, sui.SignatureSize)
	goodPub := make([]byte, sui.PubKeySize)
	if _, err := sui.SerializeSignature(make([]byte, sui.SignatureSize-1), goodPub); !errors.Is(err, sui.ErrInvalidSignature) {
		t.Fatalf("short sig err = %v, want ErrInvalidSignature", err)
	}
	if _, err := sui.SerializeSignature(goodSig, make([]byte, sui.PubKeySize+1)); !errors.Is(err, sui.ErrInvalidPubKey) {
		t.Fatalf("long pub err = %v, want ErrInvalidPubKey", err)
	}
}

func TestParseSignatureBadEnvelope(t *testing.T) {
	t.Parallel()
	good := make([]byte, sui.EnvelopeSize)
	good[0] = sui.SchemeFlagMLDSA65
	t.Run("short", func(t *testing.T) {
		t.Parallel()
		if _, _, err := sui.ParseSignature(good[:sui.EnvelopeSize-1]); !errors.Is(err, sui.ErrInvalidEnvelope) {
			t.Fatalf("err = %v, want ErrInvalidEnvelope", err)
		}
	})
	t.Run("wrong-flag", func(t *testing.T) {
		t.Parallel()
		bad := append([]byte(nil), good...)
		bad[0] = 0x00
		if _, _, err := sui.ParseSignature(bad); !errors.Is(err, sui.ErrInvalidEnvelope) {
			t.Fatalf("err = %v, want ErrInvalidEnvelope", err)
		}
	})
}

// --- SignTransaction / VerifyTransaction ------------------------------------

func TestSignVerifyTransactionRoundTrip(t *testing.T) {
	t.Parallel()
	key := keyFromXi(t, loadXis(t)[0])
	tx := []byte("opaque-bcs-transaction-data")
	env, err := sui.SignTransaction(key, tx)
	if err != nil {
		t.Fatalf("SignTransaction: %v", err)
	}
	if len(env) != sui.EnvelopeSize {
		t.Fatalf("envelope length = %d, want %d", len(env), sui.EnvelopeSize)
	}
	if err := sui.VerifyTransaction(tx, env); err != nil {
		t.Fatalf("VerifyTransaction: %v", err)
	}
	// Envelope carries the signer's public key.
	_, gotPub, err := sui.ParseSignature(env)
	if err != nil {
		t.Fatalf("ParseSignature: %v", err)
	}
	if !bytes.Equal(gotPub, key.PublicKey()) {
		t.Fatal("envelope public key != signer public key")
	}
}

func TestSignTransactionRandomized(t *testing.T) {
	t.Parallel()
	key := keyFromXi(t, loadXis(t)[0])
	tx := []byte("opaque-bcs")
	a, err := sui.SignTransaction(key, tx)
	if err != nil {
		t.Fatalf("sign a: %v", err)
	}
	b, err := sui.SignTransaction(key, tx)
	if err != nil {
		t.Fatalf("sign b: %v", err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("two signatures over the same key+tx are byte-identical; signing is not hedged")
	}
	if err := sui.VerifyTransaction(tx, a); err != nil {
		t.Fatalf("verify a: %v", err)
	}
	if err := sui.VerifyTransaction(tx, b); err != nil {
		t.Fatalf("verify b: %v", err)
	}
}

func TestVerifyTransactionTamper(t *testing.T) {
	t.Parallel()
	key := keyFromXi(t, loadXis(t)[0])
	tx := []byte("opaque-bcs")
	env, err := sui.SignTransaction(key, tx)
	if err != nil {
		t.Fatalf("SignTransaction: %v", err)
	}
	t.Run("tampered-txdata", func(t *testing.T) {
		t.Parallel()
		if err := sui.VerifyTransaction([]byte("opaque-bcs!"), env); !errors.Is(err, chainpq.ErrVerification) {
			t.Fatalf("err = %v, want ErrVerification", err)
		}
	})
	t.Run("tampered-signature", func(t *testing.T) {
		t.Parallel()
		bad := append([]byte(nil), env...)
		bad[1] ^= 0x01
		if err := sui.VerifyTransaction(tx, bad); !errors.Is(err, chainpq.ErrVerification) {
			t.Fatalf("err = %v, want ErrVerification", err)
		}
	})
	t.Run("malformed-envelope", func(t *testing.T) {
		t.Parallel()
		if err := sui.VerifyTransaction(tx, env[:10]); !errors.Is(err, sui.ErrInvalidEnvelope) {
			t.Fatalf("err = %v, want ErrInvalidEnvelope", err)
		}
	})
}

func TestSignTransactionErrors(t *testing.T) {
	t.Parallel()
	t.Run("nil-key", func(t *testing.T) {
		t.Parallel()
		if _, err := sui.SignTransaction(nil, nil); !errors.Is(err, sui.ErrNilKey) {
			t.Fatalf("err = %v, want ErrNilKey", err)
		}
	})
	t.Run("wrong-scheme", func(t *testing.T) {
		t.Parallel()
		xi := loadXis(t)[0]
		key, err := signature.NewFromSeed(derivation.MLDSA44, xi)
		if err != nil {
			t.Fatalf("NewFromSeed: %v", err)
		}
		if _, err := sui.SignTransaction(key, nil); !errors.Is(err, chainpq.ErrUnsupportedScheme) {
			t.Fatalf("err = %v, want ErrUnsupportedScheme", err)
		}
	})
}

// --- Real-Sui vector capture (pending) --------------------------------------

// TestRealSuiVectorPending is a deliberately SKIPPED placeholder that records
// the one open assurance gap for this adapter and the exact, turnkey procedure
// to close it. It asserts nothing yet: the native single-key 0x07 envelope, the
// TransactionDigest preimage, and the upgraded-multisig 0x03 wire blob are
// currently checked only against an independent Go reimplementation of the
// pinned Sui layout using SYNTHETIC keys/signatures (see the goldens in this
// file and native_multisig_test.go, and the "not_verified" list in
// testdata/sui-mainnet-v1.85.3/PROVENANCE.json). A misread BCS enum tag, field
// order, or bitmap width would therefore pass the whole suite. Only bytes
// emitted by Sui's own tooling can ground these formats in a second,
// independent implementation.
//
// Why it is still skipped: producing those bytes requires CLIENT-SIDE signing
// with an ML-DSA-65 key — a Sui RPC node never signs for you, and
// dryRunTransactionBlock / executeTransactionBlock only consume an
// already-signed envelope. So a real vector can only come from the Sui CLI
// keytool (or a Sui SDK that supports scheme 0x07). The exact pinned release,
// sui-mainnet-v1.85.3 (macos-arm64), was confirmed to carry ML-DSA-65 keytool
// support (SignatureScheme value-enum "Ed25519 Secp256k1 Secp256r1 MLDSA65",
// bech32 "suiprivkey" export, fastcrypto rev a58b298 matching PROVENANCE), but
// executing that freshly downloaded binary was not permitted in the capture
// environment, so no real bytes were obtained here.
//
// Turnkey capture procedure (run with the pinned sui-mainnet-v1.85.3 CLI):
//
//  1. Generate an ML-DSA-65 key, then import it into the keystore so the
//     signing step can find it. In this pinned CLI `keytool generate` only
//     writes a standalone `<addr>.key` file and prints the mnemonic — it does
//     NOT populate sui.keystore, and `keytool sign` resolves `--address` only
//     against the keystore. So two commands are needed:
//     `sui keytool generate mldsa65`  (note the printed address; the suiprivkey
//     is bech32 of 0x07||32-byte seed — the same seed keyFromSuiPrivKey already
//     decodes for the address vectors)
//     `sui keytool import --alias v1853 "<mnemonic printed by generate>" mldsa65`
//     (treat the mnemonic as secret; default path m/94'/784'/0'/0'/0'). Then
//     sign with `--address <addr>` or `--address v1853`.
//  2. Single-key envelope + digest: sign opaque BCS TransactionData bytes
//     `sui keytool sign --address <addr> --data <base64(txDataBCS)>` and record
//     the emitted suiSignature (base64 of the 5262-byte 0x07||sig||pubkey
//     envelope) and the reported transaction digest.
//  3. Multisig 0x03 blob: build a weighted MultiSigPublicKey over >=2 generated
//     mldsa65 keys with `sui keytool multi-sig-address`, sign the same tx with
//     each member, then `sui keytool multi-sig-combine-partial-sig` to get the
//     on-wire 0x03 signature, and record it with the member pubkeys/weights,
//     threshold, and the reported multisig address.
//  4. Pin the captured bytes under testdata/sui-mainnet-v1.85.3/ (extend
//     vectors.json, or add a real_vectors.json — the latter also requires
//     bumping pinnedFileCount in provenance_test.go, since TestPinnedFileDigests
//     enforces an exact file count; extending vectors.json does not), add its
//     SHA-256 to PROVENANCE.json "files" (TestPinnedFileDigests enforces this),
//     and record the tool/version/command in PROVENANCE.
//  5. Replace this skip with assertions:
//     - sui.TransactionDigest(txDataBCS) == Sui's reported digest;
//     - sui.VerifyTransaction(txDataBCS, envelope) == nil, sui.ParseSignature
//     splits to the captured sig/pubkey, and sui.AddressHex(pubkey) == addr;
//     - the rebuilt sui.MultisigPublicKey.AddressHex() == the captured multisig
//     address, mpk.Bytes() matches, and mpk.VerifyTransaction(txDataBCS,
//     blob) == nil against the captured 0x03 blob.
//  6. Flip the matching PROVENANCE "not_verified" entries (the "checked against
//     an independent reimplementation ... no on-chain artifact was captured"
//     and "synthetic ... member keys and signatures" items; also the "No
//     cross-check against a live Sui wallet or RPC" item if captured via RPC)
//     into "confirmed".
func TestRealSuiVectorPending(t *testing.T) {
	t.Parallel()
	t.Skip("real Sui-produced ML-DSA-65 vector not yet captured; see this test's doc comment for the turnkey procedure and PROVENANCE.json not_verified list")
}

// --- Secret hygiene ----------------------------------------------------------

func TestNativeSecretHygiene(t *testing.T) {
	t.Parallel()
	xi := loadXis(t)[0]
	key := keyFromXi(t, xi)
	env, err := sui.SignTransaction(key, []byte("tx"))
	if err != nil {
		t.Fatalf("SignTransaction: %v", err)
	}
	// The envelope is public material only (flag + signature + public key); the
	// secret xi must not appear anywhere in it.
	if bytes.Contains(env, xi) {
		t.Fatal("envelope contains the xi seed")
	}
	if !strings.Contains(strings.ToLower(key.String()), "redacted") {
		t.Fatalf("key String() = %q, expected a redacted form", key.String())
	}
}
