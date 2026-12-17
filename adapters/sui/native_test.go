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
	"github.com/Pantani/chainpq/multisig"
	"github.com/Pantani/chainpq/signature"
)

// nativeVectorFile is the adapter's pinned Sui vector set (address cases from the
// Sui CLI keystore plus signatures emitted by the CLI; see its PROVENANCE.json).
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
		t.Fatalf("NewFromSeed: %v", err)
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

// --- Parity with bytes emitted by the Sui CLI -------------------------------

// cliVectors mirrors the cli_* sections of vectors.json: output of the official
// Sui CLI 1.85.3 (see cli_capture in PROVENANCE.json). encoding/json decodes the
// base64 strings into the []byte fields.
type cliVectors struct {
	Single struct {
		Address   string `json:"address"`
		PublicKey []byte `json:"public_key_base64"`
		TxBytes   []byte `json:"tx_bytes"`
		Digest    []byte `json:"digest"`
		Signature []byte `json:"sui_signature"`
	} `json:"cli_single_key"`
	Multisig struct {
		Weights   []uint8  `json:"weights"`
		Threshold uint16   `json:"threshold"`
		Address   string   `json:"address"`
		TxBytes   []byte   `json:"tx_bytes"`
		Digest    []byte   `json:"digest"`
		Partials  [][]byte `json:"partial_signatures"`
		Signature []byte   `json:"multisig_signature"`
	} `json:"cli_multisig"`
}

func loadCLIVectors(t *testing.T) cliVectors {
	t.Helper()
	raw, err := os.ReadFile(filepath.Clean(nativeVectorFile))
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var v cliVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	if len(v.Single.Signature) != sui.EnvelopeSize || len(v.Multisig.Partials) != 2 {
		t.Fatalf("unexpected CLI vector shape: envelope %d bytes, %d partials", len(v.Single.Signature), len(v.Multisig.Partials))
	}
	return v
}

func requireDigest(t *testing.T, txDataBCS, want []byte) {
	t.Helper()
	got := sui.TransactionDigest(txDataBCS)
	if !bytes.Equal(got[:], want) {
		t.Fatalf("TransactionDigest = %x, Sui CLI reported %x", got, want)
	}
}

// TestSuiCLISingleKeyVector checks the digest preimage, the 0x07 envelope and the
// address against a transaction signed by the Sui CLI.
func TestSuiCLISingleKeyVector(t *testing.T) {
	t.Parallel()
	v := loadCLIVectors(t).Single
	requireDigest(t, v.TxBytes, v.Digest)
	if err := sui.VerifyTransaction(v.TxBytes, v.Signature); err != nil {
		t.Fatalf("VerifyTransaction(CLI envelope): %v", err)
	}
	sig, pub, err := sui.ParseSignature(v.Signature)
	if err != nil {
		t.Fatalf("ParseSignature: %v", err)
	}
	// The CLI prints public keys as flag || key.
	if !bytes.Equal(append([]byte{sui.SchemeFlagMLDSA65}, pub...), v.PublicKey) {
		t.Fatal("envelope public key differs from the key the CLI reported")
	}
	addr, err := sui.AddressHex(pub)
	if err != nil {
		t.Fatalf("AddressHex: %v", err)
	}
	if addr != v.Address {
		t.Fatalf("AddressHex = %s, want %s", addr, v.Address)
	}
	env, err := sui.SerializeSignature(sig, pub)
	if err != nil {
		t.Fatalf("SerializeSignature: %v", err)
	}
	if !bytes.Equal(env, v.Signature) {
		t.Fatal("SerializeSignature does not reproduce the CLI envelope")
	}
	tampered := append([]byte(nil), v.TxBytes...)
	tampered[len(tampered)-1] ^= 0x01
	if err := sui.VerifyTransaction(tampered, v.Signature); !errors.Is(err, chainpq.ErrVerification) {
		t.Fatalf("tampered tx err = %v, want ErrVerification", err)
	}
}

// cliMultisigKey rebuilds the CLI's multisig key from the pinned seeds.
func cliMultisigKey(t *testing.T, weights []uint8, threshold uint16) *sui.MultisigPublicKey {
	t.Helper()
	cases := loadAddressVectors(t).AddressCases
	if len(weights) != len(cases) {
		t.Fatalf("%d weights for %d members", len(weights), len(cases))
	}
	members := make([]sui.MultisigMember, len(cases))
	for i, c := range cases {
		members[i] = sui.MultisigMember{PublicKey: keyFromSuiPrivKey(t, c.SuiPrivKey).PublicKey(), Weight: weights[i]}
	}
	mpk, err := sui.NewMultisigPublicKey(threshold, members)
	if err != nil {
		t.Fatalf("NewMultisigPublicKey: %v", err)
	}
	return mpk
}

// TestSuiCLIMultisigVector checks the multisig address and the 0x03 blob against
// the Sui CLI: the adapter must assemble the CLI's partial signatures into the
// CLI's exact bytes, which fixes every BCS tag, field order and width.
func TestSuiCLIMultisigVector(t *testing.T) {
	t.Parallel()
	v := loadCLIVectors(t).Multisig
	requireDigest(t, v.TxBytes, v.Digest)
	mpk := cliMultisigKey(t, v.Weights, v.Threshold)
	addr, err := mpk.AddressHex()
	if err != nil {
		t.Fatalf("AddressHex: %v", err)
	}
	if addr != v.Address {
		t.Fatalf("multisig AddressHex = %s, want %s", addr, v.Address)
	}
	parts := make([]multisig.PartialSignature, len(v.Partials))
	for i, env := range v.Partials {
		sig, pub, err := sui.ParseSignature(env)
		if err != nil {
			t.Fatalf("ParseSignature(partial %d): %v", i, err)
		}
		parts[i] = multisig.PartialSignature{PublicKey: pub, Signature: sig}
	}
	blob, err := mpk.AssembleSignature(parts)
	if err != nil {
		t.Fatalf("AssembleSignature: %v", err)
	}
	if !bytes.Equal(blob, v.Signature) {
		t.Fatal("AssembleSignature does not reproduce the CLI multisig blob")
	}
	if err := mpk.VerifyTransaction(v.TxBytes, v.Signature); err != nil {
		t.Fatalf("VerifyTransaction(CLI multisig): %v", err)
	}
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

// --- PR-5: sender binding (A7) and parsed-slice copies (A9) ----------------

// TestParseSignatureReturnsCopies proves ParseSignature does not alias its
// envelope argument: mutating the envelope afterward leaves the parsed
// signature and public key unchanged (A9).
func TestParseSignatureReturnsCopies(t *testing.T) {
	t.Parallel()
	key := keyFromXi(t, loadXis(t)[0])
	env, err := sui.SignTransaction(key, []byte("tx-data"))
	if err != nil {
		t.Fatalf("SignTransaction: %v", err)
	}
	sig, pub, err := sui.ParseSignature(env)
	if err != nil {
		t.Fatalf("ParseSignature: %v", err)
	}
	sigCopy := bytes.Clone(sig)
	pubCopy := bytes.Clone(pub)
	for i := range env {
		env[i] ^= 0xff
	}
	if !bytes.Equal(sig, sigCopy) {
		t.Fatal("parsed signature aliased the envelope")
	}
	if !bytes.Equal(pub, pubCopy) {
		t.Fatal("parsed public key aliased the envelope")
	}
}

// TestVerifyTransactionFromBindsSender proves VerifyTransactionFrom rejects a
// valid signature whose signer is not the expected sender, while plain
// VerifyTransaction (self-consistency only) accepts it (A7).
func TestVerifyTransactionFromBindsSender(t *testing.T) {
	t.Parallel()
	xis := loadXis(t)
	keyA := keyFromXi(t, xis[0])
	keyB := keyFromXi(t, xis[1])
	txDataBCS := []byte("tx-data")
	env, err := sui.SignTransaction(keyA, txDataBCS)
	if err != nil {
		t.Fatalf("SignTransaction: %v", err)
	}
	senderA, err := sui.Address(keyA.PublicKey())
	if err != nil {
		t.Fatalf("Address A: %v", err)
	}
	senderB, err := sui.Address(keyB.PublicKey())
	if err != nil {
		t.Fatalf("Address B: %v", err)
	}
	if err := sui.VerifyTransactionFrom(senderA, txDataBCS, env); err != nil {
		t.Fatalf("VerifyTransactionFrom(senderA): %v", err)
	}
	if err := sui.VerifyTransactionFrom(senderB, txDataBCS, env); !errors.Is(err, chainpq.ErrVerification) {
		t.Fatalf("VerifyTransactionFrom(senderB): err = %v, want ErrVerification", err)
	}
	if err := sui.VerifyTransaction(txDataBCS, env); err != nil {
		t.Fatalf("VerifyTransaction (self-consistency): %v", err)
	}
}
