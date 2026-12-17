package sui_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/adapters/sui"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/multisig"
	"github.com/Pantani/chainpq/signature"
)

// Multisig byte-layout goldens, computed OUTSIDE this package with python3 -I
// from the pinned Sui layout (MultiSigPublicKey / MultiSig BCS and the
// Blake2b-256 multisig-address preimage; MystenLabs/sui mainnet-v1.85.3). They
// use SYNTHETIC 1952-byte member keys and SYNTHETIC 3309-byte signatures so the
// goldens test the serializer's byte layout independently of ML-DSA keygen. The
// member fills are 0x01/0x02/0x03 (weights 1/2/3, threshold 3); the assembled
// envelope signs members 0 and 2 with fills 0xAA/0xCC.
const (
	goldenMultisigPKSHA256    = "aaf71d13795664819b74e7a4eaa00bc8aa9ebe95052aac2d55f6d3efc47a899a"
	goldenMultisigAddress     = "0x6a4fa01ee21e7f85c37d9df03c67ada96d886411fff3c001ac7f2bcaa81009bd"
	goldenMultisigEnvelopeSHA = "96b82c6e5c8bdc0031a39442b604de41621a1352d5b028ccc5ffb5e8dc699f8e"
)

// syntheticMembers returns the three fixed members the layout goldens were
// computed from: 1952-byte keys filled with 0x01/0x02/0x03 and weights 1/2/3.
func syntheticMembers() []sui.MultisigMember {
	return []sui.MultisigMember{
		{PublicKey: bytes.Repeat([]byte{0x01}, sui.PubKeySize), Weight: 1},
		{PublicKey: bytes.Repeat([]byte{0x02}, sui.PubKeySize), Weight: 2},
		{PublicKey: bytes.Repeat([]byte{0x03}, sui.PubKeySize), Weight: 3},
	}
}

// realKeys builds n distinct ML-DSA-65 keys from the pinned xi vectors.
func realKeys(t *testing.T, n int) []*signature.Key {
	t.Helper()
	xis := loadXis(t)
	if len(xis) < n {
		t.Fatalf("need %d xi vectors, have %d", n, len(xis))
	}
	keys := make([]*signature.Key, n)
	for i := 0; i < n; i++ {
		keys[i] = keyFromXi(t, xis[i])
	}
	return keys
}

// equalWeightMultisig builds an n-member, threshold-t multisig from real keys.
func equalWeightMultisig(t *testing.T, keys []*signature.Key, threshold uint16) *sui.MultisigPublicKey {
	t.Helper()
	members := make([]sui.MultisigMember, len(keys))
	for i, k := range keys {
		members[i] = sui.MultisigMember{PublicKey: k.PublicKey(), Weight: 1}
	}
	mpk, err := sui.NewMultisigPublicKey(threshold, members)
	if err != nil {
		t.Fatalf("NewMultisigPublicKey: %v", err)
	}
	return mpk
}

// --- Constructor validation -------------------------------------------------

func TestNewMultisigPublicKeyErrors(t *testing.T) {
	t.Parallel()
	good := bytes.Repeat([]byte{0x01}, sui.PubKeySize)
	eleven := make([]sui.MultisigMember, sui.MaxMultisigMembers+1)
	for i := range eleven {
		pk := bytes.Repeat([]byte{byte(i + 1)}, sui.PubKeySize)
		eleven[i] = sui.MultisigMember{PublicKey: pk, Weight: 1}
	}
	tests := []struct {
		name      string
		threshold uint16
		members   []sui.MultisigMember
		want      error
	}{
		{"no-members", 1, nil, multisig.ErrNoMembers},
		{"too-many", 1, eleven, sui.ErrTooManyMembers},
		{"bad-key-len", 1, []sui.MultisigMember{{PublicKey: good[:10], Weight: 1}}, multisig.ErrInvalidMember},
		{"zero-weight", 1, []sui.MultisigMember{{PublicKey: good, Weight: 0}}, multisig.ErrInvalidMember},
		{"duplicate", 1, []sui.MultisigMember{{PublicKey: good, Weight: 1}, {PublicKey: good, Weight: 1}}, multisig.ErrDuplicateMember},
		{"threshold-zero", 0, []sui.MultisigMember{{PublicKey: good, Weight: 1}}, multisig.ErrInvalidThreshold},
		{"threshold-too-high", 2, []sui.MultisigMember{{PublicKey: good, Weight: 1}}, multisig.ErrInvalidThreshold},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := sui.NewMultisigPublicKey(tc.threshold, tc.members); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

// TestNewMultisigPublicKeyCopiesKeys confirms a caller cannot mutate stored keys.
func TestNewMultisigPublicKeyCopiesKeys(t *testing.T) {
	t.Parallel()
	pk := bytes.Repeat([]byte{0x01}, sui.PubKeySize)
	members := []sui.MultisigMember{{PublicKey: pk, Weight: 1}}
	mpk, err := sui.NewMultisigPublicKey(1, members)
	if err != nil {
		t.Fatalf("NewMultisigPublicKey: %v", err)
	}
	before := append([]byte(nil), mpk.Bytes()...)
	pk[0] ^= 0xFF // mutate the caller's slice
	if !bytes.Equal(before, mpk.Bytes()) {
		t.Fatal("mutating the caller's key changed the stored descriptor")
	}
}

// --- Byte-layout goldens ----------------------------------------------------

func TestMultisigDescriptorGolden(t *testing.T) {
	t.Parallel()
	mpk, err := sui.NewMultisigPublicKey(3, syntheticMembers())
	if err != nil {
		t.Fatalf("NewMultisigPublicKey: %v", err)
	}
	if mpk.Len() != 3 || mpk.Threshold() != 3 {
		t.Fatalf("Len=%d Threshold=%d, want 3/3", mpk.Len(), mpk.Threshold())
	}
	sum := sha256.Sum256(mpk.Bytes())
	if hex.EncodeToString(sum[:]) != goldenMultisigPKSHA256 {
		t.Fatalf("MultiSigPublicKey bytes sha256 = %x, want %s", sum, goldenMultisigPKSHA256)
	}
	addr, err := mpk.AddressHex()
	if err != nil {
		t.Fatalf("AddressHex: %v", err)
	}
	if addr != goldenMultisigAddress {
		t.Fatalf("multisig address = %s, want %s", addr, goldenMultisigAddress)
	}
}

func TestMultisigAssembleGolden(t *testing.T) {
	t.Parallel()
	members := syntheticMembers()
	mpk, err := sui.NewMultisigPublicKey(3, members)
	if err != nil {
		t.Fatalf("NewMultisigPublicKey: %v", err)
	}
	parts := []multisig.PartialSignature{
		{PublicKey: members[0].PublicKey, Signature: bytes.Repeat([]byte{0xAA}, sui.SignatureSize)},
		{PublicKey: members[2].PublicKey, Signature: bytes.Repeat([]byte{0xCC}, sui.SignatureSize)},
	}
	env, err := mpk.AssembleSignature(parts)
	if err != nil {
		t.Fatalf("AssembleSignature: %v", err)
	}
	if env[0] != sui.MultisigSchemeFlag {
		t.Fatalf("flag = %#x, want %#x", env[0], sui.MultisigSchemeFlag)
	}
	sum := sha256.Sum256(env)
	if hex.EncodeToString(sum[:]) != goldenMultisigEnvelopeSHA {
		t.Fatalf("envelope sha256 = %x, want %s", sum, goldenMultisigEnvelopeSHA)
	}
}

// --- AssembleSignature error paths ------------------------------------------

func TestAssembleSignatureErrors(t *testing.T) {
	t.Parallel()
	members := syntheticMembers()
	mpk, err := sui.NewMultisigPublicKey(3, members)
	if err != nil {
		t.Fatalf("NewMultisigPublicKey: %v", err)
	}
	goodSig := bytes.Repeat([]byte{0xAA}, sui.SignatureSize)
	stranger := bytes.Repeat([]byte{0x09}, sui.PubKeySize)
	tests := []struct {
		name  string
		parts []multisig.PartialSignature
		want  error
	}{
		{"unknown-member", []multisig.PartialSignature{{PublicKey: stranger, Signature: goodSig}}, multisig.ErrUnknownMember},
		{"duplicate-signer", []multisig.PartialSignature{
			{PublicKey: members[0].PublicKey, Signature: goodSig},
			{PublicKey: members[0].PublicKey, Signature: goodSig},
		}, multisig.ErrDuplicateMember},
		{"bad-sig-len", []multisig.PartialSignature{{PublicKey: members[0].PublicKey, Signature: goodSig[:10]}}, multisig.ErrInvalidSignature},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := mpk.AssembleSignature(tc.parts); !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

// --- SignTransactionMember --------------------------------------------------

func TestSignTransactionMemberErrors(t *testing.T) {
	t.Parallel()
	t.Run("nil-key", func(t *testing.T) {
		t.Parallel()
		if _, err := sui.SignTransactionMember(nil, nil); !errors.Is(err, sui.ErrNilKey) {
			t.Fatalf("err = %v, want ErrNilKey", err)
		}
	})
	t.Run("wrong-scheme", func(t *testing.T) {
		t.Parallel()
		key, err := signature.NewFromSeed(derivation.MLDSA87, loadXis(t)[0])
		if err != nil {
			t.Fatalf("NewFromSeed: %v", err)
		}
		if _, err := sui.SignTransactionMember(key, nil); !errors.Is(err, chainpq.ErrUnsupportedScheme) {
			t.Fatalf("err = %v, want ErrUnsupportedScheme", err)
		}
	})
}

// --- Functional k-of-n round-trip with real keys ----------------------------

func TestMultisigVerifyRoundTrip(t *testing.T) {
	t.Parallel()
	keys := realKeys(t, 3)
	mpk := equalWeightMultisig(t, keys, 2)
	tx := []byte("opaque-bcs-multisig-tx")
	p0, err := sui.SignTransactionMember(keys[0], tx)
	if err != nil {
		t.Fatalf("sign member 0: %v", err)
	}
	p2, err := sui.SignTransactionMember(keys[2], tx)
	if err != nil {
		t.Fatalf("sign member 2: %v", err)
	}
	env, err := mpk.AssembleSignature([]multisig.PartialSignature{p0, p2})
	if err != nil {
		t.Fatalf("AssembleSignature: %v", err)
	}
	if err := mpk.VerifyTransaction(tx, env); err != nil {
		t.Fatalf("VerifyTransaction (2-of-3): %v", err)
	}
}

// TestMultisigVerifyNonCanonicalCount is a true regression for the canonical
// ULEB128 check: it starts from a COMPLETE, valid 1-of-1 envelope and rewrites
// only the leading signature-count byte 0x01 into the non-canonical form
// 0x81 0x00 (which still decodes to 1). The rest of the envelope stays intact,
// so without canonicalTerminal the parser would accept it and verification would
// succeed; the fix makes it ErrMalformed.
func TestMultisigVerifyNonCanonicalCount(t *testing.T) {
	t.Parallel()
	keys := realKeys(t, 1)
	mpk := equalWeightMultisig(t, keys, 1)
	tx := []byte("non-canonical-count-tx")
	p0, err := sui.SignTransactionMember(keys[0], tx)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	env, err := mpk.AssembleSignature([]multisig.PartialSignature{p0})
	if err != nil {
		t.Fatalf("AssembleSignature: %v", err)
	}
	if err := mpk.VerifyTransaction(tx, env); err != nil {
		t.Fatalf("baseline 1-of-1 must verify: %v", err)
	}
	if env[0] != sui.MultisigSchemeFlag || env[1] != 0x01 {
		t.Fatalf("unexpected envelope prefix %#x %#x", env[0], env[1])
	}
	// Replace the one-byte count 0x01 with the non-canonical 0x81 0x00.
	bad := make([]byte, 0, len(env)+1)
	bad = append(bad, env[0], 0x81, 0x00)
	bad = append(bad, env[2:]...)
	if err := mpk.VerifyTransaction(tx, bad); !errors.Is(err, multisig.ErrMalformed) {
		t.Fatalf("err = %v, want ErrMalformed (non-canonical count)", err)
	}
}

func TestMultisigThresholdNotMet(t *testing.T) {
	t.Parallel()
	keys := realKeys(t, 3)
	mpk := equalWeightMultisig(t, keys, 2)
	tx := []byte("tx")
	p0, err := sui.SignTransactionMember(keys[0], tx)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	env, err := mpk.AssembleSignature([]multisig.PartialSignature{p0})
	if err != nil {
		t.Fatalf("AssembleSignature: %v", err)
	}
	if err := mpk.VerifyTransaction(tx, env); !errors.Is(err, multisig.ErrThresholdNotMet) {
		t.Fatalf("err = %v, want ErrThresholdNotMet", err)
	}
}

func TestMultisigVerifyTampered(t *testing.T) {
	t.Parallel()
	keys := realKeys(t, 2)
	mpk := equalWeightMultisig(t, keys, 2)
	tx := []byte("tx")
	p0, _ := sui.SignTransactionMember(keys[0], tx)
	p1, _ := sui.SignTransactionMember(keys[1], tx)
	env, err := mpk.AssembleSignature([]multisig.PartialSignature{p0, p1})
	if err != nil {
		t.Fatalf("AssembleSignature: %v", err)
	}
	t.Run("tampered-signature", func(t *testing.T) {
		t.Parallel()
		bad := append([]byte(nil), env...)
		bad[3] ^= 0x01 // flip a byte inside the first signature payload (after flag, count, tag)
		if err := mpk.VerifyTransaction(tx, bad); !errors.Is(err, chainpq.ErrVerification) {
			t.Fatalf("err = %v, want ErrVerification", err)
		}
	})
	t.Run("tampered-txdata", func(t *testing.T) {
		t.Parallel()
		if err := mpk.VerifyTransaction([]byte("tx!"), env); !errors.Is(err, chainpq.ErrVerification) {
			t.Fatalf("err = %v, want ErrVerification", err)
		}
	})
}

// --- Malformed-envelope rejection (parseSignature / reader / bitmap) ---------

func TestMultisigVerifyMalformed(t *testing.T) {
	t.Parallel()
	mpk, err := sui.NewMultisigPublicKey(3, syntheticMembers())
	if err != nil {
		t.Fatalf("NewMultisigPublicKey: %v", err)
	}
	tx := []byte("tx")
	oneSig := func(fill byte) []byte {
		b := make([]byte, 0, 3+sui.SignatureSize)
		b = append(b, sui.MultisigSchemeFlag, 0x01, 0x05)
		return append(b, bytes.Repeat([]byte{fill}, sui.SignatureSize)...)
	}
	tests := []struct {
		name string
		env  []byte
	}{
		{"empty", nil},
		{"wrong-flag", []byte{0x00}},
		{"truncated-count", []byte{sui.MultisigSchemeFlag}},
		{"zero-count", []byte{sui.MultisigSchemeFlag, 0x00}},
		{"oversized-uleb", []byte{sui.MultisigSchemeFlag, 0x80, 0x80, 0x80, 0x80}},
		{"missing-sig-tag", []byte{sui.MultisigSchemeFlag, 0x01, 0x00}},
		{"truncated-sig", append([]byte{sui.MultisigSchemeFlag, 0x01, 0x05}, 0x11)},
		{"truncated-bitmap", oneSig(0xAA)},
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := mpk.VerifyTransaction(tx, tc.env); !errors.Is(err, multisig.ErrMalformed) {
				t.Fatalf("err = %v, want ErrMalformed", err)
			}
		})
	}
}

// TestMultisigVerifyBitmapMismatch mutates a valid envelope's bitmap to exercise
// the empty-bitmap, out-of-range, and count-mismatch branches.
func TestMultisigVerifyBitmapMismatch(t *testing.T) {
	t.Parallel()
	keys := realKeys(t, 3)
	mpk := equalWeightMultisig(t, keys, 1)
	tx := []byte("tx")
	p0, _ := sui.SignTransactionMember(keys[0], tx)
	env, err := mpk.AssembleSignature([]multisig.PartialSignature{p0})
	if err != nil {
		t.Fatalf("AssembleSignature: %v", err)
	}
	// Bitmap sits after flag(1) + uleb count(1) + one sig (1 tag + SignatureSize).
	bitmapAt := 1 + 1 + (1 + sui.SignatureSize)
	set := func(v uint16) []byte {
		b := append([]byte(nil), env...)
		b[bitmapAt] = byte(v)
		b[bitmapAt+1] = byte(v >> 8)
		return b
	}
	tests := []struct {
		name   string
		bitmap uint16
	}{
		{"empty-bitmap", 0},
		{"position-beyond-members", 1 << 5}, // only 3 members exist
		{"count-mismatch", 0b11},            // 2 bits set, 1 signature present
	}
	for _, tc := range tests {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if err := mpk.VerifyTransaction(tx, set(tc.bitmap)); !errors.Is(err, multisig.ErrMalformed) {
				t.Fatalf("err = %v, want ErrMalformed", err)
			}
		})
	}
}

// TestMultisigVerifyMismatchedDescriptor confirms an envelope whose embedded
// MultiSigPublicKey differs from the verifying key is rejected.
func TestMultisigVerifyMismatchedDescriptor(t *testing.T) {
	t.Parallel()
	keys := realKeys(t, 3)
	a := equalWeightMultisig(t, keys[:2], 1)
	b := equalWeightMultisig(t, keys[1:3], 1)
	tx := []byte("tx")
	p, _ := sui.SignTransactionMember(keys[1], tx)
	env, err := a.AssembleSignature([]multisig.PartialSignature{p})
	if err != nil {
		t.Fatalf("AssembleSignature: %v", err)
	}
	if err := b.VerifyTransaction(tx, env); !errors.Is(err, multisig.ErrMalformed) {
		t.Fatalf("err = %v, want ErrMalformed", err)
	}
}

// TestMultisigNilReceiver proves the exported multisig methods guard a nil
// receiver with ErrNilMultisig instead of panicking (A8).
func TestMultisigNilReceiver(t *testing.T) {
	t.Parallel()
	var m *sui.MultisigPublicKey
	if err := m.VerifyTransaction([]byte("tx"), []byte("sig")); !errors.Is(err, sui.ErrNilMultisig) {
		t.Fatalf("VerifyTransaction: err = %v, want ErrNilMultisig", err)
	}
	if _, err := m.Address(); !errors.Is(err, sui.ErrNilMultisig) {
		t.Fatalf("Address: err = %v, want ErrNilMultisig", err)
	}
	if _, err := m.AddressHex(); !errors.Is(err, sui.ErrNilMultisig) {
		t.Fatalf("AddressHex: err = %v, want ErrNilMultisig", err)
	}
	if _, err := m.AssembleSignature(nil); !errors.Is(err, sui.ErrNilMultisig) {
		t.Fatalf("AssembleSignature: err = %v, want ErrNilMultisig", err)
	}
}
