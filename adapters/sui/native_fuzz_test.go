package sui_test

import (
	"bytes"
	"testing"

	"github.com/Pantani/chainpq/adapters/sui"
	"github.com/Pantani/chainpq/multisig"
)

// FuzzNativeTransactionDigest asserts TransactionDigest never panics on arbitrary
// transaction bytes, always returns 32 bytes, and is deterministic.
func FuzzNativeTransactionDigest(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("deadbeef"))
	f.Add(bytes.Repeat([]byte{0xAB}, 1024))
	f.Fuzz(func(t *testing.T, data []byte) {
		d1 := sui.TransactionDigest(data)
		if len(d1) != 32 {
			t.Fatalf("digest length = %d, want 32", len(d1))
		}
		if d2 := sui.TransactionDigest(data); d1 != d2 {
			t.Fatal("TransactionDigest is not deterministic")
		}
	})
}

// FuzzNativeParseSignature asserts ParseSignature never panics and that any
// envelope it accepts round-trips back to the same bytes through
// SerializeSignature.
func FuzzNativeParseSignature(f *testing.F) {
	valid := make([]byte, sui.EnvelopeSize)
	valid[0] = sui.SchemeFlagMLDSA65
	f.Add(valid)
	f.Add([]byte{})
	f.Add([]byte{sui.SchemeFlagMLDSA65})
	f.Fuzz(func(t *testing.T, data []byte) {
		sig, pub, err := sui.ParseSignature(data)
		if err != nil {
			return
		}
		if len(sig) != sui.SignatureSize || len(pub) != sui.PubKeySize {
			t.Fatalf("accepted envelope with sig=%d pub=%d", len(sig), len(pub))
		}
		got, err := sui.SerializeSignature(sig, pub)
		if err != nil {
			t.Fatalf("re-serialize failed: %v", err)
		}
		if !bytes.Equal(got, data) {
			t.Fatal("parse/serialize round-trip changed the envelope")
		}
	})
}

// FuzzNativeMultisigVerify asserts VerifyTransaction never panics on arbitrary
// envelope bytes against a fixed multisig public key.
func FuzzNativeMultisigVerify(f *testing.F) {
	members := []sui.MultisigMember{
		{PublicKey: bytes.Repeat([]byte{0x01}, sui.PubKeySize), Weight: 1},
		{PublicKey: bytes.Repeat([]byte{0x02}, sui.PubKeySize), Weight: 1},
	}
	mpk, err := sui.NewMultisigPublicKey(1, members)
	if err != nil {
		f.Fatalf("NewMultisigPublicKey: %v", err)
	}
	// A structurally valid (but unsigned) envelope as one seed.
	seed, err := mpk.AssembleSignature([]multisig.PartialSignature{
		{PublicKey: members[0].PublicKey, Signature: bytes.Repeat([]byte{0x00}, sui.SignatureSize)},
	})
	if err != nil {
		f.Fatalf("AssembleSignature: %v", err)
	}
	f.Add(seed)
	f.Add([]byte{})
	f.Add([]byte{sui.MultisigSchemeFlag, 0x01, 0x05})
	f.Fuzz(func(_ *testing.T, data []byte) {
		_ = mpk.VerifyTransaction([]byte("tx"), data)
	})
}
