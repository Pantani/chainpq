package sui

// Native-format mode (N3). The functions in this file emit Sui's REAL native
// ML-DSA-65 artifacts, as opposed to the illustrative prototype in sui.go:
//
//   - the real Sui single-key signature envelope, flag 0x07 || signature || public
//     key (EnvelopeSize = 5262 bytes), exactly as Sui's MLDSA65SuiSignature packs
//     it (crates/sui-types/src/crypto.rs at tag mainnet-v1.85.3);
//   - the real intent-prefixed signing digest,
//     Blake2b-256(intent || BCS(TransactionData)); and
//   - the real Sui address, Blake2b-256(0x07 || public key).
//
// The address definition is identical to experimental/suiv1853.Address (same
// pinned mainnet-v1.85.3 release); it is recomputed here rather than imported so
// this chain-isolated adapter keeps its minimal dependency closure (importing
// suiv1853 would pull the mnemonic package and golang.org/x/text into the
// adapter module). native_test.go pins the address bytes against suiv1853's
// value so the two definitions cannot drift.
//
// # What this still is NOT
//
// This remains a VERIFIER-MODULE adapter that verifies ENTIRELY IN GO. It does
// not submit to, or depend on, a live Sui network, and it makes no on-chain
// claim; chainpq stays EXPERIMENTAL and must not protect real funds.
//
// # BCS TransactionData stays the caller's responsibility
//
// chainpq does not implement a BCS serializer for Sui's TransactionData (a large
// enum: programmable-transaction kind, commands, inputs, gas data, expiration).
// TransactionDigest and SignTransaction take the ALREADY-BCS-SERIALIZED
// TransactionData bytes — the bytes a Sui SDK or CLI produces — and compute the
// genuine per-signature digest over them. Because BCS serializes the
// IntentMessage { intent, value } struct as BCS(intent) || BCS(value) and the
// three intent fields are unit enum variants that each encode to a single byte,
// the digest preimage is exactly intent[0x00,0x00,0x00] || txDataBCS. This keeps
// chainpq's surface to the post-quantum signature layer while staying byte-exact
// for any real transaction whose BCS bytes the caller supplies.
//
// # Signing is hedged, never deterministic
//
// Sui signs with FIPS 204 default (hedged / randomized) ML-DSA signing.
// SignTransaction therefore uses key.Sign(digest, nil), which draws fresh
// randomness per signature. Deterministic signing (signature.*SignDeterministic)
// would be a non-conformant choice for Sui and must not be substituted here.
//
// # Secret handling
//
// SignTransaction takes an already-constructed *signature.Key; chainpq
// never exports private-key bytes. The digest, public key, signature, and
// envelope this file handles are all PUBLIC. No error output carries secret
// material, and this file never logs.

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"

	"golang.org/x/crypto/blake2b"

	"github.com/Pantani/chainpq"
	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/signature"
)

const (
	// SchemeFlagMLDSA65 is Sui's signature-scheme flag byte for ML-DSA-65 (0x07),
	// the first byte of both the native address preimage and the serialized
	// signature envelope. It matches suiv1853.SchemeFlag.
	SchemeFlagMLDSA65 = 0x07

	// EnvelopeSize is the length of a Sui native ML-DSA-65 single-key signature
	// envelope: 1 flag byte + SignatureSize + PubKeySize = 1 + 3309 + 1952 = 5262.
	EnvelopeSize = 1 + SignatureSize + PubKeySize
)

// ErrInvalidEnvelope indicates a serialized signature whose length is not
// EnvelopeSize or whose leading flag byte is not SchemeFlagMLDSA65.
var ErrInvalidEnvelope = errors.New("chainpq/adapters/sui: invalid ml-dsa-65 signature envelope")

// TransactionDigest returns the 32-byte Sui per-signature signing digest for a
// transaction whose BCS-serialized TransactionData is txDataBCS:
// Blake2b-256(TransactionIntent || txDataBCS), i.e.
// Blake2b-256(bcs(IntentMessage{ intent, TransactionData })). The caller supplies
// txDataBCS from a Sui SDK/CLI; see the file doc for why chainpq does not encode
// TransactionData itself. txDataBCS and the digest are not secret.
func TransactionDigest(txDataBCS []byte) [addressSize]byte {
	buf := make([]byte, 0, intentSize+len(txDataBCS))
	buf = append(buf, TransactionIntent[:]...)
	buf = append(buf, txDataBCS...)
	return blake2b.Sum256(buf)
}

// SignTransaction computes the native Sui digest over txDataBCS, signs it with
// key using the empty FIPS 204 context and default (hedged) ML-DSA signing, and
// returns the serialized Sui signature envelope (flag 0x07 || signature ||
// public key, EnvelopeSize bytes). It returns ErrNilKey if key is nil and a
// wrapped chainpq.ErrUnsupportedScheme if key is not ML-DSA-65.
func SignTransaction(key *signature.Key, txDataBCS []byte) ([]byte, error) {
	if key == nil {
		return nil, ErrNilKey
	}
	if key.Scheme() != derivation.MLDSA65 {
		return nil, fmt.Errorf("%w: adapter requires ML-DSA-65, got %s", chainpq.ErrUnsupportedScheme, key.Scheme())
	}
	digest := TransactionDigest(txDataBCS)
	sig, err := key.Sign(digest[:], nil)
	if err != nil {
		return nil, fmt.Errorf("chainpq/adapters/sui: sign transaction: %w", err)
	}
	return SerializeSignature(sig, key.PublicKey())
}

// SerializeSignature packs a raw ML-DSA-65 signature and public key into Sui's
// native single-key signature envelope: flag 0x07 || signature || public key. It
// returns a wrapped ErrInvalidSignature or ErrInvalidPubKey if either input is
// the wrong length. The envelope carries only public material.
func SerializeSignature(sig, pub []byte) ([]byte, error) {
	if len(sig) != SignatureSize {
		return nil, fmt.Errorf("%w: want %d bytes, got %d", ErrInvalidSignature, SignatureSize, len(sig))
	}
	if len(pub) != PubKeySize {
		return nil, fmt.Errorf("%w: want %d bytes, got %d", ErrInvalidPubKey, PubKeySize, len(pub))
	}
	envelope := make([]byte, 0, EnvelopeSize)
	envelope = append(envelope, SchemeFlagMLDSA65)
	envelope = append(envelope, sig...)
	envelope = append(envelope, pub...)
	return envelope, nil
}

// ParseSignature splits a Sui native single-key ML-DSA-65 signature envelope into
// its raw signature and public key. It returns a wrapped ErrInvalidEnvelope if
// envelope is not EnvelopeSize bytes or its flag byte is not SchemeFlagMLDSA65.
// The returned slices are COPIES: mutating envelope after the call does not
// change them, and a caller may retain them safely (A9).
func ParseSignature(envelope []byte) (sig, pub []byte, err error) {
	if len(envelope) != EnvelopeSize {
		return nil, nil, fmt.Errorf("%w: want %d bytes, got %d", ErrInvalidEnvelope, EnvelopeSize, len(envelope))
	}
	if envelope[0] != SchemeFlagMLDSA65 {
		return nil, nil, fmt.Errorf("%w: flag byte %#x, want %#x", ErrInvalidEnvelope, envelope[0], SchemeFlagMLDSA65)
	}
	return bytes.Clone(envelope[1 : 1+SignatureSize]), bytes.Clone(envelope[1+SignatureSize:]), nil
}

// VerifyTransaction simulates the check a Sui verifier would perform on a native
// single-key ML-DSA-65 signature: it parses the envelope, recomputes the
// intent-prefixed digest over txDataBCS, and verifies the signature under the
// envelope's public key using the empty FIPS 204 context. It returns a wrapped
// ErrInvalidEnvelope for a malformed envelope and chainpq.ErrVerification when
// the signature does not verify. Verification happens ENTIRELY IN GO.
//
// It checks only that the envelope is SELF-CONSISTENT (the signature verifies
// under the key carried in the envelope); it does NOT bind the signer to any
// expected account. On Sui the authorized signer is the one whose
// Address(pub) equals the transaction's sender, so a caller deciding
// authorization must use VerifyTransactionFrom, which binds that sender.
func VerifyTransaction(txDataBCS, envelope []byte) error {
	sig, pub, err := ParseSignature(envelope)
	if err != nil {
		return err
	}
	digest := TransactionDigest(txDataBCS)
	return signature.Verify(derivation.MLDSA65, pub, digest[:], sig, nil)
}

// VerifyTransactionFrom is VerifyTransaction plus sender binding (A7): it
// additionally requires that the envelope's public key hashes to sender
// (Address(pub) == sender), so a valid signature from the wrong key over the
// same transaction is rejected. Use it, not VerifyTransaction, whenever the
// decision is "is this transaction authorized by this account?". It returns a
// wrapped ErrInvalidEnvelope for a malformed envelope, ErrInvalidPubKey if the
// envelope's key is the wrong length, and chainpq.ErrVerification when the
// sender does not match or the signature does not verify. Verification happens
// ENTIRELY IN GO.
func VerifyTransactionFrom(sender [addressSize]byte, txDataBCS, envelope []byte) error {
	_, pub, err := ParseSignature(envelope)
	if err != nil {
		return err
	}
	addr, err := Address(pub)
	if err != nil {
		return err
	}
	if !bytes.Equal(addr[:], sender[:]) {
		return fmt.Errorf("%w: envelope signer address %x is not the expected sender %x",
			chainpq.ErrVerification, addr, sender)
	}
	return VerifyTransaction(txDataBCS, envelope)
}

// Address returns the 32-byte native Sui address for an ML-DSA-65 public key,
// Blake2b-256(0x07 || pub). pub must be the 1952-byte FIPS 204 key or it returns
// a wrapped chainpq.ErrInvalidPublicKey. The definition matches
// experimental/suiv1853.Address (see the file doc); the public key and the
// address are not secret.
func Address(pub []byte) ([addressSize]byte, error) {
	var out [addressSize]byte
	if len(pub) != PubKeySize {
		return out, fmt.Errorf("%w: ml-dsa-65 public key must be %d bytes, got %d", chainpq.ErrInvalidPublicKey, PubKeySize, len(pub))
	}
	buf := make([]byte, 1+PubKeySize)
	buf[0] = SchemeFlagMLDSA65
	copy(buf[1:], pub)
	out = blake2b.Sum256(buf)
	return out, nil
}

// AddressHex returns the canonical "0x"-prefixed lowercase-hex native Sui address
// for an ML-DSA-65 public key. pub must be the 1952-byte FIPS 204 key or it
// returns a wrapped chainpq.ErrInvalidPublicKey.
func AddressHex(pub []byte) (string, error) {
	a, err := Address(pub)
	if err != nil {
		return "", err
	}
	return "0x" + hex.EncodeToString(a[:]), nil
}
