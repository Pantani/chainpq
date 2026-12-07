package cosmos

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/cosmos/cosmos-sdk/types/bech32"

	"github.com/Pantani/chainpq/signature"
)

// fuzzValidPub builds one valid 1952-byte chainpq ML-DSA-65 public key from a
// fixed seed. It takes testing.TB so it can run in both the fuzz setup (where
// only *testing.F is available) and inside the fuzz body.
func fuzzValidPub(tb testing.TB) []byte {
	tb.Helper()
	k, err := signature.NewMLDSA65FromSeed(bytes.Repeat([]byte{0x01}, SeedSize))
	if err != nil {
		tb.Fatalf("seed key: %v", err)
	}
	return k.PublicKey()
}

// fuzzMembers derives n distinct valid member public keys from deterministic
// seeds. The multisig-assembly fuzzer only needs a stable, valid member set to
// drive untrusted part bytes against; it does not need the pinned vectors.
func fuzzMembers(tb testing.TB, n int) [][]byte {
	tb.Helper()
	pubs := make([][]byte, n)
	for i := 0; i < n; i++ {
		seed := sha256.Sum256([]byte{byte(i), 'm'})
		k, err := signature.NewMLDSA65FromSeed(seed[:])
		if err != nil {
			tb.Fatalf("member %d: %v", i, err)
		}
		pubs[i] = k.PublicKey()
	}
	return pubs
}

// FuzzAccountAddress asserts AccountAddress never panics on any input, maps a
// wrong-length key to ErrInvalidPubKey (and never returns an address beside the
// error), and for a correct-length key produces the documented fixed 20-byte
// address that is deterministic and equal to the independent SHA256(pub)[:20]
// oracle. The corpus is seeded with blobs truncated at the length boundary so
// the bounds check runs deterministically under `go test`.
func FuzzAccountAddress(f *testing.F) {
	valid := fuzzValidPub(f)
	f.Add(valid)
	f.Add([]byte(nil))
	f.Add(valid[:0])
	f.Add(valid[:PubKeySize-1])
	f.Add(append(append([]byte(nil), valid...), 0x00))
	f.Add([]byte("short"))

	f.Fuzz(func(t *testing.T, pub []byte) {
		addr, err := AccountAddress(pub)
		if err != nil && addr != nil {
			t.Fatalf("len=%d: address %x returned alongside error %v", len(pub), addr, err)
		}
		if len(pub) != PubKeySize {
			if !errors.Is(err, ErrInvalidPubKey) {
				t.Fatalf("len=%d: got err %v, want ErrInvalidPubKey", len(pub), err)
			}
			return
		}
		if err != nil {
			t.Fatalf("valid pub rejected: %v", err)
		}
		if len(addr) != AddressSize {
			t.Fatalf("address length = %d, want %d", len(addr), AddressSize)
		}
		if !bytes.Equal(addr, independentAddress(pub)) {
			t.Fatalf("address != independent SHA256(pub)[:20]")
		}
		addr2, err := AccountAddress(pub)
		if err != nil || !bytes.Equal(addr, addr2) {
			t.Fatalf("AccountAddress not deterministic: err=%v", err)
		}
	})
}

// FuzzBech32Address fuzzes the public-key bytes under a fixed, well-formed HRP
// ("cosmos"). Fuzzing the HRP as well is deliberately avoided: the SDK bech32
// codec is lenient and not a clean bijection on unusual prefixes (it lowercases,
// and some accepted encodings fail to decode), so an HRP-fuzzed round-trip would
// assert properties of the SDK codec rather than of this adapter. With a good
// HRP the invariant is sharp: never panics; value-xor-error holds; a wrong-length
// key yields ErrInvalidPubKey and no string; and an accepted string decodes back
// to exactly the account address under the same prefix.
func FuzzBech32Address(f *testing.F) {
	valid := fuzzValidPub(f)
	f.Add(valid)
	f.Add([]byte(nil))
	f.Add(valid[:PubKeySize-1])
	f.Add(append(append([]byte(nil), valid...), 0x00))
	f.Add(valid[:10])

	const hrp = "cosmos"
	f.Fuzz(func(t *testing.T, pub []byte) {
		s, err := Bech32Address(pub, hrp)
		if (err == nil) != (s != "") {
			t.Fatalf("value-xor-error violated: s=%q err=%v", s, err)
		}
		if len(pub) != PubKeySize {
			if !errors.Is(err, ErrInvalidPubKey) {
				t.Fatalf("len=%d: got %v, want ErrInvalidPubKey", len(pub), err)
			}
			return
		}
		if err != nil {
			t.Fatalf("valid pub + good hrp rejected: %v", err)
		}
		gotHRP, decoded, derr := bech32.DecodeAndConvert(s)
		if derr != nil {
			t.Fatalf("DecodeAndConvert(%q): %v", s, derr)
		}
		if gotHRP != hrp {
			t.Fatalf("decoded hrp %q != %q", gotHRP, hrp)
		}
		addr, aerr := AccountAddress(pub)
		if aerr != nil {
			t.Fatalf("AccountAddress: %v", aerr)
		}
		if !bytes.Equal(decoded, addr) {
			t.Fatalf("bech32 round-trip bytes mismatch")
		}
	})
}

// FuzzToCosmosPubKey asserts the bytes->cosmos->bytes conversion never panics,
// rejects wrong-length input with ErrInvalidPubKey (and no key beside the
// error), round-trips a valid key byte-for-byte through FromCosmosPubKey, and
// copies rather than aliases the caller's slice.
func FuzzToCosmosPubKey(f *testing.F) {
	valid := fuzzValidPub(f)
	f.Add(valid)
	f.Add([]byte(nil))
	f.Add(valid[:PubKeySize-1])
	f.Add(append(append([]byte(nil), valid...), 0x00))

	f.Fuzz(func(t *testing.T, pub []byte) {
		cpk, err := ToCosmosPubKey(pub)
		if err != nil && cpk != nil {
			t.Fatalf("len=%d: key returned alongside error %v", len(pub), err)
		}
		if len(pub) != PubKeySize {
			if !errors.Is(err, ErrInvalidPubKey) {
				t.Fatalf("len=%d: got %v, want ErrInvalidPubKey", len(pub), err)
			}
			return
		}
		if err != nil {
			t.Fatalf("valid pub rejected: %v", err)
		}
		back, err := FromCosmosPubKey(cpk)
		if err != nil {
			t.Fatalf("FromCosmosPubKey: %v", err)
		}
		if !bytes.Equal(back, pub) {
			t.Fatalf("round-trip mismatch")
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
	})
}

// FuzzVerifyWithCosmos asserts the SDK verifier bridge never panics on untrusted
// bytes, rejects a wrong-length key with ErrInvalidPubKey and a false verdict,
// and otherwise returns a verdict with no error. Random signature bytes are
// essentially never a valid ML-DSA signature, so the point is robustness, not a
// positive verdict.
func FuzzVerifyWithCosmos(f *testing.F) {
	valid := fuzzValidPub(f)
	f.Add(valid, []byte("msg"), make([]byte, SignatureSize))
	f.Add(valid, []byte{}, []byte{})
	f.Add(valid[:10], []byte("msg"), make([]byte, SignatureSize))
	f.Add([]byte(nil), []byte(nil), []byte(nil))

	f.Fuzz(func(t *testing.T, pub, msg, sig []byte) {
		ok, err := VerifyWithCosmos(pub, msg, sig)
		if len(pub) != PubKeySize {
			if !errors.Is(err, ErrInvalidPubKey) {
				t.Fatalf("len=%d: got %v, want ErrInvalidPubKey", len(pub), err)
			}
			if ok {
				t.Fatalf("wrong-length key reported a true verdict")
			}
			return
		}
		if err != nil {
			t.Fatalf("valid-length key returned error: %v", err)
		}
	})
}

// FuzzSignVerifyBridge drives the full chainpq<->Cosmos sign/verify bridge on
// arbitrary seed material and messages. Each input is hashed to a valid 32-byte
// xi, so every iteration exercises real key generation and signing. It asserts:
// chainpq-signs / cosmos-verifies succeeds, cosmos-signs / chainpq-verifies
// succeeds, the two engines derive the same public key, and a one-bit tamper on
// either the signature or (when present) the message is rejected by both.
func FuzzSignVerifyBridge(f *testing.F) {
	f.Add([]byte("seed-material"), []byte("transfer 10 atom"))
	f.Add([]byte{}, []byte{})
	f.Add([]byte("x"), bytes.Repeat([]byte("m"), 300))

	f.Fuzz(func(t *testing.T, seedSrc, msg []byte) {
		xiArr := sha256.Sum256(seedSrc)
		xi := xiArr[:]

		key, err := signature.NewMLDSA65FromSeed(xi)
		if err != nil {
			t.Fatalf("NewMLDSA65FromSeed: %v", err)
		}
		pub := key.PublicKey()

		// chainpq signs (randomized), cosmos verifies.
		cSig, err := key.Sign(msg, nil)
		if err != nil {
			t.Fatalf("chainpq Sign: %v", err)
		}
		if ok, err := VerifyWithCosmos(pub, msg, cSig); err != nil || !ok {
			t.Fatalf("cosmos rejected a valid chainpq signature: ok=%v err=%v", ok, err)
		}

		// cosmos signs (deterministic), chainpq verifies.
		sSig, sPub, err := SignFromSeed(xi, msg)
		if err != nil {
			t.Fatalf("SignFromSeed: %v", err)
		}
		if !bytes.Equal(sPub, pub) {
			t.Fatalf("SDK public key != chainpq public key")
		}
		if err := signature.VerifyMLDSA65(sPub, msg, sSig, nil); err != nil {
			t.Fatalf("chainpq rejected a valid cosmos signature: %v", err)
		}

		// One-bit signature tamper must fail both engines.
		badSig := append([]byte(nil), sSig...)
		badSig[len(badSig)-1] ^= 0x01
		if ok, _ := VerifyWithCosmos(sPub, msg, badSig); ok {
			t.Fatalf("cosmos accepted a tampered signature")
		}
		if err := signature.VerifyMLDSA65(sPub, msg, badSig, nil); err == nil {
			t.Fatalf("chainpq accepted a tampered signature")
		}

		// One-bit message tamper (when there is a byte to flip) must also fail.
		if len(msg) > 0 {
			badMsg := append([]byte(nil), msg...)
			badMsg[0] ^= 0x01
			if ok, _ := VerifyWithCosmos(sPub, badMsg, sSig); ok {
				t.Fatalf("cosmos accepted a signature over a tampered message")
			}
			if err := signature.VerifyMLDSA65(sPub, badMsg, sSig, nil); err == nil {
				t.Fatalf("chainpq accepted a signature over a tampered message")
			}
		}
	})
}

// FuzzAssembleMultisig treats AssembleMultisig as the parser of untrusted member
// bytes: the fuzzer supplies arbitrary pubkey and signature bytes for one part
// against a fixed, valid 2-of-3 multisig. It asserts the assembler never panics,
// never returns MultiSignatureData alongside an error, maps every rejection to a
// documented typed sentinel, and that an accepted part (real member + correct
// signature length) yields usable data that VerifyMultisig consumes without
// panicking. The corpus is seeded with blobs truncated at the pubkey (1952) and
// signature (3309) field boundaries so each bounds-checked read path runs under
// `go test`.
func FuzzAssembleMultisig(f *testing.F) {
	pubs := fuzzMembers(f, 3)
	mpk, err := NewMultisigPubKey(2, pubs)
	if err != nil {
		f.Fatalf("NewMultisigPubKey: %v", err)
	}
	sigLen := make([]byte, SignatureSize) // correct length, not a valid signature

	f.Add(pubs[0], sigLen)
	f.Add(pubs[0], sigLen[:SignatureSize-1])
	f.Add(pubs[0], append(append([]byte(nil), sigLen...), 0x00))
	f.Add(pubs[0][:PubKeySize-1], sigLen)
	f.Add(fuzzValidPub(f), sigLen) // valid-length non-member
	f.Add([]byte(nil), []byte(nil))
	f.Add(pubs[0], []byte(nil))

	f.Fuzz(func(t *testing.T, pubBytes, sigBytes []byte) {
		part := MultisigSignature{PubKey: pubBytes, Signature: sigBytes}
		md, err := AssembleMultisig(mpk, []MultisigSignature{part})
		if err != nil && md != nil {
			t.Fatalf("MultiSignatureData returned alongside error %v", err)
		}
		if err != nil {
			switch {
			case errors.Is(err, ErrInvalidPubKey),
				errors.Is(err, ErrInvalidSignatureLength),
				errors.Is(err, ErrUnknownMember),
				errors.Is(err, ErrDuplicateMember):
			default:
				t.Fatalf("unexpected error type: %v", err)
			}
			return
		}
		if md == nil {
			t.Fatalf("nil MultiSignatureData with nil error")
		}
		// Verdict is irrelevant (fuzzed signature bytes are not valid ML-DSA
		// signatures); the assertion is that verification does not panic and
		// never reports success for a forged signature.
		if verr := VerifyMultisig(mpk, []byte("fuzz-msg"), md); verr == nil {
			t.Fatalf("VerifyMultisig accepted a non-signature as valid")
		}
	})
}
