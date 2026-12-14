package cosmosnext

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/cosmos/cosmos-sdk/types/bech32"

	"github.com/Pantani/chainpq/derivation"
	"github.com/Pantani/chainpq/signature"
)

// fuzzValidPub builds one valid 1952-byte chainpq ML-DSA-65 public key from a
// fixed seed. It takes testing.TB so it serves both the fuzz setup (*testing.F)
// and the fuzz body.
func fuzzValidPub(tb testing.TB) []byte {
	tb.Helper()
	k, err := signature.NewFromSeed(derivation.MLDSA65, bytes.Repeat([]byte{0x01}, SeedSize))
	if err != nil {
		tb.Fatalf("seed key: %v", err)
	}
	return k.PublicKey()
}

// independentAddress recomputes SHA256(pub)[:20] with the Go stdlib, with no
// reference to the SDK or the package under test — the same independent oracle
// the adapters/cosmos suite uses.
func independentAddress(pub []byte) []byte {
	h := sha256.Sum256(pub)
	return h[:AddressSize]
}

// FuzzAccountAddress asserts AccountAddress never panics, maps a wrong-length
// key to ErrInvalidPubKey with no address beside it, and for a correct-length
// key returns the documented fixed 20-byte address that is deterministic and
// equal to the independent SHA256(pub)[:20] oracle. Seeds truncate at the length
// boundary so the bounds check runs under `go test`.
func FuzzAccountAddress(f *testing.F) {
	valid := fuzzValidPub(f)
	f.Add(valid)
	f.Add([]byte(nil))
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
				t.Fatalf("len=%d: got %v, want ErrInvalidPubKey", len(pub), err)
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
		// The address bech32-encodes and round-trips back to the same bytes.
		enc, err := bech32.ConvertAndEncode("cosmos", addr)
		if err != nil {
			t.Fatalf("ConvertAndEncode: %v", err)
		}
		hrp, decoded, err := bech32.DecodeAndConvert(enc)
		if err != nil || hrp != "cosmos" || !bytes.Equal(decoded, addr) {
			t.Fatalf("bech32 round-trip mismatch: hrp=%q err=%v", hrp, err)
		}
	})
}

// FuzzVerify asserts the v0.55.2 SDK verifier bridge never panics on untrusted
// bytes, rejects a wrong-length key with ErrInvalidPubKey, and for a valid-length
// key returns either nil (valid) or ErrVerification — never any other error.
func FuzzVerify(f *testing.F) {
	valid := fuzzValidPub(f)
	f.Add(valid, []byte("msg"), make([]byte, SignatureSize))
	f.Add(valid, []byte{}, []byte{})
	f.Add(valid[:10], []byte("msg"), make([]byte, SignatureSize))
	f.Add([]byte(nil), []byte(nil), []byte(nil))

	f.Fuzz(func(t *testing.T, pub, msg, sig []byte) {
		err := Verify(pub, msg, sig)
		if len(pub) != PubKeySize {
			if !errors.Is(err, ErrInvalidPubKey) {
				t.Fatalf("len=%d: got %v, want ErrInvalidPubKey", len(pub), err)
			}
			return
		}
		if err != nil && !errors.Is(err, ErrVerification) {
			t.Fatalf("valid-length key returned unexpected error: %v", err)
		}
	})
}

// FuzzSignVerifyBridge drives the chainpq<->v0.55.2-SDK sign/verify bridge on
// arbitrary seed material and messages. Each input is hashed to a valid 32-byte
// xi, so every iteration exercises real keygen and signing. It asserts both
// cross-verification directions succeed, the two engines derive the same public
// key, PubFromSeed agrees with SignFromSeed, and a one-bit tamper on the
// signature or (when present) the message is rejected.
func FuzzSignVerifyBridge(f *testing.F) {
	f.Add([]byte("seed-material"), []byte("transfer 10 atom"))
	f.Add([]byte{}, []byte{})
	f.Add([]byte("x"), bytes.Repeat([]byte("m"), 300))

	f.Fuzz(func(t *testing.T, seedSrc, msg []byte) {
		xiArr := sha256.Sum256(seedSrc)
		xi := xiArr[:]

		key, err := signature.NewFromSeed(derivation.MLDSA65, xi)
		if err != nil {
			t.Fatalf("NewMLDSA65FromSeed: %v", err)
		}
		pub := key.PublicKey()

		// PubFromSeed must agree with the chainpq-derived key and be deterministic.
		sdkPub, err := PubFromSeed(xi)
		if err != nil {
			t.Fatalf("PubFromSeed: %v", err)
		}
		if !bytes.Equal(sdkPub, pub) {
			t.Fatalf("PubFromSeed != chainpq public key")
		}

		// chainpq signs (randomized), SDK verifies.
		cSig, err := key.Sign(msg, nil)
		if err != nil {
			t.Fatalf("chainpq Sign: %v", err)
		}
		if err := Verify(pub, msg, cSig); err != nil {
			t.Fatalf("SDK rejected a valid chainpq signature: %v", err)
		}

		// SDK signs (deterministic), chainpq verifies.
		sSig, sPub, err := SignFromSeed(xi, msg)
		if err != nil {
			t.Fatalf("SignFromSeed: %v", err)
		}
		if !bytes.Equal(sPub, pub) {
			t.Fatalf("SignFromSeed public key != chainpq public key")
		}
		if err := signature.Verify(derivation.MLDSA65, sPub, msg, sSig, nil); err != nil {
			t.Fatalf("chainpq rejected a valid SDK signature: %v", err)
		}

		// One-bit signature tamper must fail both engines.
		badSig := append([]byte(nil), sSig...)
		badSig[len(badSig)-1] ^= 0x01
		if err := Verify(sPub, msg, badSig); err == nil {
			t.Fatalf("SDK accepted a tampered signature")
		}
		if err := signature.Verify(derivation.MLDSA65, sPub, msg, badSig, nil); err == nil {
			t.Fatalf("chainpq accepted a tampered signature")
		}

		// One-bit message tamper (when there is a byte to flip) must also fail.
		if len(msg) > 0 {
			badMsg := append([]byte(nil), msg...)
			badMsg[0] ^= 0x01
			if err := Verify(sPub, badMsg, sSig); err == nil {
				t.Fatalf("SDK accepted a signature over a tampered message")
			}
			if err := signature.Verify(derivation.MLDSA65, sPub, badMsg, sSig, nil); err == nil {
				t.Fatalf("chainpq accepted a signature over a tampered message")
			}
		}
	})
}
