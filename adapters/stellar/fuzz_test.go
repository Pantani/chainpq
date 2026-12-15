package stellar_test

import (
	"errors"
	"testing"

	"github.com/Pantani/chainpq/adapters/stellar"
	"github.com/Pantani/chainpq/derivation"
)

// FuzzVerifySigRejectsGarbage asserts that attacker-chosen public keys and
// signatures never panic and never verify: each is a host trap.
func FuzzVerifySigRejectsGarbage(f *testing.F) {
	f.Add(byte(0), []byte(nil), []byte(nil), []byte(nil), []byte(nil))
	f.Add(byte(1), make([]byte, 1952), []byte("m"), make([]byte, 3309), []byte("c"))
	f.Add(byte(2), make([]byte, 2592), []byte("m"), make([]byte, 4627), make([]byte, 256))
	f.Fuzz(func(t *testing.T, sel byte, pub, msg, sig, context []byte) {
		scheme := allSchemes[int(sel)%len(allSchemes)]
		if err := stellar.VerifySig(scheme, pub, msg, sig, context); !errors.Is(err, stellar.ErrInvalidInput) {
			t.Fatalf("garbage: err = %v, want ErrInvalidInput", err)
		}
	})
}

// FuzzSignVerify asserts that any message and valid context round-trip, that an
// over-long context is refused when signing, and that changing the message or
// moving its first byte into the context breaks the signature.
func FuzzSignVerify(f *testing.F) {
	key := testKey(f, derivation.MLDSA65)
	pub := key.PublicKey()
	f.Add([]byte(nil), []byte(nil))
	f.Add([]byte("message"), []byte("context"))
	f.Add([]byte("message"), make([]byte, 255))
	f.Add([]byte("message"), make([]byte, 256))
	f.Fuzz(func(t *testing.T, msg, context []byte) {
		sig, err := stellar.Sign(key, msg, context)
		if len(context) > stellar.MaxContextSize {
			if !errors.Is(err, stellar.ErrContextTooLong) || sig != nil {
				t.Fatalf("context %d bytes: sig=%d bytes err=%v", len(context), len(sig), err)
			}
			return
		}
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		if err := stellar.VerifySig(derivation.MLDSA65, pub, msg, sig, context); err != nil {
			t.Fatalf("VerifySig: %v", err)
		}
		longer := append(append([]byte(nil), msg...), 0)
		if err := stellar.VerifySig(derivation.MLDSA65, pub, longer, sig, context); !errors.Is(err, stellar.ErrInvalidInput) {
			t.Fatalf("extended message: %v", err)
		}
		if len(msg) > 0 {
			moved := append(append([]byte(nil), context...), msg[0])
			if err := stellar.VerifySig(derivation.MLDSA65, pub, msg[1:], sig, moved); !errors.Is(err, stellar.ErrInvalidInput) {
				t.Fatalf("byte moved from message to context: %v", err)
			}
		}
	})
}
