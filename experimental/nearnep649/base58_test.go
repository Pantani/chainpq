package nearnep649

import (
	"bytes"
	"math/big"
	"testing"
)

func TestBase58EncodeKnown(t *testing.T) {
	cases := []struct {
		in   []byte
		want string
	}{
		{[]byte{}, ""},
		{[]byte{0x00}, "1"},
		{[]byte{0x00, 0x00, 0x00}, "111"},
		{[]byte("Hello World!"), "2NEpo7TZRRrLZSi2U"},
		{[]byte{0x00, 0x00, 0x28, 0x7f, 0xb4, 0xcd}, "11233QC4"},
	}
	for _, c := range cases {
		if got := base58Encode(c.in); got != c.want {
			t.Errorf("base58Encode(%x) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestBase58RoundTrip encodes then independently decodes, to confirm the
// encoder preserves every byte including leading zeros.
func TestBase58RoundTrip(t *testing.T) {
	inputs := [][]byte{
		{0x00, 0x00, 0x01, 0x02, 0x03},
		{0xff, 0xff, 0xff},
		{0x01},
		[]byte("the quick brown fox"),
	}
	for _, in := range inputs {
		if got := base58Decode(t, base58Encode(in)); !bytes.Equal(got, in) {
			t.Errorf("round trip of %x = %x", in, got)
		}
	}
}

// base58Decode is a test-only reference decoder, independent of base58Encode, so
// the round-trip check does not merely confirm the encoder agrees with itself.
func base58Decode(t *testing.T, s string) []byte {
	t.Helper()
	num := new(big.Int)
	radix := big.NewInt(58)
	for _, r := range s {
		idx := bytes.IndexRune([]byte(base58Alphabet), r)
		if idx < 0 {
			t.Fatalf("invalid base58 char %q", r)
		}
		num.Add(num.Mul(num, radix), big.NewInt(int64(idx)))
	}
	decoded := num.Bytes()
	zeros := 0
	for zeros < len(s) && s[zeros] == base58Alphabet[0] {
		zeros++
	}
	return append(make([]byte, zeros), decoded...)
}
