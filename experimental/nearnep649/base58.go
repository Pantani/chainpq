package nearnep649

import "math/big"

// base58Alphabet is the Bitcoin/NEAR base58 alphabet (no 0, O, I, or l).
const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// base58Radix is the base, 58, reused across calls.
var base58Radix = big.NewInt(58)

// base58Encode encodes b with the Bitcoin base58 alphabet, rendering each
// leading zero byte as a leading '1'. base58 is a non-cryptographic encoding
// (like hex or base64), so it is implemented here to keep the package free of
// third-party dependencies. The input is a public key or its hash, never secret.
func base58Encode(b []byte) string {
	zeros := 0
	for zeros < len(b) && b[zeros] == 0 {
		zeros++
	}
	num := new(big.Int).SetBytes(b)
	mod := new(big.Int)
	buf := make([]byte, 0, len(b)*136/100+1)
	for num.Sign() > 0 {
		num.DivMod(num, base58Radix, mod)
		buf = append(buf, base58Alphabet[mod.Int64()])
	}
	for i := 0; i < zeros; i++ {
		buf = append(buf, base58Alphabet[0])
	}
	reverseBytes(buf)
	return string(buf)
}

// reverseBytes reverses b in place.
func reverseBytes(b []byte) {
	for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
		b[i], b[j] = b[j], b[i]
	}
}
