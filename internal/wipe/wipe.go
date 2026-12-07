// Package wipe centralizes chainpq's best-effort zeroing of secret byte
// buffers (BIP-39 seeds, BIP-32 extended keys, BIP-85 entropy, and the xi
// seed), so every package clears secret material the same way.
//
// Zeroing is best-effort only: Go's garbage collector may already have copied
// the backing array, so this reduces but does not eliminate secret residue,
// and immutable strings (phrase, passphrase) cannot be wiped at all. Callers
// document those limits at the point of use.
package wipe

// Bytes zeroes b in place, best-effort. A nil or empty slice is a no-op. See
// the package doc for the limits of the guarantee.
func Bytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
