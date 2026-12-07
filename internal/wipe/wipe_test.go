package wipe

import "testing"

// TestBytes confirms the best-effort buffer wipe zeroes every byte.
func TestBytes(t *testing.T) {
	t.Parallel()
	b := []byte{1, 2, 3, 4, 5}
	Bytes(b)
	for i, v := range b {
		if v != 0 {
			t.Fatalf("b[%d] = %d, want 0", i, v)
		}
	}
}

// TestBytesEmpty confirms a nil or empty slice is a safe no-op.
func TestBytesEmpty(t *testing.T) {
	t.Parallel()
	Bytes(nil)
	Bytes([]byte{})
}
