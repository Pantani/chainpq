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

// TestInts confirms the integer wipe zeroes every element and accepts nil.
func TestInts(t *testing.T) {
	t.Parallel()
	Ints(nil)
	v := []int{1, 2, 2047}
	Ints(v)
	for i, n := range v {
		if n != 0 {
			t.Fatalf("v[%d] = %d, want 0", i, n)
		}
	}
}
