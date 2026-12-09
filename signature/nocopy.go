package signature

// noCopy is a marker that triggers `go vet -copylocks` on any attempt to copy
// a Key by value. The pattern follows the one used in the Go standard
// library's sync package: the type satisfies sync.Locker through its no-op
// Lock/Unlock methods, which is what -copylocks looks for. A Key holds the
// ML-DSA private key; a value copy bypasses the redaction that Format and
// String provide, because both have pointer receivers (a bare
// `fmt.Printf("%+v", *k)` dereference is formatted by reflection). -copylocks
// is a vet check, not a compiler error, so Key additionally keeps the backend
// key behind a closure that reflection cannot follow (see the Key doc).
//
// Used as `_ noCopy` in Key so it takes no memory and has no public API
// surface.
type noCopy struct{}

// Lock is a no-op; it exists only so `go vet -copylocks` detects the
// enclosing type as "must not be copied."
func (*noCopy) Lock() {}

// Unlock mirrors Lock; -copylocks only requires the pair exist.
func (*noCopy) Unlock() {}
