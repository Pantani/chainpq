package wallet

// noCopy is a marker that triggers `go vet -copylocks` on any attempt to copy
// a Wallet by value. The pattern follows the one used in the Go standard
// library's sync package: the type satisfies sync.Locker through its no-op
// Lock/Unlock methods, which is what -copylocks looks for. Copying a Wallet
// would leave two handles sharing the same retained xi buffer and private
// key, so a copy that then called Destroy on one would silently corrupt the
// other; -copylocks catches that at build time, including a bare
// `fmt.Printf("%+v", *w)` dereference.
//
// Used as `_ noCopy` in Wallet so it takes no memory and has no public API
// surface.
type noCopy struct{}

// Lock is a no-op; it exists only so `go vet -copylocks` detects the
// enclosing type as "must not be copied."
func (*noCopy) Lock() {}

// Unlock mirrors Lock; -copylocks only requires the pair exist.
func (*noCopy) Unlock() {}
