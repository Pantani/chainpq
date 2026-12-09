// Package liboqs holds chainpq's differential / cross-verification tests against
// the Open Quantum Safe liboqs C library, used strictly as an out-of-process
// test oracle for the ML-DSA signature primitive.
//
// # Why this is a separate, tagged, nested module
//
// liboqs is a C library reached through cgo. chainpq forbids any non-stdlib
// crypto dependency in the shipped module, so this test lives in its own Go
// module (like adapters/<chain>): the root module's `go build`, `go test ./...`,
// coverage gates, and govulncheck never reach it, and nothing in the shipped
// library imports it. The cgo code is further gated behind the `liboqs` build
// tag, so even inside this module the default build is pure-Go and empty.
//
// # Running
//
// The tests require liboqs headers and a static/shared library at build time.
// Supply their locations via CGO_CFLAGS / CGO_LDFLAGS and enable cgo:
//
//	CGO_ENABLED=1 \
//	CGO_CFLAGS="-I<prefix>/include" \
//	CGO_LDFLAGS="-L<prefix>/lib -loqs -lcrypto" \
//	go test -tags=liboqs ./...
//
// Without the `liboqs` tag the module builds clean and runs no tests, so a
// developer without liboqs installed is never blocked. CI (the interop-liboqs
// job) builds a pinned, minimal ML-DSA-only liboqs and runs this with the tag.
// See docs/LIBOQS-INTEROP.md and the .claude liboqs-interop-* skills.
package liboqs
