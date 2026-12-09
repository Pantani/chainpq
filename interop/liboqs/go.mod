module github.com/Pantani/chainpq/interop/liboqs

go 1.27

// In-repo development only. This is a test-only differential-oracle module; it
// is never imported by the shipped chainpq library and the root module's
// tooling does not reach it (mirrors adapters/<chain>).
replace github.com/Pantani/chainpq => ../..

require github.com/Pantani/chainpq v0.0.0-00010101000000-000000000000
