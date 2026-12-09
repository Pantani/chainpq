module github.com/Pantani/chainpq/adapters/near

go 1.27

// In-repo development only. Consumers outside this repository must add their
// own replace directive for github.com/Pantani/chainpq (see docs/COMPATIBILITY.md).
replace github.com/Pantani/chainpq => ../..

require github.com/Pantani/chainpq v0.0.0-00010101000000-000000000000

require golang.org/x/text v0.44.0 // indirect
