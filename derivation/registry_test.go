package derivation_test

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"

	"github.com/Pantani/chainpq/derivation"
)

// registryFile mirrors a testdata/pqhd-v0.1.0/registry-<index>.json file. Only
// the fields this regression test pins are decoded.
type registryFile struct {
	RegistryVersion string `json:"registry_version"`
	App             uint32 `json:"app"`
	Entry           struct {
		Index            uint32 `json:"index"`
		Name             string `json:"name"`
		Family           string `json:"family"`
		OID              string `json:"oid"`
		SecurityCategory int    `json:"security_category"`
		Status           string `json:"status"`
		OutputBytes      int    `json:"output_bytes"`
		Inputs           []struct {
			Name  string `json:"name"`
			Bytes int    `json:"bytes"`
		} `json:"inputs"`
	} `json:"entry"`
}

// registryPin is the expected pinned metadata for one PQHD registry entry. The
// test asserts each field against both the on-disk registry-<index>.json and
// the derivation.Scheme constant, in both directions, so that re-pinning any
// field — or drifting a Scheme constant off its registry index — fails CI.
type registryPin struct {
	scheme           derivation.Scheme
	name             string
	oid              string
	securityCategory int
}

// mldsaPins are the three active ML-DSA entries of the pinned PQHD v0.1.0
// registry. OIDs are the NIST CSOR id-ml-dsa-* identifiers; security categories
// follow FIPS 204 (ML-DSA-44 = 2, ML-DSA-65 = 3, ML-DSA-87 = 5). All three
// share family ML-DSA, status "active", a 32-byte xi input, and 32-byte output.
var mldsaPins = []registryPin{
	{scheme: derivation.MLDSA44, name: "ML-DSA-44", oid: "2.16.840.1.101.3.4.3.17", securityCategory: 2},
	{scheme: derivation.MLDSA65, name: "ML-DSA-65", oid: "2.16.840.1.101.3.4.3.18", securityCategory: 3},
	{scheme: derivation.MLDSA87, name: "ML-DSA-87", oid: "2.16.840.1.101.3.4.3.19", securityCategory: 5},
}

// TestRegistryPin locks the ML-DSA registry metadata the docs rely on
// (DERIVATION.md's "STOP and re-pin" rule) into an executable gate for all three
// active schemes. Editing any pinned field of a registry-<index>.json file, or
// drifting a derivation.Scheme constant away from its pinned index, fails the
// suite. The byte sizes are asserted elsewhere; this closes the metadata gap
// (index / name / family / oid / security category / status / output_bytes /
// app) for ML-DSA-44 (200), ML-DSA-65 (201), and ML-DSA-87 (202).
func TestRegistryPin(t *testing.T) {
	t.Parallel()
	for _, pin := range mldsaPins {
		pin := pin
		t.Run(pin.name, func(t *testing.T) {
			t.Parallel()
			path := fmt.Sprintf("../testdata/pqhd-v0.1.0/registry-%d.json", uint32(pin.scheme))
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("read registry: %v", err)
			}
			var rf registryFile
			if err := json.Unmarshal(raw, &rf); err != nil {
				t.Fatalf("decode registry: %v", err)
			}

			if rf.RegistryVersion != "0.1.0" {
				t.Errorf("registry_version = %q, want 0.1.0", rf.RegistryVersion)
			}
			if rf.App != 505153 {
				t.Errorf("app = %d, want 505153 (PQHD application level)", rf.App)
			}

			e := rf.Entry
			// The registry index and the derivation constant must agree in both
			// directions: the pinned index equals the Scheme constant's value.
			if e.Index != uint32(pin.scheme) {
				t.Errorf("entry.index = %d, want %d", e.Index, uint32(pin.scheme))
			}
			if uint32(pin.scheme) != e.Index {
				t.Errorf("derivation scheme %s = %d, want %d (registry index)", pin.name, uint32(pin.scheme), e.Index)
			}
			if e.Name != pin.name {
				t.Errorf("entry.name = %q, want %q", e.Name, pin.name)
			}
			if pin.scheme.String() != e.Name {
				t.Errorf("scheme.String() = %q, want %q", pin.scheme.String(), e.Name)
			}
			if e.Family != "ML-DSA" {
				t.Errorf("entry.family = %q, want ML-DSA", e.Family)
			}
			if e.OID != pin.oid {
				t.Errorf("entry.oid = %q, want %q", e.OID, pin.oid)
			}
			if e.SecurityCategory != pin.securityCategory {
				t.Errorf("entry.security_category = %d, want %d", e.SecurityCategory, pin.securityCategory)
			}
			if e.Status != "active" {
				t.Errorf("entry.status = %q, want active", e.Status)
			}
			if e.OutputBytes != 32 {
				t.Errorf("entry.output_bytes = %d, want 32", e.OutputBytes)
			}
			if len(e.Inputs) != 1 || e.Inputs[0].Name != "xi" || e.Inputs[0].Bytes != 32 {
				t.Errorf("entry.inputs = %+v, want [{xi 32}]", e.Inputs)
			}
		})
	}
}
