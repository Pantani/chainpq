package derivation_test

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/Pantani/chainpq/derivation"
)

// registryPath is the pinned PQHD v0.1.0 registry entry for ML-DSA-65 (scheme
// 201), relative to this package directory.
const registryPath = "../testdata/pqhd-v0.1.0/registry-201.json"

// registryFile mirrors testdata/pqhd-v0.1.0/registry-201.json. Only the fields
// this regression test pins are decoded.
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

// TestRegistryPinMLDSA65 locks the ML-DSA-65 registry metadata the docs rely on
// (DERIVATION.md's "STOP and re-pin" rule) into an executable gate: editing any
// pinned field of registry-201.json, or drifting the derivation.MLDSA65
// constant away from index 201, fails the suite. The byte sizes are asserted
// elsewhere; this closes the metadata gap (index / name / family / oid /
// security category / status / output_bytes / app).
func TestRegistryPinMLDSA65(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile(registryPath)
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
	// directions: the pinned index is 201, and that is derivation.MLDSA65.
	if e.Index != 201 {
		t.Errorf("entry.index = %d, want 201", e.Index)
	}
	if uint32(derivation.MLDSA65) != e.Index {
		t.Errorf("derivation.MLDSA65 = %d, want %d (registry index)", uint32(derivation.MLDSA65), e.Index)
	}
	if e.Name != "ML-DSA-65" {
		t.Errorf("entry.name = %q, want ML-DSA-65", e.Name)
	}
	if derivation.MLDSA65.String() != e.Name {
		t.Errorf("derivation.MLDSA65.String() = %q, want %q", derivation.MLDSA65.String(), e.Name)
	}
	if e.Family != "ML-DSA" {
		t.Errorf("entry.family = %q, want ML-DSA", e.Family)
	}
	if e.OID != "2.16.840.1.101.3.4.3.18" {
		t.Errorf("entry.oid = %q, want 2.16.840.1.101.3.4.3.18", e.OID)
	}
	if e.SecurityCategory != 3 {
		t.Errorf("entry.security_category = %d, want 3", e.SecurityCategory)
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
}
