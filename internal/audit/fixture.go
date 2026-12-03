package audit

import (
	_ "embed"
	"encoding/json"
)

//go:embed testdata/acceptance.json
var acceptanceJSON []byte

// AcceptanceInventory returns the built-in small acceptance graph.
func AcceptanceInventory() (*Inventory, error) {
	var inv Inventory
	if err := json.Unmarshal(acceptanceJSON, &inv); err != nil {
		return nil, err
	}
	return &inv, nil
}

// ParseInventory decodes an inventory JSON document.
func ParseInventory(b []byte) (*Inventory, error) {
	var inv Inventory
	if err := json.Unmarshal(b, &inv); err != nil {
		return nil, err
	}
	return &inv, nil
}

// CloneInventory returns a deep-ish copy via JSON round trip so scenario
// mutations never touch the embedded fixture.
func CloneInventory(in *Inventory) *Inventory {
	b, err := json.Marshal(in)
	if err != nil {
		panic(err) // all inputs are plain JSON-compatible structs
	}
	out, err := ParseInventory(b)
	if err != nil {
		panic(err)
	}
	return out
}

// IntPtr returns a pointer to i (helpers for building fixtures in code).
func IntPtr(i int) *int { return &i }
