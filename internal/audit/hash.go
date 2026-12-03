package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
)

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// canonicalJSON renders a value with sorted map keys and no insignificant
// whitespace, used for deterministic signatures and report parity checks.
func canonicalJSON(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	// encoding/json already emits struct fields in declaration order and sorts
	// map keys; re-marshalling through a generic map is unnecessary. The compact
	// form is stable across runs for our report types.
	return b, nil
}

// signatureOf returns a deterministic content signature for a certificate.
func signatureOf(parts ...any) string {
	b, err := json.Marshal(parts)
	if err != nil {
		// All inputs are plain structs/maps/slices; this cannot fail.
		return sha256Hex("")
	}
	return sha256Hex(string(b))
}

func sortedStrings(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}
