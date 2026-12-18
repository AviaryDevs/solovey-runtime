package tlschecks

import (
	"bytes"
	"encoding/json"
	"fmt"

	"github.com/AviaryDevs/solovey-runtime/config/diagnostics"
)

// PrepareOptionsUpgrade removes only the ECH fields proven inert in both
// accepted core versions. It preserves every other TLS credential and choice.
func PrepareOptionsUpgrade(path string, source json.RawMessage) (json.RawMessage, []diagnostics.Finding, error) {
	if len(bytes.TrimSpace(source)) == 0 || bytes.Equal(bytes.TrimSpace(source), []byte("null")) {
		return source, nil, nil
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(source, &fields) != nil || fields == nil {
		return source, nil, fmt.Errorf("TLS options must be an object")
	}
	var ech map[string]json.RawMessage
	if json.Unmarshal(fields["ech"], &ech) != nil {
		return source, nil, nil
	}
	findings := []diagnostics.Finding{}
	for _, key := range []string{"pq_signature_schemes_enabled", "dynamic_record_sizing_disabled"} {
		if raw, present := ech[key]; present {
			var value bool
			if json.Unmarshal(raw, &value) != nil {
				return source, findings, fmt.Errorf("ECH compatibility flag must be boolean")
			}
			delete(ech, key)
			findings = append(findings, NewFinding(path+".ech."+key, "TLS_ECH_NOOP_REMOVED", diagnostics.Warn, "The accepted core treats this ECH compatibility flag as a no-op. Its removal preserves ECH keys and behavior."))
		}
	}
	if len(findings) == 0 {
		return source, findings, nil
	}
	fields["ech"], _ = json.Marshal(ech)
	candidate, err := json.Marshal(fields)
	return candidate, findings, err
}
