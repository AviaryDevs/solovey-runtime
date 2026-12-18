package entityprojection

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"

	"github.com/AviaryDevs/solovey-runtime/core/registry"
)

// ResolveResource augments a type fact with critical nested capability facts.
// It never rewrites desired options. Malformed supported options remain the
// responsibility of the existing candidate/native validator.
func (r Resolver) ResolveResource(category, kind string, options []byte) Fact {
	fact := r.Resolve(category, kind)
	if !fact.Available || (category != "inbounds" && category != "outbounds" && category != "endpoints") {
		return fact
	}
	side := "in"
	if category == "outbounds" {
		side = "out"
	} else if category == "endpoints" {
		side = "endpoint"
	}
	fields := registry.CriticalProtocolFields()
	critical := fields[kind+"/"+side]
	if len(critical) == 0 && kind != fact.RuntimeType {
		critical = fields[fact.RuntimeType+"/"+side]
	}
	if len(critical) != 0 {
		var values map[string]json.RawMessage
		if json.Unmarshal(options, &values) == nil {
			for key, raw := range values {
				for field, capability := range critical {
					var value string
					_ = json.Unmarshal(raw, &value)
					if strings.EqualFold(key, field) && len(raw) != 0 && !bytes.Equal(bytes.TrimSpace(raw), []byte("null")) && (!capability.Available || slices.Contains(capability.UnavailableValues, value)) {
						fact.Available = false
						fact.Reason = "PROTOCOL_FIELD_CAPABILITY_UNAVAILABLE"
						fact.RequiredProvider = capability.RequiredProvider
						return fact
					}
				}
			}
		}
	}
	switch fact.RuntimeType {
	case "vmess", "vless", "trojan":
		var nested struct {
			Transport struct {
				Type string `json:"type"`
			} `json:"transport"`
		}
		if json.Unmarshal(options, &nested) == nil && nested.Transport.Type != "" {
			transport := registry.ResolveTransport(nested.Transport.Type)
			if !transport.Available() {
				fact.Available = false
				fact.Reason = "TRANSPORT_CAPABILITY_UNAVAILABLE"
			}
		}
	}
	return fact
}
