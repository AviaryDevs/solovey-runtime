package compatibility

import (
	"encoding/json"
	"fmt"
	"reflect"

	"github.com/AviaryDevs/solovey-runtime/config/diagnostics"
	"github.com/AviaryDevs/solovey-runtime/core/registry"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
)

// ValidateDialedDNSDetours checks a complete Core candidate without starting
// DNS transports. An entry in provisionedDirects denotes a Direct whose dial
// settings will be supplied by admitted composition, not an intent to enable it.
// allowEmptyDirect describes the selected Core's explicit-detour capability.
func ValidateDialedDNSDetours(config []byte, provisionedDirects map[string]bool, allowEmptyDirect bool) error {
	var root, dns map[string]json.RawMessage
	var servers []map[string]json.RawMessage
	_ = json.Unmarshal(config, &root)
	_ = json.Unmarshal(root["dns"], &dns)
	_ = json.Unmarshal(dns["servers"], &servers)
	targets := make(map[string][]map[string]json.RawMessage)
	for _, section := range []string{"outbounds", "endpoints"} {
		var rows []map[string]json.RawMessage
		_ = json.Unmarshal(root[section], &rows)
		for _, row := range rows {
			if tag := dnsString(row, "tag"); tag != "" {
				targets[tag] = append(targets[tag], row)
			}
		}
	}
	for i, server := range servers {
		kind, ref := dnsString(server, "type"), dnsString(server, "detour")
		if ref == "" || !dialedDNS(kind) {
			continue
		}
		fail := func(code, message string) error {
			return rejectDNSDetour(fmt.Sprintf("dns.servers[%d].detour", i), code, message)
		}
		rows := targets[ref]
		if len(rows) != 1 {
			return fail("dns_detour_missing", "Select one existing outbound or endpoint for this DNS transport.")
		}
		// Pinned Official rejects an empty Direct lazily, not on JSON decode.
		if !allowEmptyDirect && !provisionedDirects[ref] && dnsString(rows[0], "type") == C.TypeDirect {
			var dial option.DialerOptions
			encoded, _ := json.Marshal(rows[0])
			if json.Unmarshal(encoded, &dial) == nil && reflect.DeepEqual(dial, option.DialerOptions{}) {
				return fail("dns_detour_empty_direct", "This Core cannot use an empty Direct as an explicit DNS detour. Update the DNS transport before removing its dial settings.")
			}
		}
	}
	return nil
}

func dialedDNS(kind string) bool {
	switch kind {
	case C.DNSTypeTCP, C.DNSTypeUDP, C.DNSTypeHTTPS, C.DNSTypeTLS, C.DNSTypeQUIC, C.DNSTypeHTTP3:
		return true
	case "sdns":
		return registry.Resolve("dns", kind).Available()
	default:
		return false
	}
}

func rejectDNSDetour(path, code, message string) error {
	return &diagnostics.Rejection{Finding: dnsFailure(path, code, message, diagnostics.ManualRequired)}
}
