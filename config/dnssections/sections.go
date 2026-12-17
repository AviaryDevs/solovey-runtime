// Package dnssections exposes the provider-independent DNS section projection
// used by Runtime compatibility and feature-owned component bindings.
package dnssections

import "encoding/json"

// DNSTransportSections decodes DNS servers and services without schema
// validation, Core imports, storage, or network access.
func DNSTransportSections(config []byte) (servers, services []map[string]json.RawMessage) {
	var root, dns map[string]json.RawMessage
	if json.Unmarshal(config, &root) != nil {
		return
	}
	_ = json.Unmarshal(root["dns"], &dns)
	_ = json.Unmarshal(dns["servers"], &servers)
	_ = json.Unmarshal(root["services"], &services)
	return
}
