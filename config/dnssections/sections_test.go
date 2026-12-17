package dnssections

import "testing"

func TestDNSTransportSectionsProjectsOnlySelectedArrays(t *testing.T) {
	servers, services := DNSTransportSections([]byte(`{"dns":{"servers":[{"type":"udp","tag":"a"}]},"services":[{"type":"resolved","tag":"r"}],"outbounds":[{"type":"direct"}]}`))
	if len(servers) != 1 || string(servers[0]["tag"]) != `"a"` {
		t.Fatalf("servers=%v", servers)
	}
	if len(services) != 1 || string(services[0]["tag"]) != `"r"` {
		t.Fatalf("services=%v", services)
	}
}
