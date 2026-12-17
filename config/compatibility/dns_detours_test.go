package compatibility

import (
	"fmt"
	"strings"
	"testing"
)

func TestDialedDNSDetourPreflight(t *testing.T) {
	for _, tt := range []struct {
		name, targets, code string
		selected, extended  bool
	}{
		{"removed", `[]`, "dns_detour_missing", false, false},
		{"ambiguous", `[{"type":"direct","tag":"a"},{"type":"socks","tag":"a"}]`, "dns_detour_missing", true, false},
		{"stale desired selection", `[]`, "dns_detour_missing", true, false},
		{"official binding switched off", `[{"type":"direct","tag":"a","tcp_fast_open":false}]`, "dns_detour_empty_direct", false, false},
		{"official admitted binding", `[{"type":"direct","tag":"a"}]`, "", true, false},
		{"extended ordinary direct", `[{"type":"direct","tag":"a"}]`, "", false, true},
		{"ordinary configured direct", `[{"type":"direct","tag":"a","connect_timeout":"5s"}]`, "", false, false},
		{"ordinary proxy", `[{"type":"socks","tag":"a"}]`, "", false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			for _, kind := range []string{"https", "tcp", "udp"} {
				config := fmt.Appendf(nil, `{"dns":{"servers":[{"type":%q,"server":"192.0.2.1","detour":"a"}]},"outbounds":%s}`, kind, tt.targets)
				err := ValidateDialedDNSDetours(config, map[string]bool{"a": tt.selected}, tt.extended)
				if tt.code == "" && err != nil || tt.code != "" && (err == nil || !strings.Contains(err.Error(), tt.code)) {
					t.Fatalf("%s: want %q, got %v", kind, tt.code, err)
				}
			}
		})
	}
}

func TestDNSBootstrapCycleRejectedWithoutChangingCandidate(t *testing.T) {
	const config = `{"dns":{"servers":[
		{"type":"https","tag":"a","server":"a.example","domain_resolver":"b"},
		{"type":"tls","tag":"b","server":"b.example","domain_resolver":{"server":"a"}}
	]}}`
	projection, err := PrepareDNSUpgrade([]byte(config))
	if err == nil || !strings.Contains(err.Error(), "dns_bootstrap_cycle") || string(projection.Candidate) != config {
		t.Fatalf("bootstrap validation did not preserve the rejected candidate: %v", err)
	}
}
