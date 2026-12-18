package compatibility

import (
	"testing"

	"github.com/AviaryDevs/solovey-runtime/config/diagnostics"
)

func TestTUNDNSClassificationDoesNotAuthorizeMutation(t *testing.T) {
	for _, mode := range []string{"", "disabled", "native", "hijack"} {
		for _, extras := range []string{"", `,"auto_redirect":true,"strict_route":true`, `,"dns_address":["192.0.2.53"]`} {
			raw := []byte(`{"inbounds":[{"type":"tun","dns_mode":"` + mode + `"` + extras + `}]}`)
			findings := TUNDNSFindings(raw)
			if (diagnostics.FirstError(findings) != nil) != (mode != "disabled") {
				t.Fatalf("incorrect mode authorization: %s", mode)
			}
			if len(findings) > 0 && findings[0].Path != "inbounds[0].dns_mode" {
				t.Fatal("missing owner path")
			}
		}
	}
}
