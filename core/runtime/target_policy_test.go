package runtime

import (
	"net/netip"
	"testing"
)

func TestTargetPolicyRejectsLiteralPrivateAndMetadataAddresses(t *testing.T) {
	for _, raw := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "::ffff:10.0.0.1", "2001:db8::1"} {
		if !diagnosticTargetBlocked(netip.MustParseAddr(raw)) {
			t.Errorf("diagnostic literal %q was not blocked", raw)
		}
	}
	if diagnosticTargetBlocked(netip.MustParseAddr("1.1.1.1")) {
		t.Fatal("globally routed literal rejected before caller scope check")
	}
}
