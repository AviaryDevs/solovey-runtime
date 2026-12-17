package transportshape

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/AviaryDevs/solovey-runtime/core/registry"
	C "github.com/sagernet/sing-box/constant"
)

func TestNaiveScopeIsTheSelectedFixedIPv4OuterSocket(t *testing.T) {
	for _, tt := range []struct {
		name, endpoint string
		network        OuterNetwork
	}{
		{"h2", `{"server":"198.18.0.2","server_port":8443}`, OuterTCP},
		{"h3", `{"server":"198.18.0.2","server_port":8443,"quic":true}`, OuterUDP},
		{"no_outer_port", `{"server":"198.18.0.2"}`, ""},
		{"ipv6", `{"server":"2001:db8::2","server_port":8443,"quic":true}`, ""},
		{"name", `{"server":"proxy.example","server_port":8443}`, ""},
		{"loopback", `{"server":"127.0.0.1","server_port":8443}`, ""},
		{"bad_quic", `{"server":"198.18.0.2","server_port":8443,"quic":"true"}`, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			raw := json.RawMessage(tt.endpoint)
			got, err := naiveOuterSocket(raw)
			if tt.network == "" {
				if err == nil || !got.IsZero() {
					t.Fatalf("unqualified path returned %+v, %v", got, err)
				}
				return
			}
			want := OuterSocket{Kind: C.TypeNaive, Port: 8443, Family: FamilyIPv4, Network: tt.network}
			if err != nil || !want.Equal(got) || !got.Valid() {
				t.Fatalf("expected %+v, got %+v, %v", want, got, err)
			}
			withProbe := got
			withProbe.Family = FamilyIPv6
			if withProbe.Valid() {
				t.Fatal("Naive can not admit the auxiliary IPv6 scope")
			}
			projected, err := ProjectOutbound(C.TypeNaive, raw)
			if registry.SupportsNaiveOutbound {
				if err != nil || !want.Equal(projected) {
					t.Fatalf("native projection returned %+v, %v", projected, err)
				}
			} else if err == nil || !strings.Contains(err.Error(), "native Cronet") {
				t.Fatalf("non-Cronet build returned %+v, %v", projected, err)
			}
		})
	}
}
