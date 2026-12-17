package localproxyprobe

import (
	"net"
	"strconv"
	"strings"
	"testing"

	hostresources "github.com/AviaryDevs/solovey-host/componenthost/resources"
	corebox "github.com/AviaryDevs/solovey-runtime/core/box"
	"github.com/AviaryDevs/solovey-runtime/core/registry"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

func TestRunTCPVerifiesAuthenticatedSOCKSHTTPAndMixedTransactions(t *testing.T) {
	tests := []struct {
		name        string
		inboundType string
		password    string
		protocols   []hostresources.LocalProxyProtocolV1
	}{
		{"socks5-auth", "socks", "fixture-secret-password", []hostresources.LocalProxyProtocolV1{hostresources.LocalProxyProtocolSOCKS5}},
		{"socks4-auth", "socks", "", []hostresources.LocalProxyProtocolV1{hostresources.LocalProxyProtocolSOCKS4}},
		{"http-auth", "http", "fixture-secret-password", []hostresources.LocalProxyProtocolV1{hostresources.LocalProxyProtocolHTTPConnect, hostresources.LocalProxyProtocolHTTPForward}},
		{"mixed-auth", "mixed", "fixture-secret-password", []hostresources.LocalProxyProtocolV1{
			hostresources.LocalProxyProtocolHTTPConnect, hostresources.LocalProxyProtocolHTTPForward, hostresources.LocalProxyProtocolSOCKS5,
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			port := reserveTCPPort(t)
			username, password := "fixture-user", test.password
			tag := test.name + "-proxy-probe"
			inboundOptions := `{"listen":"127.0.0.1","listen_port":` + strconv.Itoa(port) +
				`,"users":[{"username":"` + username + `","password":"` + password + `"}]}`
			config := []byte(`{"log":{"disabled":true},"inbounds":[{"type":"` + test.inboundType + `","tag":"` + tag + `",` +
				strings.TrimPrefix(inboundOptions, "{") + `],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`)
			ctx := registry.Context(t.Context())
			var options option.Options
			if err := options.UnmarshalJSONContext(ctx, config); err != nil {
				t.Fatal(err)
			}
			instance, err := corebox.NewBox(corebox.Options{Context: ctx, Options: options})
			if err != nil {
				t.Fatal(err)
			}
			if err = instance.Start(); err != nil {
				_ = instance.Close()
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = instance.Close() })

			for _, protocol := range test.protocols {
				sink, err := RunTCP(ctx, TCPRequest{Bind: "127.0.0.1", Port: uint16(port), Protocol: protocol,
					HydratedInbound:   []byte(`{"type":"` + test.inboundType + `","tag":"` + tag + `",` + strings.TrimPrefix(inboundOptions, "{")),
					ChallengeRevision: hostresources.Revision("local-proxy-probe-binding")})
				if err != nil || len(sink) != 64 || strings.Contains(sink, username) || password != "" && strings.Contains(sink, password) {
					t.Fatalf("%s: expected a redacted sink revision, got %q, %v", protocol, sink, err)
				}
			}
		})
	}
}

func TestLocalProxyNetworkDialerRejectsArbitraryAndUDPTargets(t *testing.T) {
	server := M.ParseSocksaddr("127.0.0.1:1080")
	dialer := localProxyNetworkDialer{server: server}
	if _, err := dialer.DialContext(t.Context(), "tcp", M.ParseSocksaddr("127.0.0.1:1081")); err == nil {
		t.Fatal("arbitrary TCP destination was accepted")
	}
	if _, err := dialer.DialContext(t.Context(), "udp", server); err == nil {
		t.Fatal("UDP destination was accepted")
	}
	if _, err := dialer.ListenPacket(t.Context(), server); err == nil {
		t.Fatal("fixed SOCKS UDP listener was accepted")
	}
}

func reserveTCPPort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}
