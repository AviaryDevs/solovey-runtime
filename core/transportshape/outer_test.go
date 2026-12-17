package transportshape

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/AviaryDevs/solovey-host/network/intent"
	"github.com/AviaryDevs/solovey-runtime/core/registry"
	C "github.com/sagernet/sing-box/constant"
)

func TestOutboundOuterSocketProjection(t *testing.T) {
	domainTCP := func(kind string) OuterSocket {
		return OuterSocket{Kind: kind, Port: 443, Network: OuterTCP}
	}
	for _, tc := range []struct {
		name, kind, fields string
		want               OuterSocket
		deny               string
	}{
		{"trusttunnel-http2", "trusttunnel", `"server":"proxy.example","server_port":443,"network":"udp","multiplex":{"enabled":true}`, domainTCP("trusttunnel"), ""},
		{"trusttunnel-http3", "trusttunnel", `"server":"2001:db8::2","server_port":443,"quic":true,"network":"tcp"`, OuterSocket{Kind: "trusttunnel", Port: 443, Family: FamilyIPv6, Network: OuterUDP}, ""},
		{"trusttunnel-invalid-quic", "trusttunnel", `"server":"proxy.example","server_port":443,"quic":"on"`, OuterSocket{}, "invalid TrustTunnel endpoint or QUIC option"},
		{"mieru-tcp", "mieru", `"server":"proxy.example","server_port":443,"transport":"TCP"`, domainTCP("mieru"), ""},
		{"mieru-udp-union", "mieru", `"server":"198.18.0.2","server_port":443,"server_ports":["444-447","446-448","00100-00101"],"transport":"UDP"`, OuterSocket{Kind: "mieru", Family: FamilyIPv4, Network: OuterUDP,
			PortRanges: []intent.PortInterval{{First: 100, Last: 101}, {First: 443, Last: 448}}}, ""},
		{"mieru-tcp-range", "mieru", `"server":"2001:db8::2","server_ports":"443-444","transport":"TCP"`, OuterSocket{Kind: "mieru", Family: FamilyIPv6, Network: OuterTCP,
			PortRanges: []intent.PortInterval{{First: 443, Last: 444}}}, ""},
		{"mieru-no-transport", "mieru", `"server":"proxy.example","server_port":443`, OuterSocket{}, "transport must be TCP or UDP"},
		{"mieru-invalid-range", "mieru", `"server":"proxy.example","server_ports":["0-65535"],"transport":"TCP"`, OuterSocket{}, "Mieru server_ports entry 1"},
		{"mieru-invalid-suffix", "mieru", `"server":"proxy.example","server_ports":"443-444x","transport":"UDP"`, OuterSocket{}, "Mieru server_ports entry 1"},
		{"sudoku-masked", "sudoku", `"server":"proxy.example","server_port":443,"http_mask":{"enabled":true,"mode":"ws","host":"other.example"}`, domainTCP("sudoku"), ""},
		{"sudoku-off-endpoint", "sudoku", `"server":"127.0.0.1","server_port":443`, OuterSocket{}, "admitted egress"},
		{"http-ipv4", "http", `"server":"198.18.0.2","server_port":3128`, OuterSocket{Kind: "http", Port: 3128, Family: FamilyIPv4}, ""},
		{"http-hostname", "http", `"server":"proxy.example","server_port":443`, OuterSocket{Kind: "http", Port: 443}, ""},

		{"http-no-port", "http", `"server":"198.18.0.2"`, OuterSocket{}, "explicit outer port"},
		{"http-loopback", "http", `"server":"127.0.0.1","server_port":3128`, OuterSocket{}, "admitted egress"},
		{"naive-h2", "naive", `"server":"198.18.0.2","server_port":8443`, OuterSocket{Kind: "naive", Port: 8443, Family: FamilyIPv4, Network: OuterTCP}, ""},
		{"naive-h3", "naive", `"server":"198.18.0.2","server_port":8443,"quic":true`, OuterSocket{Kind: "naive", Port: 8443, Family: FamilyIPv4, Network: OuterUDP}, ""},

		{"snell-v4", "snell", `"server":"proxy.example","server_port":443,"version":4`, OuterSocket{Kind: "snell", Port: 443}, ""},
		{"snell-v6-logical-udp", "snell", `"server":"2001:db8::2","server_port":443,"version":6,"network":"udp"`, OuterSocket{Kind: "snell", Port: 443, Family: FamilyIPv6}, ""},

		{"hysteria-v1-fixed", "hysteria", `"server":"198.18.0.2","server_port":443,"obfs":"fixture","network":"tcp"`, OuterSocket{Kind: "hysteria", Port: 443, Family: FamilyIPv4}, ""},
		{"hysteria-v1-hops", "hysteria", `"server":"proxy.example","server_ports":"443:444"`, OuterSocket{Kind: "hysteria",
			PortRanges: []intent.PortInterval{{First: 443, Last: 444}}}, ""},
		{"hysteria-v1-no-port", "hysteria", `"server":"proxy.example","server_ports":["444:443"]`, OuterSocket{}, "explicit outer port"},
		{"hysteria-ipv6", "hysteria2", `"server":"2001:db8::2","server_port":443`, OuterSocket{Kind: "hysteria2", Port: 443, Family: FamilyIPv6}, ""},
		{"hysteria-realm", "hysteria2", `"realm":{}`, OuterSocket{}, "dynamic peer sockets"},
		{"hysteria-hop", "hysteria2", `"server":"198.18.0.2","server_ports":["444:445","443:444","65535:"]`, OuterSocket{Kind: "hysteria2", Family: FamilyIPv4,
			PortRanges: []intent.PortInterval{{First: 443, Last: 445}, {First: 65535, Last: 65535}}}, ""},
		{"hysteria-hop-overrides-fixed", "hysteria2", `"server":"proxy.example","server_port":80,"server_ports":"443:444"`, OuterSocket{Kind: "hysteria2",
			PortRanges: []intent.PortInterval{{First: 443, Last: 444}}}, ""},
		{"hysteria-hop-empty", "hysteria2", `"server":"198.18.0.2","server_port":443,"server_ports":["444:443"]`, OuterSocket{Kind: "hysteria2", Port: 443, Family: FamilyIPv4}, ""},
		{"hysteria-hop-zero", "hysteria2", `"server":"198.18.0.2","server_ports":[":443"]`, OuterSocket{}, "includes UDP port 0"},
		{"hysteria-hop-invalid", "hysteria2", `"server":"198.18.0.2","server_ports":["443:65536"]`, OuterSocket{}, "invalid end port"},
		{"vless-logical-udp", "vless", `"server":"proxy.example","server_port":443,"network":"udp","multiplex":{"enabled":true}`, domainTCP("vless"), ""},
		{"vmess-ws", "vmess", `"server":"proxy.example","server_port":443,"transport":{"type":"ws","path":"/socket"}`, domainTCP("vmess"), ""},
		{"trojan-quic", "trojan", `"server":"proxy.example","server_port":443,"transport":{"type":"quic"}`, OuterSocket{Kind: "trojan", Port: 443, Network: OuterUDP}, ""},
		{"vless-xhttp-download-detour", "vless", `"server":"proxy.example","server_port":443,"transport":{"type":"xhttp","download":{"server":"proxy.example","server_port":443,"detour":"elsewhere"}}`, OuterSocket{}, "own detour"},
		{"vless-xhttp-download-port", "vless", `"server":"proxy.example","server_port":443,"transport":{"type":"xhttp","download":{"server":"proxy.example","server_port":8443}}`, OuterSocket{}, "same server, port and outer transport"},
		{"vless-xhttp-download-network", "vless", `"server":"proxy.example","server_port":443,"transport":{"type":"xhttp","download":{"server":"proxy.example","server_port":443,"tls":{"enabled":true,"alpn":"h3"}}}`, OuterSocket{}, "same server, port and outer transport"},
		{"vless-xhttp-download-shared", "vless", `"server":"proxy.example","server_port":443,"transport":{"type":"xhttp","download":{"server":"proxy.example","server_port":443,"path":"/download","tls":{"enabled":true,"alpn":"h2"}}},"tls":{"enabled":true,"alpn":["http/1.1"]}`, domainTCP("vless"), ""},
		{"vless-xhttp-http2", "vless", `"server":"proxy.example","server_port":443,"transport":{"type":"xhttp"},"tls":{"enabled":true,"alpn":["h2","h3"]}`, domainTCP("vless"), ""},
		{"vless-xhttp-http3", "vless", `"server":"proxy.example","server_port":443,"transport":{"type":"xhttp"},"tls":{"enabled":true,"alpn":"h3"}`, OuterSocket{Kind: "vless", Port: 443, Network: OuterUDP}, ""},
		{"vless-xhttp-plain", "vless", `"server":"proxy.example","server_port":443,"transport":{"type":"xhttp","download":null},"tls":{"enabled":false,"alpn":"h3"}`, domainTCP("vless"), ""},
		{"vless-mkcp", "vless", `"server":"proxy.example","server_port":443,"transport":{"type":"mkcp"},"network":"tcp"`, OuterSocket{Kind: "vless", Port: 443, Network: OuterUDP}, ""},
		{"tuic-ipv6", "tuic", `"server":"2001:db8::2","server_port":443,"network":"tcp"`, OuterSocket{Kind: "tuic", Port: 443, Family: FamilyIPv6}, ""},

		{"shadowsocks-native", "shadowsocks", `"server":"proxy.example","server_port":443,"network":"tcp"`, OuterSocket{Kind: "shadowsocks", Port: 443, Network: OuterTCPUDP}, ""},
		{"shadowsocks-uot", "shadowsocks", `"server":"proxy.example","server_port":443,"udp_over_tcp":true`, domainTCP("shadowsocks"), ""},
		{"shadowsocks-multiplex", "shadowsocks", `"server":"proxy.example","server_port":443,"multiplex":{"enabled":true}`, domainTCP("shadowsocks"), ""},
		{"shadowsocks-obfs", "shadowsocks", `"server":"proxy.example","server_port":443,"plugin":"obfs-local"`, OuterSocket{Kind: "shadowsocks", Port: 443, Network: OuterTCPUDP}, ""},
		{"shadowsocks-obfs-tls-uot", "shadowsocks", `"server":"proxy.example","server_port":443,"plugin":"obfs-local","plugin_opts":"obfs=tls","udp_over_tcp":true`, domainTCP("shadowsocks"), ""},
		{"shadowsocks-plugin-default", "shadowsocks", `"server":"proxy.example","server_port":443,"plugin":"v2ray-plugin"`, OuterSocket{Kind: "shadowsocks", Port: 443, Network: OuterTCPUDP}, ""},
		{"shadowsocks-plugin-websocket", "shadowsocks", `"server":"proxy.example","server_port":443,"plugin":"v2ray-plugin","plugin_opts":"path=/foo\\;mode=quic;mode=websocket;mode=quic","multiplex":{"enabled":true}`, domainTCP("shadowsocks"), ""},
		{"shadowsocks-plugin-quic", "shadowsocks", `"server":"proxy.example","server_port":443,"plugin":"v2ray-plugin","plugin_opts":"tls;mo\\de=quic;mode=websocket"`, OuterSocket{Kind: "shadowsocks", Port: 443, Network: OuterUDP}, ""},
		{"shadowsocks-plugin-unknown", "shadowsocks", `"server":"proxy.example","server_port":443,"plugin":"unknown"`, OuterSocket{}, "no qualified socket handoff"},
		{"shadowsocks-plugin-invalid", "shadowsocks", `"server":"proxy.example","server_port":443,"plugin":"v2ray-plugin","plugin_opts":"mode="`, OuterSocket{}, "requires WebSocket or QUIC mode"},
		{"shadowsocks-plugin-invalid-escape", "shadowsocks", `"server":"proxy.example","server_port":443,"plugin":"v2ray-plugin","plugin_opts":"path=/foo\\"`, OuterSocket{}, "invalid Shadowsocks plugin options"},
		{"socks4a", "socks", `"server":"proxy.example","server_port":443,"version":"4a"`, OuterSocket{Kind: "socks", Port: 443}, ""},
		{"socks5-uot", "socks", `"server":"proxy.example","server_port":443,"udp_over_tcp":{"enabled":true}`, OuterSocket{Kind: "socks", Port: 443}, ""},
		{"socks5-negotiated", "socks", `"server":"proxy.example","server_port":443,"network":"tcp"`, OuterSocket{}, "server-selected relay"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !C.WithQUIC && (tc.kind == C.TypeHysteria || tc.kind == C.TypeHysteria2 || tc.name == "tuic-ipv6" || tc.name == "trojan-quic") {
				t.Skip("requires the QUIC Core build")
			}
			projected, err := ProjectOutbound(tc.kind, json.RawMessage(`{`+tc.fields+`}`))
			switch tc.kind {
			case "trusttunnel", "mieru", "sudoku":
				if !registry.Resolve("outbounds", tc.kind).Available() {
					tc.deny = "requires Shtorm Extended"
				}
			case "naive":
				if tc.deny == "" && !registry.Resolve("outbounds", tc.kind).Available() {
					tc.deny = "requires a Core with native Cronet"
				}
			}
			if tc.name == "shadowsocks-plugin-quic" && !C.WithQUIC {
				tc.deny = "does not support the Shadowsocks QUIC plugin mode"
			}
			if strings.HasPrefix(tc.name, "vless-xhttp-") && !registry.ResolveTransport("xhttp").Available() {
				tc.deny = "XHTTP is unavailable in this Core build"
			}
			if tc.name == "vless-mkcp" && !registry.ResolveTransport("mkcp").Available() {
				tc.deny = "mKCP is unavailable in this Core build"
			}
			if tc.deny != "" {
				if err == nil || !strings.Contains(err.Error(), tc.deny) {
					t.Fatalf("unqualified path crossed the admission boundary: %+v, %v", projected, err)
				}
				return
			}
			if err != nil || !projected.Equal(tc.want) || !projected.Valid() {
				t.Fatalf("unexpected outer socket: %+v, %v", projected, err)
			}
		})
	}
}
