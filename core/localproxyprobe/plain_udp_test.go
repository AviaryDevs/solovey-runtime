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
)

func TestRunShadowsocksUDPPerformsBoundedRequestResponse(t *testing.T) {
	port := reserveUDPPort(t)
	password := "fixture-secret-password"
	config := []byte(strings.ReplaceAll(`{"log":{"disabled":true},"inbounds":[{"type":"shadowsocks","tag":"udp-probe-in","listen":"127.0.0.1","listen_port":PORT,"network":"udp","method":"aes-128-gcm","password":"PASSWORD"}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`, "PORT", strconv.Itoa(port)))
	config = []byte(strings.ReplaceAll(string(config), "PASSWORD", password))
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

	if err := RunShadowsocksUDP(ctx, UDPRequest{Bind: "127.0.0.1", Port: uint16(port), AddressFamily: hostresources.AddressFamilyIPv4,
		HydratedInbound: []byte(`{"method":"aes-128-gcm","password":"` + password + `"}`), ChallengeRevision: hostresources.Revision("udp-probe-binding")}); err != nil {
		t.Fatal(err)
	}
}

func reserveUDPPort(t *testing.T) int {
	t.Helper()
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	port := listener.LocalAddr().(*net.UDPAddr).Port
	if err = listener.Close(); err != nil {
		t.Fatal(err)
	}
	return port
}
