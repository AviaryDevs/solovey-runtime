package clientconfig

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestRenderPeerConfigsUsesSuppliedKeysAndClientRoutesOnly(t *testing.T) {
	key := func(n byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{n}, 32)) }
	server, own, external := key(11), key(22), key(33)
	serverPublic, err := peerConfigPublicKey(server)
	if err != nil {
		t.Fatal(err)
	}
	peerPublic, err := peerConfigPublicKey(own)
	if err != nil {
		t.Fatal(err)
	}
	externalPublic, err := peerConfigPublicKey(external)
	if err != nil {
		t.Fatal(err)
	}
	options := []byte(`{"private_key":"` + server + `","listen_port":43210,"mtu":1360,"amnezia":{"jc":4,"h1":"2-9"},"peers":[{"public_key":"` + externalPublic + `","allowed_ips":["192.0.2.4/32"]},{"public_key":"` + peerPublic + `","allowed_ips":["192.0.2.8/32"],"persistent_keepalive_interval":10}]}`)
	extension := []byte(`{"keys":[{"public_key":"` + peerPublic + `","private_key":"` + own + `"}],"publicEndpoint":"edge.example:50000","dns":["192.0.2.53"],"clientAllowedIPs":["203.0.113.0/24"],"clientKeepalive":21}`)
	configs, err := RenderPeerConfigs(options, extension, "fallback.example")
	if err != nil || len(configs) != 1 || configs[0].Peer != 2 {
		t.Fatalf("private configuration selection failed: %v (%d results)", err, len(configs))
	}
	for _, wanted := range []string{"PrivateKey = " + own, "Address = 192.0.2.8/32", "PublicKey = " + serverPublic, "Endpoint = edge.example:50000", "DNS = 192.0.2.53", "AllowedIPs = 203.0.113.0/24", "Jc = 4", "H1 = 2-9", "PersistentKeepalive = 21"} {
		if !strings.Contains(configs[0].Config, wanted+"\n") {
			t.Fatal("client configuration lost selected options")
		}
	}
	if strings.Contains(configs[0].Config, server) || strings.Contains(configs[0].Config, externalPublic) || !json.Valid(options) {
		t.Fatal("configuration leaked a server key or unmanaged peer")
	}
	invalid := bytes.Replace(extension, []byte(own), []byte(external), 1)
	if configs, err := RenderPeerConfigs(options, invalid, "fallback.example"); !errors.Is(err, ErrPeerConfigUnavailable) || configs != nil {
		t.Fatal("mismatched supplied key was exported")
	}
}
