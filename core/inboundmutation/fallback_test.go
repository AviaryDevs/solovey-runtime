package inboundmutation

import (
	"encoding/json"
	"reflect"
	"testing"
)

func equalJSON(t *testing.T, actual, expected []byte) {
	t.Helper()
	var left, right any
	if json.Unmarshal(actual, &left) != nil || json.Unmarshal(expected, &right) != nil || !reflect.DeepEqual(left, right) {
		t.Fatal("fallback rewrite did not preserve the expected native JSON")
	}
}

func TestNativeFallbackBeforeImages(t *testing.T) {
	target := Target{Server: "127.0.0.1", Port: 8443}
	before := Target{Server: "configured.example.invalid", Port: 443}
	t.Run("Reality", func(t *testing.T) {
		raw := []byte(`{"enabled":true,"reality":{"handshake":{"server":"configured.example.invalid","server_port":443,"detour":"owned"},"short_id":["01"]}}`)
		changed, previous, err := PatchRealityHandshake(raw, target)
		if err != nil || previous != before {
			t.Fatalf("invalid Reality before-image: %v", err)
		}
		equalJSON(t, changed, []byte(`{"enabled":true,"reality":{"handshake":{"server":"127.0.0.1","server_port":8443,"detour":"owned"},"short_id":["01"]}}`))
		restored, _, err := PatchRealityHandshake(changed, previous)
		if err != nil {
			t.Fatal(err)
		}
		equalJSON(t, restored, raw)
	})
	t.Run("Trojan", func(t *testing.T) {
		raw := []byte(`{"listen_port":443,"fallback":{"server":"configured.example.invalid","server_port":443},"fallback_for_alpn":{"h2":{"server":"h2.example.invalid","server_port":1443},"http/1.1":{"server":"http.example.invalid","server_port":2443}}}`)
		changed, previous, err := PatchTrojanFallback(raw, target)
		if err != nil || previous != before {
			t.Fatalf("invalid Trojan before-image: %v", err)
		}
		restored, _, err := PatchTrojanFallback(changed, previous)
		if err != nil {
			t.Fatal(err)
		}
		equalJSON(t, restored, raw)
		if partial, _, _, err := PatchTrojanALPN(raw, []string{"h2"}, target, false); err == nil || partial != nil {
			t.Fatal("partial ALPN selection changed native configuration")
		}
		for _, replaceDefault := range []bool{false, true} {
			changed, previous, previousDefault, err := PatchTrojanALPN(raw, []string{"http/1.1", "h2"}, target, replaceDefault)
			if err != nil || len(previous) != 2 || previous[0].ALPN != "h2" || previous[1].ALPN != "http/1.1" || (previousDefault != nil) != replaceDefault {
				t.Fatalf("invalid ALPN before-image: %v", err)
			}
			restored, err := RestoreTrojanALPN(changed, previous, previousDefault)
			if err != nil {
				t.Fatal(err)
			}
			equalJSON(t, restored, raw)
		}
	})
}
