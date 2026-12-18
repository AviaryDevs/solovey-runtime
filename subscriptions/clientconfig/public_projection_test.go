package clientconfig

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestPublicRemarkAndAddressTLSDoNotMutateSourceOrLeakPrivateNames(t *testing.T) {
	inbound := Inbound{Type: "trojan", Options: json.RawMessage(`{}`), OutJson: json.RawMessage(`{"type":"trojan","tag":"legacy","server":"example.com","server_port":443,"tls":{"enabled":true,"server_name":"base.example"}}`), Addrs: json.RawMessage(`[{"server":"[2001:db8::1]","server_port":443,"tls":{"server_name":"one.example"}},{"server":"two.example","server_port":443}]`)}
	config := json.RawMessage(`{"trojan":{"name":"private-auth","password":"fixture"},"_subscription":{"publicRemark":"Public"}}`)
	before := string(inbound.OutJson)
	set, err := BuildInboundOutbounds(config, []Inbound{inbound}, DeliveryPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(set.Tags, []string{"Public", "Public-2"}) {
		t.Fatal("public remark not applied")
	}
	if set.Outbounds[0]["server"] != "2001:db8::1" || set.Outbounds[1]["tls"].(map[string]any)["server_name"] != "base.example" {
		t.Fatal("address projection leaked another address's TLS override")
	}
	raw, _ := json.Marshal(set.Outbounds)
	if strings.Contains(string(raw), "private-auth") || strings.Contains(string(raw), "_subscription") {
		t.Fatal("private name or metadata object entered public output")
	}
	if string(inbound.OutJson) != before {
		t.Fatal("projection mutated stored source")
	}
	legacy, err := BuildInboundOutbounds(json.RawMessage(`{"trojan":{"password":"fixture"}}`), []Inbound{inbound}, DeliveryPolicy{})
	if err != nil || !reflect.DeepEqual(legacy.Tags, []string{"1.legacy", "2.legacy"}) {
		t.Fatal("absent public metadata changed existing labels")
	}
}
