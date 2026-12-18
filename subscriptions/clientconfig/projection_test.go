package clientconfig

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestBuildInboundOutboundsSplitsMixed(t *testing.T) {
	set, err := BuildInboundOutbounds(json.RawMessage(`{}`), []Inbound{{
		Type:    "mixed",
		Addrs:   json.RawMessage(`[]`),
		OutJson: json.RawMessage(`{"type":"mixed","tag":"mixed-node","server":"127.0.0.1","server_port":1080}`),
		Options: json.RawMessage(`{}`),
	}}, DeliveryPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(set.Tags, []string{"mixed-node-socks", "mixed-node-http"}) {
		t.Fatalf("tags = %#v", set.Tags)
	}
	if set.Outbounds[0]["type"] != "socks" || set.Outbounds[1]["type"] != "http" {
		t.Fatalf("mixed outbounds = %#v", set.Outbounds)
	}
}

func TestBuildInboundOutboundsStripsVLESSFlowForNonTCP(t *testing.T) {
	set, err := BuildInboundOutbounds(json.RawMessage(`{
		"vless": {"uuid":"11111111-1111-4111-8111-111111111111","flow":"xtls-rprx-vision"}
	}`), []Inbound{{
		Type:    "vless",
		HasTLS:  true,
		Addrs:   json.RawMessage(`[]`),
		OutJson: json.RawMessage(`{"type":"vless","tag":"vless-node","server":"example.com","server_port":443,"transport":{"type":"grpc"}}`),
		Options: json.RawMessage(`{}`),
	}}, DeliveryPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := set.Outbounds[0]["flow"]; ok {
		t.Fatalf("flow should be stripped for non-TCP transport: %#v", set.Outbounds[0])
	}
	if set.Outbounds[0]["uuid"] != "11111111-1111-4111-8111-111111111111" {
		t.Fatalf("uuid was not merged: %#v", set.Outbounds[0])
	}
}

func TestAppendExternalLinkOutboundsNumbersOnlyWhenMultipleLinks(t *testing.T) {
	set := &OutboundSet{}
	AppendExternalLinkOutbounds(set, []string{
		"trojan://pass@example-a.com:443#node",
		"trojan://pass@example-b.com:443#node",
	})
	if !reflect.DeepEqual(set.Tags, []string{"1.node", "2.node"}) {
		t.Fatalf("tags = %#v", set.Tags)
	}
}
