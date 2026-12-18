package zapretcore

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestDesiredZapretBindingProjectionPreservesStoredSource(t *testing.T) {
	source := json.RawMessage(`{"routing_mark":"0x40000000","zapret":{"outboundRef":"edge","enabled":true,"strategyRef":"fixture"}}`)
	before := bytes.Clone(source)
	fields, binding, err := ParseBinding("direct", "edge", source)
	if err != nil || binding == nil || !binding.Enabled || binding.StrategyRef != "fixture" {
		t.Fatalf("desired attachment not decoded without the component: %v", err)
	}
	dial, err := ProjectDial(fields, RouteDefaults{BindInterface: "wan0"})
	if err != nil || dial.Interface != "wan0" || dial.RoutingMark != 0x40000000 {
		t.Fatalf("dial projection did not preserve selected settings: %+v, %v", dial, err)
	}
	native, err := NativeOptions("direct", "edge", source)
	if err != nil || !bytes.Equal(native, []byte(`{"routing_mark":"0x40000000"}`)) || !bytes.Equal(source, before) {
		t.Fatal("native validation left attachment fields or changed desired state")
	}
	for _, invalid := range []json.RawMessage{
		json.RawMessage(`{"protect_path":"fixture"}`),
		json.RawMessage(`{"zapret":{"outboundRef":"wrong","enabled":true,"strategyRef":"fixture"}}`),
		json.RawMessage(`{"zapret":{"outboundRef":"edge","enabled":true,"enabled":false,"strategyRef":"fixture"}}`),
	} {
		if projected, err := NativeOptions("direct", "edge", invalid); err == nil || !bytes.Equal(projected, invalid) {
			t.Fatal("invalid desired state was accepted or changed")
		}
	}
}
