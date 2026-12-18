package entityprojection

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/AviaryDevs/solovey-runtime/config/tagrefs"
)

func TestOutboundGroupOmissionsAreTransitiveButDoNotHideOtherMembers(t *testing.T) {
	// Make both groups available independent of the linked provider. Group
	// structure is selected using canonical names, not the provider alias.
	r := Resolver{Identify: func(category, kind string) Identity {
		if category == "outbounds" && kind == "core-failover" {
			return Identity{RuntimeType: "selector"}
		}
		return Identity{RuntimeType: kind}
	}}
	desired := tagrefs.ProjectionRows{Outbounds: []tagrefs.Entity{
		{Tag: "top", Type: "core-failover", Options: json.RawMessage(`{"outbounds":["nested","plain"]}`)},
		{Tag: "nested", Type: "core-failover", Options: json.RawMessage(`{"outbounds":["reserved"]}`)},
		{Tag: "reserved", Type: "unavailable", Options: json.RawMessage(`{}`)},
		{Tag: "plain", Type: "direct", Options: json.RawMessage(`{}`)},
	}}
	selection, err := r.Select(desired)
	if err != nil || len(selection.Omitted) != 3 || len(selection.Included.Outbounds) != 1 || selection.Included.Outbounds[0].Tag != "plain" {
		t.Fatalf("incorrect outbound projection: %+v (%v)", selection, err)
	}
	for _, row := range selection.Omitted[:2] {
		if row.Capability.Reason != "OUTBOUND_GROUP_MEMBER_UNAVAILABLE" {
			t.Fatal(row.Capability.Reason)
		}
	}
	if report, err := selection.ValidateReferences([]byte(`{"route":{"final":"plain"}}`)); err != nil || len(report.References) != 0 {
		t.Fatalf("an omitted group's references escaped to runtime: %+v (%v)", report, err)
	}
	desired.Outbounds[1].Options = json.RawMessage(`{"outbounds":["top"]}`)
	if _, err := r.Select(desired); err == nil || !strings.Contains(err.Error(), "OUTBOUND_GROUP_CYCLE") {
		t.Fatalf("unavailable desired state evaded structural validation: %v", err)
	}
}
