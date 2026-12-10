package groupcomposition

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestNativeOutboundGroupRenderAndRoundTrip(t *testing.T) {
	for _, tc := range []struct {
		kind, native, raw string
	}{
		{"bond", "bond", `{"type":"bond","outbounds":[{"outbound":"primary","count":2,"download_ratio":25,"upload_ratio":25},{"outbound":"secondary","download_ratio":50,"upload_ratio":50}]}`},
		{"core-failover", "failover", `{"type":"core-failover","outbounds":["primary","secondary"],"strategy":"cycle","delay":"5ms"}`},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			raw := json.RawMessage(tc.raw)
			index, err := BuildOutbounds([]Entity{
				{Tag: "primary", Type: "direct"},
				{Tag: "secondary", Type: "block"},
				{Tag: "group", Type: tc.kind, Options: raw},
			})
			if err != nil {
				t.Fatal(err)
			}
			members := index.Members("group")
			if len(members) != 2 || members[0].Outbound != "primary" || members[1].Outbound != "secondary" {
				t.Fatalf("member order changed: %+v", members)
			}
			members[0].Outbound = "unowned"
			native, err := index.Render(tc.kind, "group", raw)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(native), `"type":"`+tc.native+`"`) || strings.Count(string(native), `"type":"selector"`) != 2 {
				t.Fatalf("native projection did not borrow both members: %s", native)
			}
			canonical, err := CanonicalReferences(tc.native, native)
			if err != nil {
				t.Fatalf("round trip rewrote input or failed: %v", err)
			}
			var before, after any
			if json.Unmarshal(raw, &before) != nil || json.Unmarshal(canonical, &after) != nil || !reflect.DeepEqual(before, after) {
				t.Fatalf("round trip lost desired options: %s", canonical)
			}
		})
	}
}

func TestNativeOutboundGroupRejectsInvalidOwnershipAndOptions(t *testing.T) {
	for _, tc := range []struct {
		name, kind, options, want string
	}{
		{"cycle", "core-failover", `{"outbounds":["group"]}`, "OUTBOUND_GROUP_CYCLE"},
		{"missing", "core-failover", `{"outbounds":["missing"]}`, "OUTBOUND_GROUP_MEMBER_MISSING"},
		{"ratio", "bond", `{"outbounds":[{"outbound":"primary","download_ratio":39,"upload_ratio":100}]}`, "OUTBOUND_BOND_RATIOS_INVALID"},
		{"ambiguous", "core-failover", `{"outbounds":["primary"],"outbounds":["group"]}`, "OUTBOUND_GROUP_OPTIONS_INVALID"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := BuildOutbounds([]Entity{{Tag: "primary", Type: "direct"}, {Tag: "group", Type: tc.kind, Options: json.RawMessage(tc.options)}})
			if err == nil || !strings.HasPrefix(err.Error(), tc.want) {
				t.Fatalf("got %v, want %s", err, tc.want)
			}
		})
	}
}
