package entityprojection

import (
	"encoding/json"
	"testing"

	"github.com/AviaryDevs/solovey-runtime/config/tagrefs"
)

func TestUnavailableInboundGroupDoesNotExposeCanonicalMembers(t *testing.T) {
	rows := []tagrefs.Entity{
		{Type: "core-failover", Tag: "group", Options: json.RawMessage(`{"inbounds":["member"]}`)},
		{Type: "socks", Tag: "member", Options: json.RawMessage(`{}`)},
		{Type: "socks", Tag: "independent", Options: json.RawMessage(`{}`)},
	}
	// Use a hidden identity to exercise the unavailable-provider path on both
	// Official and Extended, independently of the linked group's build facts.
	resolver := Resolver{Identify: func(category, kind string) Identity {
		if kind == "core-failover" {
			return Identity{RuntimeType: "failover", Hidden: true}
		}
		return Identity{RuntimeType: kind}
	}}
	facts, err := resolver.InboundEligibility(rows)
	if err != nil {
		t.Fatal(err)
	}
	if facts["group"].Available || facts["member"].Available || facts["member"].Reason != "INBOUND_GROUP_UNAVAILABLE" {
		t.Fatal("unavailable group exposed a member")
	}
	if !facts["independent"].Available {
		t.Fatal("group projection changed an independent inbound")
	}
}
