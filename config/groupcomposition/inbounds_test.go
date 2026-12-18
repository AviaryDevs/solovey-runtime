package groupcomposition

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
)

func TestGroupsKeepOneCanonicalOwnerWithoutCopyingChildren(t *testing.T) {
	rows := []Entity{
		{Type: "socks", Tag: "first", Options: json.RawMessage(`{"listen_port":1080}`)},
		{Type: "trojan", Tag: "second"},
		{Type: "bond", Tag: "bundle", Options: json.RawMessage(`{"inbounds":["second","first"]}`)},
	}
	before, _ := json.Marshal(rows)
	index, err := BuildInbounds(rows)
	if err != nil {
		t.Fatal(err)
	}
	if index.Root("first") != "bundle" || index.Root("second") != "bundle" || index.Root("ordinary") != "ordinary" {
		t.Fatal("member reapply did not resolve to its canonical root")
	}
	if got := index.Members("bundle"); !reflect.DeepEqual(got, []string{"second", "first"}) {
		t.Fatal("member order changed")
	}
	returned := index.Members("bundle")
	returned[0] = "changed"
	if index.Members("bundle")[0] != "second" {
		t.Fatal("caller mutated canonical membership")
	}
	after, _ := json.Marshal(rows)
	if string(before) != string(after) {
		t.Fatal("building composition mutated persisted state")
	}
	input := json.RawMessage(`{"type":"bond","tag":"bundle","inbounds":["second","first"]}`)
	result, err := index.Render("bundle", input, func(tag string) (json.RawMessage, error) {
		return json.Marshal(map[string]string{"tag": tag})
	})
	if err != nil || string(result) != `{"inbounds":[{"tag":"second"},{"tag":"first"}],"tag":"bundle","type":"bond"}` {
		t.Fatalf("native group projection changed: %s, %v", result, err)
	}
	memberErr := errors.New("member credentials unavailable")
	if result, err := index.Render("bundle", input, func(string) (json.RawMessage, error) { return nil, memberErr }); !errors.Is(err, memberErr) || result != nil {
		t.Fatal("member rejection published a partial group or lost its error")
	}
}

func TestGroupsRejectAmbiguousOwnershipAndInvalidReferences(t *testing.T) {
	for name, groups := range map[string][]Entity{
		"missing":         {{Type: "bond", Tag: "root", Options: json.RawMessage(`{"inbounds":["missing"]}`)}},
		"self":            {{Type: "bond", Tag: "root", Options: json.RawMessage(`{"inbounds":["root"]}`)}},
		"duplicate":       {{Type: "bond", Tag: "root", Options: json.RawMessage(`{"inbounds":["member","member"]}`)}},
		"shared":          {{Type: "bond", Tag: "one", Options: json.RawMessage(`{"inbounds":["member"]}`)}, {Type: "core-failover", Tag: "two", Options: json.RawMessage(`{"inbounds":["member"]}`)}},
		"nested":          {{Type: "bond", Tag: "one", Options: json.RawMessage(`{"inbounds":["two"]}`)}, {Type: "core-failover", Tag: "two", Options: json.RawMessage(`{"inbounds":["member"]}`)}},
		"embedded-copy":   {{Type: "bond", Tag: "root", Options: json.RawMessage(`{"inbounds":[{"type":"socks","tag":"member"}]}`)}},
		"empty":           {{Type: "bond", Tag: "root", Options: json.RawMessage(`{"inbounds":[]}`)}},
		"null-member":     {{Type: "bond", Tag: "root", Options: json.RawMessage(`{"inbounds":[null]}`)}},
		"duplicate-field": {{Type: "bond", Tag: "root", Options: json.RawMessage(`{"inbounds":["member"],"inbounds":["member"]}`)}},
	} {
		t.Run(name, func(t *testing.T) {
			rows := append([]Entity{{Type: "socks", Tag: "member"}}, groups...)
			if _, err := BuildInbounds(rows); err == nil {
				t.Fatal("accepted invalid/ambiguous group")
			}
		})
	}
}

func TestOrdinaryFailoverPolicyIsNotAnInboundComposition(t *testing.T) {
	if IsGroup("failover") {
		t.Fatal("canonical Failover policy was reinterpreted as a core group")
	}
	if _, err := InboundMembers("socks", json.RawMessage(`not-group-options`)); err != nil {
		t.Fatal(err)
	}
}
