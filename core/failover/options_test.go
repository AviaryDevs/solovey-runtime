package failover

import (
	"encoding/json"
	"net/url"
	"testing"
)

func assembleSelector(tag string, opts json.RawMessage) (json.RawMessage, error) {
	result, err := AssembleOutbounds(tag, opts, "direct")
	if err != nil {
		return nil, err
	}
	return result[len(result)-1], nil
}

func TestAssembleFailoverForCore(t *testing.T) {
	outbound := struct {
		Tag     string
		Options json.RawMessage
	}{
		Tag: "group",
		Options: json.RawMessage(`{
			"outbounds":["primary","backup"],
			"interrupt_exist_connections":true,
			"failover":{"probe_target":"https://example.com/","interval":"30s","hysteresis":2}
		}`),
	}
	got, err := assembleSelector(outbound.Tag, outbound.Options)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(got, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded["type"] != "selector" || decoded["default"] != "primary" {
		t.Fatalf("assembled selector = %#v", decoded)
	}
	if _, leaked := decoded["failover"]; leaked {
		t.Fatal("failover metadata leaked into sing-box config")
	}
	members, ok := decoded["outbounds"].([]any)
	if !ok || len(members) != 3 || members[2] != "direct" {
		t.Fatalf("members = %#v, want primary, backup, direct", decoded["outbounds"])
	}
}

func TestAssembleFailoverForCoreUsesCustomFinal(t *testing.T) {
	outbound := struct {
		Tag     string
		Options json.RawMessage
	}{
		Tag:     "group",
		Options: json.RawMessage(`{"outbounds":["primary"],"final":"backup"}`),
	}
	got, err := assembleSelector(outbound.Tag, outbound.Options)
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(got, &decoded); err != nil {
		t.Fatal(err)
	}
	members, ok := decoded["outbounds"].([]any)
	if !ok || len(members) != 2 || members[1] != "backup" {
		t.Fatalf("members = %#v, want primary, backup", decoded["outbounds"])
	}
}

func TestAssembleFailoverForCoreSupportsRejectFinal(t *testing.T) {
	outbound := struct {
		Tag     string
		Options json.RawMessage
	}{
		Tag:     "group",
		Options: json.RawMessage(`{"outbounds":["primary"],"final":"reject"}`),
	}
	configs, err := AssembleOutbounds(outbound.Tag, outbound.Options, "direct")
	if err != nil {
		t.Fatal(err)
	}
	if len(configs) != 2 {
		t.Fatalf("configs = %d, want block support + selector", len(configs))
	}
	var support map[string]any
	if err := json.Unmarshal(configs[0], &support); err != nil {
		t.Fatal(err)
	}
	if support["type"] != "block" || support["tag"] != FailoverRejectOutboundTag {
		t.Fatalf("support outbound = %#v", support)
	}
	var selector map[string]any
	if err := json.Unmarshal(configs[1], &selector); err != nil {
		t.Fatal(err)
	}
	members, ok := selector["outbounds"].([]any)
	if !ok || len(members) != 2 || members[1] != FailoverRejectOutboundTag {
		t.Fatalf("members = %#v, want primary, reject support tag", selector["outbounds"])
	}
}

func TestValidateFailoverGroup(t *testing.T) {
	types := map[string]string{"direct": "direct", "primary": "socks", "backup": "socks", "final": "socks", "selector": "selector"}
	validate := func(options string) error {
		return ValidateGroup("group", json.RawMessage(options), func() (map[string]string, error) { return types, nil },
			func(u *url.URL) bool { return u.Hostname() != "denied.example" })
	}

	if err := validate(`{"outbounds":["primary","backup"]}`); err != nil {
		t.Fatalf("valid group rejected: %v", err)
	}
	if err := validate(`{"outbounds":["primary"],"final":"reject"}`); err != nil {
		t.Fatalf("reject final rejected: %v", err)
	}
	if err := validate(`{"outbounds":["primary"],"final":"final"}`); err != nil {
		t.Fatalf("custom final rejected: %v", err)
	}
	for name, options := range map[string]string{
		"empty":               `{"outbounds":[]}`,
		"missing":             `{"outbounds":["missing"]}`,
		"group member":        `{"outbounds":["selector"]}`,
		"missing final":       `{"outbounds":["primary"],"final":"missing"}`,
		"group final":         `{"outbounds":["primary"],"final":"selector"}`,
		"self final":          `{"outbounds":["primary"],"final":"group"}`,
		"self reference":      `{"outbounds":["group"]}`,
		"duplicate":           `{"outbounds":["primary","primary"]}`,
		"bad scheme":          `{"outbounds":["primary"],"failover":{"probe_target":"ftp://example.com/"}}`,
		"denied by caller":    `{"outbounds":["primary"],"failover":{"probe_target":"https://denied.example/"}}`,
		"tiny interval":       `{"outbounds":["primary"],"failover":{"interval":"1s"}}`,
		"bad all-down policy": `{"outbounds":["primary"],"failover":{"all_down_policy":"unknown"}}`,
		"bad hysteresis":      `{"outbounds":["primary"],"failover":{"hysteresis":-1}}`,
	} {
		t.Run(name, func(t *testing.T) {
			if err := validate(options); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}
