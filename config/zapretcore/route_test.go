package zapretcore

import (
	"errors"
	"strings"
	"testing"

	"encoding/json"
)

func TestZapretInterfaceRouteDefaults(t *testing.T) {
	for _, tc := range []struct {
		name, route, dial, want string
	}{
		{"unrelated fixed default", `"default_interface":"lan0"`, `,"bind_interface":"wan0"`, ""},
		{"unrelated auto-detect", `"auto_detect_interface":true`, `,"inet6_bind_address":"2001:db8::5"`, ""},
		{"explicit unspecified IPv4 still suppresses default", `"default_interface":"lan0"`, `,"inet4_bind_address":"0.0.0.0"`, ""},
		{"inactive defaults", `"default_interface":"","auto_detect_interface":false`, "", ""},
		{"fixed default verified by broker", `"default_interface":"wan0"`, "", ""},
		{"fixed default takes precedence", `"default_interface":"wan0","auto_detect_interface":true`, "", ""},
		{"inherited native auto-detect", `"auto_detect_interface":true`, `,"inet4_bind_address":null`, ""},
		{"invalid auto-detect", `"auto_detect_interface":"true"`, "", "invalid route.auto_detect_interface"},
		{"invalid default", `"default_interface":5`, `,"bind_interface":"wan0"`, "invalid route.default_interface"},
		{"reserved mark still rejected", `"default_mark":17`, `,"bind_interface":"wan0"`, "route.default_mark overlaps Zapret bits"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := []byte(`{"route":{` + tc.route + `},"outbounds":[{"type":"direct","tag":"selected"` + tc.dial + `},{"type":"direct","tag":"control"}]}`)
			err := validateRouteFixture(config)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if !errors.Is(err, ErrPacketPathUnqualified) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v, want %q", err, tc.want)
			}
		})
	}
}

func TestZapretCoreProfileChecksMarkDomain(t *testing.T) {
	for _, tc := range []struct {
		config string
		want   bool
	}{
		{`{"outbounds":[{"tag":"selected","routing_mark":"0x40000000"}]}`, true},
		{`{"outbounds":[{"tag":"selected","routing_mark":"0x40000040"}]}`, false},
		{`{"outbounds":[{"tag":"ordinary","routing_mark":"0x40000000"}]}`, true},
		{`{"endpoints":[{"tag":"endpoint","routing_mark":"0x40000000"}]}`, true},
		{`{"route":{"default_mark":"0x40000000"},"outbounds":[{"tag":"selected","routing_mark":"0x80000000"}]}`, true},
		{`{"route":{"default_mark":1073741824},"outbounds":[{"tag":"selected"}]}`, true},
	} {
		if err := validateRouteFixture([]byte(tc.config)); tc.want && err != nil || !tc.want && !errors.Is(err, ErrPacketPathUnqualified) {
			t.Errorf("%s: got %v, accept = %t", tc.config, err, tc.want)
		}
	}
}

func TestZapretCoreProfileOnlyIgnoresDecodedZeroMarks(t *testing.T) {
	for _, tc := range []struct {
		mark string
		want bool
	}{
		{`0`, true}, {`"0x00"`, true}, {`"0b_0"`, true},
		{`1`, false}, {`"0xAB"`, false}, {`null`, false}, {`""`, false}, {`false`, false}, {`4294967296`, false},
	} {
		t.Run(tc.mark, func(t *testing.T) {
			for _, config := range []string{
				`{"route":{"default_mark":` + tc.mark + `}}`,
				`{"outbounds":[{"tag":"selected","routing_mark":` + tc.mark + `}]}`,
				`{"outbounds":[{"tag":"unselected","routing_mark":` + tc.mark + `}]}`,
				`{"endpoints":[{"tag":"endpoint","routing_mark":` + tc.mark + `}]}`,
			} {
				err := validateRouteFixture([]byte(config))
				if tc.want && err != nil || !tc.want && !errors.Is(err, ErrPacketPathUnqualified) {
					t.Errorf("%s: got %v, accept = %t", config, err, tc.want)
				}
			}
		})
	}
}

func validateRouteFixture(config []byte) error {
	var profile CoreProfile
	if err := json.Unmarshal(config, &profile); err != nil {
		return err
	}
	return profile.ValidateRoute()
}
