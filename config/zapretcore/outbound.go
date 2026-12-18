// Package zapretcore validates desired attachment and Core projection shapes.
// It grants no installed authority and does not link the optional component.
package zapretcore

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/AviaryDevs/solovey-host/jsonvalue"
	hostoutbounds "github.com/AviaryDevs/solovey-host/outbounds"
	"github.com/AviaryDevs/solovey-runtime/config/baseconfig"
	"github.com/AviaryDevs/solovey-runtime/network/planner"
	"github.com/AviaryDevs/solovey-runtime/network/transportshape"
	"github.com/sagernet/sing-box/option"
)

const BindingOption = "zapret"

var (
	ErrPacketPathUnqualified = errors.New("ZAPRET_PACKET_PATH_UNQUALIFIED: a ready installed Zapret profile is required for this outbound")
	ErrBindingInvalid        = errors.New("ZAPRET_BINDING_INVALID: expected an outbound strategy binding")
)

type RouteDefaults struct {
	Mark                uint32
	BindInterface       string
	AutoDetectInterface bool
}

func ReadRouteDefaults(route map[string]json.RawMessage) (RouteDefaults, error) {
	mark, err := baseconfig.RouteDefaultMark(route)
	if err != nil {
		return RouteDefaults{}, fmt.Errorf("%w: %w", ErrPacketPathUnqualified, err)
	}
	if bits := mark &^ planner.ZapretRoutingMarkMask; bits != 0 {
		return RouteDefaults{}, fmt.Errorf("%w: route.default_mark overlaps Zapret bits 0x%x", ErrPacketPathUnqualified, bits)
	}
	name, autoDetect, err := baseconfig.RouteInterfaceDefaults(route)
	if err != nil {
		return RouteDefaults{}, fmt.Errorf("%w: %w", ErrPacketPathUnqualified, err)
	}
	return RouteDefaults{Mark: mark, BindInterface: name, AutoDetectInterface: autoDetect}, nil
}

type CoreProfile struct {
	Inbounds  []json.RawMessage
	Route     map[string]json.RawMessage
	Outbounds []map[string]json.RawMessage
	Endpoints []map[string]json.RawMessage
}

// ValidateRoute checks controls that conflict with prepared packet routing.
// The installed consumer must separately validate its inbound/TUN authority.
func (c CoreProfile) ValidateRoute() error {
	if _, err := ReadRouteDefaults(c.Route); err != nil {
		return err
	}
	for key := range c.Route {
		switch strings.ToLower(key) {
		case "default_network_namespace", "network_namespaces":
			return fmt.Errorf("%w: conflicting Core route control %s", ErrPacketPathUnqualified, key)
		}
	}
	for _, options := range append(c.Outbounds, c.Endpoints...) {
		for key, raw := range options {
			if !strings.EqualFold(key, "routing_mark") {
				continue
			}
			var mark option.FwMark
			if key != "routing_mark" || json.Unmarshal(raw, &mark) != nil {
				return fmt.Errorf("%w: invalid Dial field %s", ErrPacketPathUnqualified, key)
			}
			if bits := uint32(mark) &^ planner.ZapretRoutingMarkMask; bits != 0 {
				var tag string
				_ = json.Unmarshal(options["tag"], &tag)
				return fmt.Errorf("%w: %q routing_mark overlaps Zapret bits 0x%x", ErrPacketPathUnqualified, tag, bits)
			}
		}
	}
	return nil
}

// ParseBinding reads the attachment retained in the Outbound's desired options.
// It never needs the optional component, including when validating a backup.
func ParseBinding(kind, tag string, options json.RawMessage) (map[string]json.RawMessage, *hostoutbounds.ZapretBinding, error) {
	if len(options) == 0 {
		return nil, nil, nil
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(options, &fields); err != nil {
		return nil, nil, err
	}
	for key := range fields {
		if strings.EqualFold(key, "protect_path") {
			return nil, nil, errors.New("protect_path is reserved for installed Core socket admission")
		}
	}
	raw, present := fields[BindingOption]
	if !present {
		return nil, nil, nil
	}
	for key := range fields {
		if key != "detour" && strings.EqualFold(key, "detour") {
			return nil, nil, ErrBindingInvalid
		}
	}
	if len(raw) > 1024 || jsonvalue.StrictObject(options) != nil {
		return nil, nil, ErrBindingInvalid
	}
	var keys map[string]json.RawMessage
	if json.Unmarshal(raw, &keys) != nil || keys == nil {
		return nil, nil, ErrBindingInvalid
	}
	for key := range keys {
		if key != "outboundRef" && key != "enabled" && key != "strategyRef" {
			return nil, nil, ErrBindingInvalid
		}
	}
	var binding hostoutbounds.ZapretBinding
	var enabled *bool
	var detour string
	if json.Unmarshal(raw, &binding) != nil || json.Unmarshal(keys["enabled"], &enabled) != nil || enabled == nil ||
		(fields["detour"] != nil && json.Unmarshal(fields["detour"], &detour) != nil) {
		return nil, nil, ErrBindingInvalid
	}
	if err := binding.Validate(tag, kind, detour); err != nil {
		return nil, nil, err
	}
	return fields, &binding, nil
}

// Native schema validation excludes the validated desired attachment.
// The caller retains the complete options for persistence and lifecycle checks.
func NativeOptions(kind, tag string, options json.RawMessage) (json.RawMessage, error) {
	fields, binding, err := ParseBinding(kind, tag, options)
	if err != nil || binding == nil {
		return options, err
	}
	delete(fields, BindingOption)
	return json.Marshal(fields)
}

func ProjectDial(fields map[string]json.RawMessage, defaults RouteDefaults) (transportshape.DialBinding, error) {
	var dial transportshape.DialBinding
	useDefaultInterface := true
	for key, raw := range fields {
		field := strings.ToLower(key)
		switch field {
		case "protect_path":
			return dial, fmt.Errorf("%w: protect_path is reserved for installed Core socket admission", ErrPacketPathUnqualified)
		case "routing_mark":
			var mark option.FwMark
			if key != field || json.Unmarshal(raw, &mark) != nil {
				return dial, fmt.Errorf("%w: invalid Dial field %s", ErrPacketPathUnqualified, field)
			}
			if bits := uint32(mark) &^ planner.ZapretRoutingMarkMask; bits != 0 {
				return dial, fmt.Errorf("%w: routing_mark overlaps Zapret socket or packet mark bits 0x%x", ErrPacketPathUnqualified, bits)
			}
			dial.RoutingMark = uint32(mark)
		case "netns":
			var namespace *string
			if key != field || json.Unmarshal(raw, &namespace) != nil || namespace == nil {
				return dial, fmt.Errorf("%w: invalid Dial field %s", ErrPacketPathUnqualified, field)
			}
			if *namespace != "" {
				return dial, fmt.Errorf("%w: netns selects a namespace outside this broker's packet admission", ErrPacketPathUnqualified)
			}
		case "bind_interface", "inet4_bind_address", "inet6_bind_address":
			var entered *string
			if key != field || json.Unmarshal(raw, &entered) != nil {
				return dial, fmt.Errorf("%w: invalid Dial field %s", ErrPacketPathUnqualified, field)
			}
			if entered == nil {
				continue // The native option is unset; preserve the original JSON.
			}
			if field == "bind_interface" {
				dial.Interface = *entered
				continue
			}
			// A native source option suppresses the provider's default device
			// even when the entered address is unspecified.
			useDefaultInterface = false
			addr, err := netip.ParseAddr(*entered)
			if err != nil || field == "inet4_bind_address" && !addr.Is4() ||
				field == "inet6_bind_address" && (!addr.Is6() || addr.Is4In6() || addr.Zone() != "") {
				return dial, fmt.Errorf("%w: invalid Dial field %s", ErrPacketPathUnqualified, field)
			}
			if !addr.IsUnspecified() {
				if addr.Is4() {
					dial.IPv4 = addr
				} else {
					dial.IPv6 = addr
				}
			}
		}
	}
	if dial.Interface == "" && useDefaultInterface {
		dial.Interface = defaults.BindInterface
		dial.AutoDetectInterface = dial.Interface == "" && defaults.AutoDetectInterface
	}
	if !dial.Valid() {
		return dial, fmt.Errorf("%w: use a valid Linux interface and unicast source addresses", ErrPacketPathUnqualified)
	}
	return dial, nil
}
