package tagrefs

import (
	"encoding/json"
	"fmt"

	hostoutbounds "github.com/AviaryDevs/solovey-host/outbounds"
	"github.com/AviaryDevs/solovey-runtime/config/groupcomposition"
)

// Entity contains the desired configuration fields used to resolve references.
// ID is an optional caller-assigned identity for row exclusion and cascade selection.
type Entity struct {
	ID      uint
	Type    string
	Tag     string
	Options json.RawMessage
}

func ssmServersOf(row Entity) map[string]string {
	if row.Type != "ssm-api" || len(row.Options) == 0 {
		return nil
	}
	var opts struct {
		Servers map[string]string `json:"servers"`
	}
	if err := json.Unmarshal(row.Options, &opts); err != nil {
		return nil
	}
	return opts.Servers
}

func ScanServiceInboundReferences(rows []Entity, tag string) []TagReference {
	var refs []TagReference
	for _, row := range rows {
		for path, inboundTag := range ssmServersOf(row) {
			if inboundTag == tag {
				refs = append(refs, TagReference{
					Kind:    "ssm-api service",
					Locator: fmt.Sprintf("ssm-api service %q (servers[%q])", row.Tag, path),
				})
			}
		}
	}
	return refs
}

// SSMBindings returns each matching service identity once, in input order.
func SSMBindings(rows []Entity, tag string) []uint {
	var ids []uint
	for _, row := range rows {
		for _, inboundTag := range ssmServersOf(row) {
			if inboundTag == tag {
				ids = append(ids, row.ID)
				break
			}
		}
	}
	return ids
}

func optionsMapOf(options json.RawMessage) map[string]any {
	if len(options) == 0 {
		return nil
	}
	var opts map[string]any
	if err := json.Unmarshal(options, &opts); err != nil {
		return nil
	}
	return opts
}

func ScanOutboundReferences(rows []Entity, tag string, excludeID uint) []TagReference {
	var refs []TagReference
	for _, row := range rows {
		if excludeID != 0 && row.ID == excludeID {
			continue
		}
		opts := optionsMapOf(row.Options)
		if opts == nil {
			continue
		}
		if hostoutbounds.IsLimiter(row.Type) {
			nested, _ := ScanBaseOutboundReferences(row.Options, tag)
			for _, ref := range nested {
				// The limiter captures its final adapter when it starts.
				if ref.Kind == "route final" {
					ref.Lazy = false
				}
				ref.Kind = "native limiter " + ref.Kind
				ref.Locator = fmt.Sprintf("%s %q (%s)", row.Type, row.Tag, ref.Locator)
				refs = append(refs, ref)
			}
		}
		if groupcomposition.IsGroup(row.Type) {
			members, err := groupcomposition.OutboundMembers(row.Type, row.Options)
			if err == nil {
				for _, member := range members {
					if member.Outbound == tag {
						refs = append(refs, TagReference{Kind: "native group member", Locator: fmt.Sprintf("%s %q (outbounds list)", row.Type, row.Tag)})
						break
					}
				}
			}
		}
		if detour, _ := opts["detour"].(string); detour == tag {
			refs = append(refs, TagReference{
				Kind:    "outbound detour",
				Locator: fmt.Sprintf("outbound %q (detour)", row.Tag),
			})
		}
		if transportDownloadDetour(opts) == tag {
			refs = append(refs, TagReference{Kind: "transport download detour", Locator: fmt.Sprintf("outbound %q (transport.download.detour)", row.Tag)})
		}
		if detour := masqueProfileDetour(row.Type, opts); detour != "" && detour == tag {
			refs = append(refs, TagReference{Kind: "MASQUE profile detour", Locator: fmt.Sprintf("outbound %q (profile.detour)", row.Tag)})
		}
		if row.Type != "selector" && row.Type != "urltest" && row.Type != "failover" {
			continue
		}
		if members, _ := opts["outbounds"].([]any); containsTag(members, tag) {
			refs = append(refs, TagReference{
				Kind:    "group member",
				Locator: fmt.Sprintf("%s %q (outbounds list)", row.Type, row.Tag),
			})
		}
		if row.Type == "failover" {
			if final, _ := opts["final"].(string); final == tag && final != "direct" && final != "reject" {
				refs = append(refs, TagReference{Kind: "group final", Locator: fmt.Sprintf("%s %q (final)", row.Type, row.Tag)})
			}
		}
		if def, _ := opts["default"].(string); def == tag {
			refs = append(refs, TagReference{
				Kind:    "group default",
				Locator: fmt.Sprintf("%s %q (default)", row.Type, row.Tag),
			})
		}
	}
	return refs
}

func containsTag(members []any, tag string) bool {
	for _, member := range members {
		if s, ok := member.(string); ok && s == tag {
			return true
		}
	}
	return false
}

func ScanEndpointReferences(rows []Entity, tag string, excludeID uint) []TagReference {
	var refs []TagReference
	for _, row := range rows {
		if excludeID != 0 && row.ID == excludeID {
			continue
		}
		opts := optionsMapOf(row.Options)
		if detour, _ := opts["detour"].(string); detour == tag {
			refs = append(refs, TagReference{
				Kind:    "endpoint detour",
				Locator: fmt.Sprintf("endpoint %q (detour)", row.Tag),
			})
		}
	}
	return refs
}

func ScanServiceOutboundReferences(rows []Entity, tag string) []TagReference {
	var refs []TagReference
	for _, row := range rows {
		opts := optionsMapOf(row.Options)
		if detour, _ := opts["detour"].(string); detour == tag {
			refs = append(refs, TagReference{
				Kind:    "service detour",
				Locator: fmt.Sprintf("%s service %q (detour)", row.Type, row.Tag),
			})
		}
	}
	return refs
}
