package tagrefs

import (
	"fmt"

	hostoutbounds "github.com/AviaryDevs/solovey-host/outbounds"
	"github.com/AviaryDevs/solovey-runtime/config/groupcomposition"
)

// ValidateNativeOutboundGroups checks references reachable from native groups
// using the same interpretation which protects rename/delete and eager reload.
// Candidate strings are filtered through the existing reference scanner so
// semantic policy values cannot accidentally become dependency edges.
func ValidateNativeOutboundGroups(rows []Entity) error {
	byTag := make(map[string]Entity, len(rows))
	for _, row := range rows {
		byTag[row.Tag] = row
	}
	state := make(map[string]uint8)
	var visit func(string, int) error
	visit = func(tag string, depth int) error {
		if state[tag] == 1 {
			return fmt.Errorf("OUTBOUND_GROUP_CYCLE: %q", tag)
		}
		if state[tag] == 2 {
			return nil
		}
		if depth > 64 {
			return fmt.Errorf("OUTBOUND_GROUP_DEPTH_EXCEEDED")
		}
		state[tag] = 1
		row := byTag[tag]
		opts := optionsMapOf(row.Options)
		candidates := make(map[string]bool)
		if hostoutbounds.IsLimiter(row.Type) {
			references, err := hostoutbounds.LimiterReferences(row.Options)
			if err != nil {
				return err
			}
			for _, target := range references {
				candidates[target] = true
			}
		}
		for _, field := range []string{"detour", "default", "final"} {
			if value, ok := opts[field].(string); ok {
				candidates[value] = true
			}
		}
		if values, ok := opts["outbounds"].([]any); ok {
			for _, value := range values {
				if tag, ok := value.(string); ok {
					candidates[tag] = true
				}
			}
		}
		members, err := groupcomposition.OutboundMembers(row.Type, row.Options)
		if err != nil {
			return err
		}
		for _, member := range members {
			candidates[member.Outbound] = true
		}
		for target := range candidates {
			if _, exists := byTag[target]; !exists || len(ScanOutboundReferences([]Entity{row}, target, 0)) == 0 {
				continue
			}
			if err := visit(target, depth+1); err != nil {
				return err
			}
		}
		state[tag] = 2
		return nil
	}
	for _, row := range rows {
		if groupcomposition.IsGroup(row.Type) || hostoutbounds.IsLimiter(row.Type) {
			if err := visit(row.Tag, 0); err != nil {
				return err
			}
		}
	}
	return nil
}
