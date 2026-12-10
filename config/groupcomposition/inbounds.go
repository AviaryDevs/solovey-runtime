package groupcomposition

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/AviaryDevs/solovey-host/jsonvalue"
)

func InboundMembers(kind string, options json.RawMessage) ([]string, error) {
	if !IsGroup(kind) {
		return nil, nil
	}
	if jsonvalue.StrictObject(options) != nil {
		return nil, fmt.Errorf("INBOUND_GROUP_OPTIONS_INVALID")
	}
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(options, &fields)
	var members []string
	if json.Unmarshal(fields["inbounds"], &members) != nil || len(members) == 0 || len(members) > 255 {
		return nil, fmt.Errorf("INBOUND_GROUP_MEMBERS_INVALID: select 1 to 255 canonical inbound tags")
	}
	seen := map[string]bool{}
	for _, tag := range members {
		if tag == "" || tag != strings.TrimSpace(tag) || seen[tag] {
			return nil, fmt.Errorf("INBOUND_GROUP_MEMBERS_INVALID: empty or duplicate member")
		}
		seen[tag] = true
	}
	return members, nil
}

type InboundIndex struct {
	members map[string][]string
	parents map[string]string
}

// BuildInbounds checks the complete desired view, including unavailable historical
// groups. Provider projection cannot accidentally expose their children as
// independent listeners when the owning group is unavailable.
func BuildInbounds(rows []Entity) (InboundIndex, error) {
	index := InboundIndex{members: map[string][]string{}, parents: map[string]string{}}
	byTag := make(map[string]Entity, len(rows))
	for _, row := range rows {
		if _, duplicate := byTag[row.Tag]; duplicate {
			return InboundIndex{}, fmt.Errorf("INBOUND_GROUP_AMBIGUOUS_TAG: %q", row.Tag)
		}
		byTag[row.Tag] = row
	}
	for _, row := range rows {
		if !IsGroup(row.Type) {
			continue
		}
		members, err := InboundMembers(row.Type, row.Options)
		if err != nil {
			return InboundIndex{}, err
		}
		for _, tag := range members {
			member, found := byTag[tag]
			if !found {
				return InboundIndex{}, fmt.Errorf("INBOUND_GROUP_MEMBER_MISSING: %q", tag)
			}
			if tag == row.Tag || IsGroup(member.Type) {
				return InboundIndex{}, fmt.Errorf("INBOUND_GROUP_NESTING_INVALID: %q", tag)
			}
			if parent := index.parents[tag]; parent != "" {
				return InboundIndex{}, fmt.Errorf("INBOUND_GROUP_MEMBER_ALREADY_OWNED: %q", tag)
			}
			index.parents[tag] = row.Tag
		}
		index.members[row.Tag] = members
	}
	return index, nil
}

func (i InboundIndex) Parent(tag string) string    { return i.parents[tag] }
func (i InboundIndex) Members(tag string) []string { return slices.Clone(i.members[tag]) }

// Root preserves an ordinary inbound tag and resolves a member to its one
// owning group. Consumers use the same result for rendering and reapply.
func (i InboundIndex) Root(tag string) string {
	if parent := i.Parent(tag); parent != "" {
		return parent
	}
	return tag
}
