package entityprojection

import (
	"fmt"

	"github.com/AviaryDevs/solovey-runtime/config/groupcomposition"
	"github.com/AviaryDevs/solovey-runtime/config/tagrefs"
)

type Entity struct {
	Category   string `json:"category"`
	ID         uint   `json:"id"`
	Type       string `json:"type"`
	Tag        string `json:"tag"`
	Capability Fact   `json:"capability"`
}
type ReferenceIssue struct {
	Entity     Entity                 `json:"entity"`
	References []tagrefs.TagReference `json:"references"`
}
type Report struct {
	Omitted    []Entity         `json:"omitted"`
	References []ReferenceIssue `json:"references,omitempty"`
}
type Rejection struct{ Report Report }

func (e *Rejection) ReasonCode() string { return "CAPABILITY_REFERENCE_UNAVAILABLE" }
func (e *Rejection) Error() string {
	return fmt.Sprintf("%s: %d unavailable entity reference(s); inspect runtime eligibility diagnostics", e.ReasonCode(), len(e.Report.References))
}

func groupEntities(rows []tagrefs.Entity) []groupcomposition.Entity {
	entities := make([]groupcomposition.Entity, len(rows))
	for i, row := range rows {
		entities[i] = groupcomposition.Entity{Type: row.Type, Tag: row.Tag, Options: row.Options}
	}
	return entities
}

// InboundEligibility keeps a group and its canonical members in one serving
// unit. An unavailable provider/capability cannot expose its children as
// independent listeners, or silently assemble a partial transport bundle.
func (r Resolver) InboundEligibility(rows []tagrefs.Entity) (map[string]Fact, error) {
	index, err := groupcomposition.BuildInbounds(groupEntities(rows))
	if err != nil {
		return nil, err
	}
	facts := make(map[string]Fact, len(rows))
	for _, row := range rows {
		facts[row.Tag] = r.ResolveResource("inbounds", row.Type, row.Options)
	}
	for _, row := range rows {
		if !groupcomposition.IsGroup(row.Type) || !facts[row.Tag].Available {
			continue
		}
		for _, member := range index.Members(row.Tag) {
			if !facts[member].Available {
				fact := facts[row.Tag]
				fact.Available, fact.Reason = false, "INBOUND_GROUP_MEMBER_UNAVAILABLE"
				facts[row.Tag] = fact
				break
			}
		}
	}
	for _, row := range rows {
		if parent := index.Parent(row.Tag); parent != "" && !facts[parent].Available {
			fact := facts[row.Tag]
			fact.Available, fact.Reason = false, "INBOUND_GROUP_UNAVAILABLE"
			facts[row.Tag] = fact
		}
	}
	return facts, nil
}

// Outbound members remain independently usable. Only the native group which
// embeds an unavailable member is omitted, including transitive native groups.
func (r Resolver) OutboundEligibility(rows []tagrefs.Entity) (map[string]Fact, error) {
	index, err := groupcomposition.BuildOutbounds(groupEntities(rows))
	if err != nil {
		return nil, err
	}
	if err := tagrefs.ValidateNativeOutboundGroups(rows); err != nil {
		return nil, err
	}
	facts := make(map[string]Fact, len(rows))
	for _, row := range rows {
		facts[row.Tag] = r.ResolveResource("outbounds", row.Type, row.Options)
	}
	done := map[string]bool{}
	var resolve func(string) Fact
	resolve = func(tag string) Fact {
		fact := facts[tag]
		if done[tag] {
			return fact
		}
		done[tag] = true
		for _, member := range index.Members(tag) {
			if !resolve(member.Outbound).Available && fact.Available {
				fact.Available, fact.Reason = false, "OUTBOUND_GROUP_MEMBER_UNAVAILABLE"
			}
		}
		facts[tag] = fact
		return fact
	}
	for tag := range facts {
		resolve(tag)
	}
	return facts, nil
}

type Selection struct {
	Entities []Entity
	Omitted  []Entity
	Included tagrefs.ProjectionRows
}

// Select validates the complete group structure before selecting serving rows.
// It preserves input order and never mutates the caller's desired options.
func (r Resolver) Select(rows tagrefs.ProjectionRows) (Selection, error) {
	inbound, err := r.InboundEligibility(rows.Inbounds)
	if err != nil {
		return Selection{}, err
	}
	outbound, err := r.OutboundEligibility(rows.Outbounds)
	if err != nil {
		return Selection{}, err
	}
	result := Selection{Entities: []Entity{}, Omitted: []Entity{}}
	for _, entry := range []struct {
		category string
		rows     []tagrefs.Entity
		facts    map[string]Fact
		included *[]tagrefs.Entity
	}{
		{"inbounds", rows.Inbounds, inbound, &result.Included.Inbounds},
		{"outbounds", rows.Outbounds, outbound, &result.Included.Outbounds},
		{"endpoints", rows.Endpoints, nil, &result.Included.Endpoints},
		{"services", rows.Services, nil, &result.Included.Services},
	} {
		for _, row := range entry.rows {
			fact, indexed := entry.facts[row.Tag]
			if !indexed {
				fact = r.ResolveResource(entry.category, row.Type, row.Options)
			}
			entity := Entity{Category: entry.category, ID: row.ID, Type: row.Type, Tag: row.Tag, Capability: fact}
			result.Entities = append(result.Entities, entity)
			if fact.Available {
				*entry.included = append(*entry.included, row)
			} else {
				result.Omitted = append(result.Omitted, entity)
			}
		}
	}
	return result, nil
}

// ValidateReferences checks references made by serving entities and the base.
// Retained desired state (including assigned users) is not a runtime reference.
func (s Selection) ValidateReferences(base []byte) (Report, error) {
	report := Report{Omitted: s.Omitted}
	for _, omitted := range report.Omitted {
		refs, err := tagrefs.ProjectedReferences(base, s.Included, omitted.Category, omitted.Tag)
		if err != nil {
			return report, err
		}
		// A Users assignment is owned desired state, not a runtime reference:
		// credentials are projected only with their included serving inbound.
		// Preserve that assignment while its inbound is inactive. Actual route,
		// DNS and runtime entity references below still fail closed.
		if len(refs) > 0 {
			report.References = append(report.References, ReferenceIssue{Entity: omitted, References: refs})
		}
	}
	if len(report.References) > 0 {
		return report, &Rejection{Report: report}
	}
	return report, nil
}
