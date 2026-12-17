package entityapply

import "slices"

// Plan collects local effects across one committed mutation. Product-facing
// notifications, persistence and authorization are not part of the plan.
type Plan struct {
	changes           Changes
	requiresCoreReset bool
	quiesceCore       bool
	restartReason     string
}

// Change is the local effect of one saved entity mutation. Row identifiers are
// opaque to Runtime; a consumer uses them to load its committed state.
type Change struct {
	NeedsRestart      bool
	QuiesceCore       bool
	RestartReason     string
	ReloadIDs         []uint
	RemoveTags        []string
	CascadeServiceIDs []uint
}

func (p *Plan) RequireCoreRestart(reason ...string) {
	p.requiresCoreReset = true
	if len(reason) > 0 && reason[0] != "" {
		p.restartReason = reason[0]
	}
}

func (p Plan) RequiresCoreRestart() bool {
	return p.requiresCoreReset
}

func (p Plan) RequiresCoreQuiescence() bool {
	return p.quiesceCore
}

func (p Plan) RestartReason() string {
	return p.restartReason
}

func (p Plan) HasObjectChanges() bool {
	for _, change := range [...]ObjectChanges{p.changes.Inbounds, p.changes.Outbounds, p.changes.Endpoints, p.changes.Services} {
		if len(change.ReloadIDs) != 0 || len(change.RemoveTags) != 0 {
			return true
		}
	}
	return false
}

// Changes returns an independent snapshot of the ordered removals and reloads.
func (p Plan) Changes() Changes {
	return Changes{
		Inbounds:  cloneObjectChanges(p.changes.Inbounds),
		Outbounds: cloneObjectChanges(p.changes.Outbounds),
		Endpoints: cloneObjectChanges(p.changes.Endpoints),
		Services:  cloneObjectChanges(p.changes.Services),
	}
}

func cloneObjectChanges(change ObjectChanges) ObjectChanges {
	return ObjectChanges{RemoveTags: slices.Clone(change.RemoveTags), ReloadIDs: slices.Clone(change.ReloadIDs)}
}

func (p *Plan) MergeInboundChange(change *Change) {
	if change == nil {
		return
	}
	p.mergeCoreRestart(change)
	p.changes.Inbounds.ReloadIDs = appendUniqueUint(p.changes.Inbounds.ReloadIDs, change.ReloadIDs...)
	p.changes.Inbounds.RemoveTags = appendUniqueString(p.changes.Inbounds.RemoveTags, change.RemoveTags...)
	p.changes.Services.ReloadIDs = appendUniqueUint(p.changes.Services.ReloadIDs, change.CascadeServiceIDs...)
}

func (p *Plan) MergeOutboundChange(change *Change) {
	if change == nil {
		return
	}
	p.mergeCoreRestart(change)
	p.quiesceCore = p.quiesceCore || change.QuiesceCore
	p.changes.Outbounds.ReloadIDs = appendUniqueUint(p.changes.Outbounds.ReloadIDs, change.ReloadIDs...)
	p.changes.Outbounds.RemoveTags = appendUniqueString(p.changes.Outbounds.RemoveTags, change.RemoveTags...)
}

func (p *Plan) MergeEndpointChange(change *Change) {
	if change == nil {
		return
	}
	p.mergeCoreRestart(change)
	p.changes.Endpoints.ReloadIDs = appendUniqueUint(p.changes.Endpoints.ReloadIDs, change.ReloadIDs...)
	p.changes.Endpoints.RemoveTags = appendUniqueString(p.changes.Endpoints.RemoveTags, change.RemoveTags...)
}

func (p *Plan) MergeServiceChange(change *Change) {
	if change == nil {
		return
	}
	p.mergeCoreRestart(change)
	p.changes.Services.ReloadIDs = appendUniqueUint(p.changes.Services.ReloadIDs, change.ReloadIDs...)
	p.changes.Services.RemoveTags = appendUniqueString(p.changes.Services.RemoveTags, change.RemoveTags...)
}

func (p *Plan) mergeCoreRestart(change *Change) {
	if change.NeedsRestart {
		p.RequireCoreRestart(change.RestartReason)
	}
}

func appendUniqueUint(dst []uint, values ...uint) []uint {
	if len(values) == 0 {
		return dst
	}
	seen := make(map[uint]struct{}, len(dst)+len(values))
	for _, value := range dst {
		seen[value] = struct{}{}
	}
	for _, value := range values {
		if value == 0 {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		dst = append(dst, value)
	}
	return dst
}

func appendUniqueString(dst []string, values ...string) []string {
	if len(values) == 0 {
		return dst
	}
	seen := make(map[string]struct{}, len(dst)+len(values))
	for _, value := range dst {
		seen[value] = struct{}{}
	}
	for _, value := range values {
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		dst = append(dst, value)
	}
	return dst
}
