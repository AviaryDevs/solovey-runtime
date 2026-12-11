package baseconfig

import "encoding/json"

const (
	sectionInbounds  = "inbounds"
	sectionOutbounds = "outbounds"
	sectionServices  = "services"
	sectionEndpoints = "endpoints"
)

type RuntimeSections struct {
	Inbounds  any
	Outbounds any
	Services  any
	Endpoints any
}

// MergeRuntimeConfig is read-only. Migration previews and preflight must inspect
// the complete candidate before any managed asset download or file publication.
func MergeRuntimeConfig(base json.RawMessage, sections RuntimeSections) ([]byte, error) {
	doc, err := parseBaseConfig(base)
	if err != nil {
		return nil, err
	}
	// Encode each caller-supplied section in the established validation order,
	// then serialize the complete document once. No intermediate document is
	// observed between section replacements.
	for _, section := range [...]struct {
		name  string
		value any
	}{
		{sectionInbounds, sections.Inbounds},
		{sectionOutbounds, sections.Outbounds},
		{sectionServices, sections.Services},
		{sectionEndpoints, sections.Endpoints},
	} {
		raw, err := json.Marshal(section.value)
		if err != nil {
			return nil, err
		}
		doc.sections[section.name] = raw
	}
	return json.MarshalIndent(doc.sections, "", "  ")
}
