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
	if err := doc.setSection(sectionInbounds, sections.Inbounds); err != nil {
		return nil, err
	}
	if err := doc.setSection(sectionOutbounds, sections.Outbounds); err != nil {
		return nil, err
	}
	if err := doc.setSection(sectionServices, sections.Services); err != nil {
		return nil, err
	}
	if err := doc.setSection(sectionEndpoints, sections.Endpoints); err != nil {
		return nil, err
	}
	merged, err := doc.marshalIndented()
	if err != nil {
		return nil, err
	}
	return []byte(merged), nil
}

func (d *document) setSection(section string, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if d.sections == nil {
		d.sections = map[string]json.RawMessage{}
	}
	d.sections[section] = append(json.RawMessage(nil), raw...)
	merged, err := json.Marshal(d.sections)
	if err != nil {
		return err
	}
	d.raw = append(json.RawMessage(nil), merged...)
	return nil
}
