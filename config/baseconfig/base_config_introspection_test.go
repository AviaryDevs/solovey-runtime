package baseconfig

import "encoding/json"

func (d document) DNS() (json.RawMessage, bool) { return d.section("dns") }

func (d document) Route() (json.RawMessage, bool) { return d.section("route") }

func (d document) section(name string) (json.RawMessage, bool) {
	raw, ok := d.sections[name]
	if !ok {
		return nil, false
	}
	return append(json.RawMessage(nil), raw...), true
}
