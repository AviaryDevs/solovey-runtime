package candidate

import (
	"encoding/json"
	"fmt"

	"github.com/AviaryDevs/solovey-runtime/config/compatibility"
	"github.com/AviaryDevs/solovey-runtime/config/diagnostics"
	"github.com/AviaryDevs/solovey-runtime/config/tlschecks"
	"github.com/AviaryDevs/solovey-runtime/core/ssmcache"
)

// OwnerOptionsFindings orders owner facts, without interpreting their fields.
// Save, Doctor, import, migration and the pinned dry build share this result.
func (p Policy) OwnerOptionsFindings(source []byte) []diagnostics.Finding {
	result := compatibility.BaseOptionsFindings(source)
	result = append(result, compatibility.HostConfigFindings(source)...)
	result = append(result, ssmcache.ConfigFindings(p.SSMCacheRoot, source)...)
	var root map[string]json.RawMessage
	if json.Unmarshal(source, &root) != nil {
		return result
	}
	for _, section := range []string{"inbounds", "outbounds", "endpoints", "services"} {
		var rows []json.RawMessage
		if json.Unmarshal(root[section], &rows) != nil {
			continue
		}
		for i, raw := range rows {
			var fields map[string]json.RawMessage
			if json.Unmarshal(raw, &fields) != nil {
				continue
			}
			var kind string
			_ = json.Unmarshal(fields["type"], &kind)
			path := fmt.Sprintf("%s[%d]", section, i)
			fact := p.Entities.Resolve(section, kind)
			if fact.Known && !fact.SupportedByProduct {
				result = append(result, diagnostics.Finding{Kind: "capability", Path: path + ".type", Code: "PRODUCT_CAPABILITY_UNAVAILABLE", Severity: diagnostics.Error, Message: "This entity has no product authorization. Registration in the core does not enable it.", MigrationOutcome: diagnostics.UnsupportedLegacy, OperatorActionRequired: true})
			}
			if section == "inbounds" {
				result = append(result, compatibility.InboundOptionsFindings(kind, path, raw)...)
			}
			if section == "outbounds" {
				_, local, _ := compatibility.PrepareOutboundOptionsUpgrade(kind, path, raw)
				result = append(result, local...)
			}
			if tls, present := fields["tls"]; present {
				_, local, _ := tlschecks.PrepareOptionsUpgrade(path+".tls", tls)
				result = append(result, local...)
			}
		}
	}
	return result
}
