package formats

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/AviaryDevs/solovey-runtime/config/compatibility"
	"strings"

	"github.com/AviaryDevs/solovey-runtime/config/candidate"
	"github.com/AviaryDevs/solovey-runtime/config/diagnostics"
	entityprotocol "github.com/AviaryDevs/solovey-runtime/config/protocol"
	corerules "github.com/AviaryDevs/solovey-runtime/config/rules"
	"github.com/AviaryDevs/solovey-runtime/config/tlschecks"
	"github.com/AviaryDevs/solovey-runtime/core/configcheck"
)

type JSONExtensionCompatibility struct {
	Original  []byte                `json:"-"`
	Candidate []byte                `json:"-"`
	Outcome   string                `json:"outcome"`
	Findings  []diagnostics.Finding `json:"findings"`
}

// The subscription owner only adapts its flat storage to core-owner inputs.
// It owns no HTTP/DNS grammar and never fabricates a resolver. The two stable
// outbound identities come from the existing local subscription generator.
func PrepareJSONExtensionUpgrade(extension []byte, policy candidate.Policy) (JSONExtensionCompatibility, error) {
	return prepareJSONExtension(extension, true, policy)
}
func CanonicalJSONExtension(extension []byte, policy candidate.Policy) (JSONExtensionCompatibility, error) {
	return prepareJSONExtension(extension, false, policy)
}

func prepareJSONExtension(extension []byte, historical bool, policy candidate.Policy) (JSONExtensionCompatibility, error) {
	result := JSONExtensionCompatibility{Original: bytes.Clone(extension), Candidate: bytes.Clone(extension), Outcome: diagnostics.LosslessAutomatic}
	if len(bytes.TrimSpace(extension)) == 0 {
		return result, nil
	}
	result.Findings = append(result.Findings, tlschecks.PublicExportFindings(extension)...)
	if diagnostics.FirstError(result.Findings) != nil {
		return finishExtension(result)
	}
	var stored map[string]json.RawMessage
	if json.Unmarshal(extension, &stored) != nil || stored == nil {
		result.Findings = []diagnostics.Finding{{Kind: "subscription", Path: "subJsonExt", Code: "subscription_template_invalid", Severity: diagnostics.Error, Message: "The subscription extension must be a JSON object.", MigrationOutcome: diagnostics.ManualRequired, OperatorActionRequired: true}}
		return finishExtension(result)
	}
	route := map[string]json.RawMessage{"final": json.RawMessage(`"proxy"`)}
	root := map[string]json.RawMessage{"route": nil, "outbounds": json.RawMessage(`[{"type":"direct","tag":"direct"},{"type":"selector","tag":"proxy","outbounds":["direct"]}]`)}
	for _, key := range []string{"log", "dns", "inbounds", "experimental", "http_clients"} {
		if raw, present := stored[key]; present {
			root[key] = raw
		}
	}
	for _, key := range []string{"rules", "rule_set", "default_domain_resolver", "default_http_client"} {
		if raw, present := stored[key]; present {
			route[key] = raw
		}
	}
	root["route"], _ = json.Marshal(route)
	candidate, _ := json.Marshal(root)
	if historical {
		base, err := compatibility.PrepareBaseOptionsUpgrade(candidate)
		result.Findings = append(result.Findings, base.Findings...)
		if err != nil {
			return finishExtension(result)
		}
		candidate = base.Candidate
		_ = json.Unmarshal(candidate, &root)
		var rows []json.RawMessage
		if json.Unmarshal(root["inbounds"], &rows) == nil {
			for i, source := range rows {
				var header struct {
					Type string `json:"type"`
				}
				_ = json.Unmarshal(source, &header)
				path := fmt.Sprintf("inbounds[%d]", i)
				listen, err := compatibility.PrepareInboundOptionsUpgrade(header.Type, path, source)
				result.Findings = append(result.Findings, listen.Findings...)
				if err != nil {
					return finishExtension(result)
				}
				protocol, err := entityprotocol.PrepareUpgrade(header.Type, "inbound", path, listen.Candidate)
				result.Findings = append(result.Findings, protocol.Findings...)
				if err != nil {
					return finishExtension(result)
				}
				rows[i] = protocol.Candidate
			}
			root["inbounds"], _ = json.Marshal(rows)
			candidate, _ = json.Marshal(root)
		}
	}
	if historical {
		transformed, err := corerules.PrepareRuleUpgrade(candidate)
		result.Findings = append(result.Findings, transformed.Findings...)
		if err != nil {
			return finishExtension(result)
		}
		candidate = transformed.Candidate
	} else {
		findings, err := corerules.ValidateRuleConditions(candidate)
		result.Findings = append(result.Findings, findings...)
		if err != nil {
			return finishExtension(result)
		}
	}
	if historical {
		transformed, err := compatibility.PrepareHTTPUpgrade(candidate, policy.ManagedRuleSet)
		result.Findings = append(result.Findings, transformed.Findings...)
		if err != nil {
			return finishExtension(result)
		}
		candidate = transformed.Candidate
	} else {
		findings, err := compatibility.ValidateHTTPConfig(candidate, policy.ManagedRuleSet)
		result.Findings = append(result.Findings, findings...)
		if err != nil {
			return finishExtension(result)
		}
	}
	if historical {
		transformed, err := compatibility.PrepareDNSUpgrade(candidate)
		result.Findings = append(result.Findings, transformed.Findings...)
		if err != nil {
			return finishExtension(result)
		}
		candidate = transformed.Candidate
	} else {
		findings, err := compatibility.ValidateDNSConfig(candidate)
		result.Findings = append(result.Findings, findings...)
		if err != nil {
			return finishExtension(result)
		}
		candidate, err = compatibility.CanonicalDNSConfig(candidate)
		if err != nil {
			return finishExtension(result)
		}
	}
	result.Findings = append(result.Findings, compatibility.TUNDNSFindings(candidate)...)
	result.Findings = append(result.Findings, policy.OwnerOptionsFindings(candidate)...)
	if diagnostics.FirstError(result.Findings) != nil {
		return finishExtension(result)
	}
	if err := (configcheck.DryChecker{Policy: policy}).ValidateConfigShape(candidate); err != nil {
		result.Findings = append(result.Findings, diagnostics.Finding{Kind: "subscription", Path: "subJsonExt", Code: "SUBSCRIPTION_PINNED_SCHEMA_REJECTED", Severity: diagnostics.Error, Message: "The assembled subscription extension is rejected by the pinned schema. Correct its current owner fields before retrying; submitted values are excluded.", MigrationOutcome: diagnostics.ManualRequired, OperatorActionRequired: true})
		return finishExtension(result)
	}
	_ = json.Unmarshal(candidate, &root)
	_ = json.Unmarshal(root["route"], &route)
	for _, key := range []string{"log", "dns", "inbounds", "experimental", "http_clients"} {
		if raw, present := root[key]; present {
			stored[key] = raw
		}
	}
	for _, key := range []string{"rules", "rule_set", "default_domain_resolver", "default_http_client"} {
		if raw, present := route[key]; present {
			stored[key] = raw
		}
	}
	transformed, _ := json.Marshal(stored)
	var original, updated any
	_ = json.Unmarshal(extension, &original)
	_ = json.Unmarshal(transformed, &updated)
	oldCanonical, _ := json.Marshal(original)
	newCanonical, _ := json.Marshal(updated)
	if !bytes.Equal(oldCanonical, newCanonical) {
		result.Candidate = transformed
	}
	return finishExtension(result)
}

func finishExtension(result JSONExtensionCompatibility) (JSONExtensionCompatibility, error) {
	for i := range result.Findings {
		if !strings.HasPrefix(result.Findings[i].Path, "subJsonExt") {
			result.Findings[i].Path = "subJsonExt." + result.Findings[i].Path
		}
	}
	result.Outcome = diagnostics.Outcome(result.Findings)
	if err := diagnostics.FirstError(result.Findings); err != nil {
		result.Candidate = bytes.Clone(result.Original)
		return result, err
	}
	return result, nil
}
