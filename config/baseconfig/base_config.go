// Package baseconfig validates and assembles local Core configuration without
// opening a store, reserving resources, or acquiring managed assets.
package baseconfig

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/AviaryDevs/solovey-runtime/config/diagnostics"
)

const DefaultBaseConfig = `{
  "log": {
    "level": "info"
  },
  "dns": {
    "servers": [],
    "rules": []
  },
  "route": {
    "rules": [
		  {
        "action": "sniff"
      },
      {
        "protocol": [
          "dns"
        ],
        "action": "hijack-dns"
      }
    ]
  },
  "experimental": {}
}`

type document struct {
	raw      json.RawMessage
	sections map[string]json.RawMessage
}

func parseBaseConfig(config json.RawMessage) (document, error) {
	trimmed := bytes.TrimSpace(config)
	if len(trimmed) == 0 {
		return document{}, fmt.Errorf("config must be a JSON object")
	}

	sections := map[string]json.RawMessage{}
	if err := json.Unmarshal(trimmed, &sections); err != nil {
		return document{}, fmt.Errorf("config must be a JSON object: %w", err)
	}
	if sections == nil {
		return document{}, fmt.Errorf("config must be a JSON object")
	}

	return document{
		raw:      append(json.RawMessage(nil), trimmed...),
		sections: sections,
	}, nil
}

// NormalizeBaseConfig validates editable sections and formats the complete
// document. A composer may supply its managed-path projection; it runs only
// after the object check and before validation, on owned bytes.
func NormalizeBaseConfig(config json.RawMessage, projectManagedPaths func(json.RawMessage) (json.RawMessage, error)) (string, error) {
	doc, err := parseBaseConfig(config)
	if err != nil {
		return "", err
	}
	if projectManagedPaths != nil {
		projected, err := projectManagedPaths(doc.raw)
		if err != nil {
			return "", err
		}
		doc, err = parseBaseConfig(projected)
		if err != nil {
			return "", err
		}
	}
	if err := doc.validateEditableSections(); err != nil {
		return "", err
	}
	if err := validateControlAPIListeners(doc.raw); err != nil {
		return "", err
	}
	return doc.marshalIndented()
}

func (d document) validateEditableSections() error {
	if err := d.validateObjectSectionFields("dns", []string{"servers", "rules"}); err != nil {
		return err
	}
	if err := d.validateObjectSectionFields("route", []string{"rules", "rule_set"}); err != nil {
		return err
	}
	if err := d.validateUniqueTaggedObjects("dns", "servers"); err != nil {
		return err
	}
	if err := d.validateUniqueTaggedObjects("route", "rule_set"); err != nil {
		return err
	}
	return nil
}

func (d document) marshalIndented() (string, error) {
	configs, err := json.MarshalIndent(d.raw, "", "  ")
	if err != nil {
		return "", err
	}
	return string(configs), nil
}

func (d document) validateObjectSectionFields(section string, arrayFields []string) error {
	obj, ok, err := d.objectSection(section)
	if err != nil || !ok {
		return err
	}
	for _, field := range arrayFields {
		raw, ok := obj[field]
		if !ok {
			continue
		}
		if err := validateJSONRawArray(raw); err != nil {
			return fmt.Errorf("config.%s.%s must be a JSON array", section, field)
		}
	}
	return nil
}

func (d document) validateUniqueTaggedObjects(section string, field string) error {
	obj, ok, err := d.objectSection(section)
	if err != nil || !ok {
		return err
	}
	raw, ok := obj[field]
	if !ok {
		return nil
	}

	var rows []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &rows); err != nil {
		return fmt.Errorf("config.%s.%s must contain JSON objects", section, field)
	}

	seen := map[string]struct{}{}
	for i, row := range rows {
		rawTag, ok := row["tag"]
		if !ok {
			continue
		}
		if section == "route" && field == "rule_set" {
			tags, err := RuleSetTags(rawTag)
			if err != nil {
				return ruleSetTagRejection(i, "ruleset_tag_invalid", "Use a nonempty rule-set tag or tag list.")
			}
			for _, tag := range tags {
				if _, exists := seen[tag]; exists {
					return ruleSetTagRejection(i, "ruleset_tag_duplicate", "All rule-set tags, including list members, must be unique.")
				}
				seen[tag] = struct{}{}
			}
			continue
		}
		var tag string
		if err := json.Unmarshal(rawTag, &tag); err != nil {
			return fmt.Errorf("config.%s.%s[%d].tag must be a string", section, field, i)
		}
		if strings.TrimSpace(tag) == "" {
			continue
		}
		if _, exists := seen[tag]; exists {
			return fmt.Errorf("config.%s.%s has duplicate tag %q", section, field, tag)
		}
		seen[tag] = struct{}{}
	}
	return nil
}

func ruleSetTagRejection(index int, code, message string) error {
	return &diagnostics.Rejection{Finding: diagnostics.Finding{
		Kind: "rule_set", Path: fmt.Sprintf("route.rule_set[%d].tag", index), Code: code, Severity: diagnostics.Error,
		Message: message, MigrationOutcome: diagnostics.ManualRequired, OperatorActionRequired: true,
	}}
}

func (d document) objectSection(section string) (map[string]json.RawMessage, bool, error) {
	raw, ok := d.sections[section]
	if !ok {
		return nil, false, nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, false, fmt.Errorf("config.%s must be a JSON object", section)
	}
	if obj == nil {
		return nil, false, fmt.Errorf("config.%s must be a JSON object", section)
	}
	return obj, true, nil
}

func validateJSONRawArray(raw json.RawMessage) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return fmt.Errorf("not an array")
	}
	var rows []json.RawMessage
	return json.Unmarshal(trimmed, &rows)
}
