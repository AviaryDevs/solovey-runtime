package baseconfig

import (
	"encoding/json"
	"fmt"
)

// RuleSetTags preserves the official scalar-or-list identity. Multiple tags
// represent templated instances; callers must not split the desired record.
func RuleSetTags(raw json.RawMessage) ([]string, error) {
	var scalar string
	if json.Unmarshal(raw, &scalar) == nil {
		if scalar == "" {
			return nil, fmt.Errorf("empty rule-set tag")
		}
		return []string{scalar}, nil
	}
	var tags []string
	if json.Unmarshal(raw, &tags) != nil || len(tags) == 0 {
		return nil, fmt.Errorf("rule-set tags must be a nonempty string or list")
	}
	for _, tag := range tags {
		if tag == "" {
			return nil, fmt.Errorf("empty rule-set tag")
		}
	}
	return tags, nil
}
