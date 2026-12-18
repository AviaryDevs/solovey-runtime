package rulesetassets

import (
	"encoding/json"
	"errors"

	"github.com/AviaryDevs/solovey-runtime/config/compatibility"
)

// Prepare checks for conflicting definitions before preparing a selected asset,
// then projects its admitted runtime path. The caller owns acquisition policy.
func Prepare(data json.RawMessage, asset compatibility.ManagedRuleSet, ensure func() error) ([]byte, error) {
	uses, err := Uses(data, asset)
	if err != nil {
		return nil, err
	}
	if uses {
		if ensure == nil {
			return nil, errors.New("managed rule-set preparation is unavailable")
		}
		if err := ensure(); err != nil {
			return nil, err
		}
	}
	result, _, err := Rewrite(data, asset, asset.RuntimePath)
	if err != nil {
		return nil, err
	}
	return result, nil
}
