package failover

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

func failoverRejectOutboundConfig() json.RawMessage {
	return json.RawMessage(`{"type":"block","tag":"` + FailoverRejectOutboundTag + `"}`)
}

// IsRejectSupport reports whether a generated outbound is the canonical transient block.
func IsRejectSupport(config json.RawMessage) bool {
	var payload struct {
		Type string `json:"type"`
		Tag  string `json:"tag"`
	}
	if err := json.Unmarshal(config, &payload); err != nil {
		return false
	}
	return payload.Type == "block" && payload.Tag == FailoverRejectOutboundTag
}

// AssembleOutbounds returns every runtime outbound required by
// a failover group. The last element is always the selector that
// represents the saved failover row; preceding elements are support outbounds
// that exist only in generated sing-box configs.
func AssembleOutbounds(tag string, raw json.RawMessage, directTag string) ([]json.RawMessage, error) {
	opts, err := parseFailoverOptions(raw)
	if err != nil {
		return nil, err
	}
	if len(opts.Outbounds) == 0 {
		return nil, fmt.Errorf("failover group %q has no members", tag)
	}
	members := append([]string(nil), opts.Outbounds...)
	finalTag := strings.TrimSpace(opts.finalTag(directTag))
	if finalTag != "" && !slices.Contains(members, finalTag) {
		members = append(members, finalTag)
	}
	selector := map[string]any{
		"type":      "selector",
		"tag":       tag,
		"outbounds": members,
		"default":   opts.Outbounds[0],
	}
	if opts.InterruptExistConnections != nil {
		selector["interrupt_exist_connections"] = *opts.InterruptExistConnections
	}
	selectorJSON, err := json.Marshal(selector)
	if err != nil {
		return nil, err
	}
	if opts.finalChoice() == FailoverFinalReject {
		return []json.RawMessage{failoverRejectOutboundConfig(), selectorJSON}, nil
	}
	return []json.RawMessage{selectorJSON}, nil
}
