// Package failover implements local outbound failover without a scheduler,
// persistence, or network authority. The consumer binds its admitted probes.
package failover

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	FailoverType              = "failover"
	DirectTag                 = "direct"
	FailoverFinalDirect       = "direct"
	FailoverFinalReject       = "reject"
	FailoverRejectOutboundTag = "__solovey_failover_reject"
	DefaultProbeTarget        = "https://www.gstatic.com/generate_204"
	DefaultInterval           = 30 * time.Second
	MinInterval               = 5 * time.Second
	DefaultHysteresis         = 2
	AllDownPolicyHoldCurrent  = "hold_current"
	AllDownPolicyBlock        = "block"
	AllDownPolicyDirect       = "direct"
)

type failoverProbe struct {
	Enabled       *bool  `json:"enabled,omitempty"`
	ProbeTarget   string `json:"probe_target,omitempty"`
	Interval      string `json:"interval,omitempty"`
	Hysteresis    int    `json:"hysteresis,omitempty"`
	AllDownPolicy string `json:"all_down_policy,omitempty"`
}

type failoverOptions struct {
	Outbounds                 []string      `json:"outbounds"`
	Default                   string        `json:"default,omitempty"`
	Final                     string        `json:"final,omitempty"`
	InterruptExistConnections *bool         `json:"interrupt_exist_connections,omitempty"`
	Failover                  failoverProbe `json:"failover"`
}

func parseFailoverOptions(options json.RawMessage) (failoverOptions, error) {
	var opts failoverOptions
	if len(options) == 0 {
		return opts, errors.New("failover group has no options")
	}
	if err := json.Unmarshal(options, &opts); err != nil {
		return opts, err
	}
	switch opts.Failover.AllDownPolicy {
	case "", AllDownPolicyHoldCurrent, AllDownPolicyBlock, AllDownPolicyDirect:
	default:
		return opts, errors.New("invalid failover all-down policy")
	}
	return opts, nil
}

func (p failoverProbe) enabled() bool {
	return p.Enabled == nil || *p.Enabled
}

func (p failoverProbe) interval() time.Duration {
	if p.Interval == "" {
		return DefaultInterval
	}
	duration, err := time.ParseDuration(p.Interval)
	if err != nil || duration < MinInterval {
		return DefaultInterval
	}
	return duration
}

func (p failoverProbe) hysteresis() int {
	if p.Hysteresis < 1 {
		return DefaultHysteresis
	}
	return p.Hysteresis
}

func (p failoverProbe) target() string {
	if p.ProbeTarget == "" {
		return DefaultProbeTarget
	}
	return p.ProbeTarget
}

func (o failoverOptions) finalChoice() string {
	switch o.Failover.AllDownPolicy {
	case AllDownPolicyHoldCurrent:
		return ""
	case AllDownPolicyBlock:
		return FailoverFinalReject
	case AllDownPolicyDirect:
		return FailoverFinalDirect
	}
	// Omitted policy retains the existing explicit-final/legacy contract.
	switch strings.TrimSpace(o.Final) {
	case "", FailoverFinalDirect:
		return FailoverFinalDirect
	case FailoverFinalReject:
		return FailoverFinalReject
	default:
		return strings.TrimSpace(o.Final)
	}
}

func (o failoverOptions) finalTag(directTag string) string {
	switch o.finalChoice() {
	case "":
		return ""
	case FailoverFinalDirect:
		return directTag
	case FailoverFinalReject:
		return FailoverRejectOutboundTag
	default:
		return o.finalChoice()
	}
}

// Group is the executable view of a stored failover declaration.
type Group struct {
	Tag           string
	Members       []string
	FinalTag      string
	AllDownPolicy string
	ProbeTarget   string
	Interval      time.Duration
	Hysteresis    int
	Enabled       bool
}

// DecodeGroup prepares a persisted group for local execution. Broken persisted
// rows fail closed; callers must not silently remove them from configuration.
func DecodeGroup(tag string, raw json.RawMessage, directTag string) (Group, error) {
	opts, err := parseFailoverOptions(raw)
	if err != nil {
		return Group{}, fmt.Errorf("decode stored failover outbound %q: %w", tag, err)
	}
	if len(opts.Outbounds) == 0 {
		return Group{}, fmt.Errorf("stored failover outbound %q has no members", tag)
	}
	return Group{Tag: tag, Members: opts.Outbounds, FinalTag: strings.TrimSpace(opts.finalTag(directTag)),
		AllDownPolicy: opts.Failover.AllDownPolicy, ProbeTarget: opts.Failover.target(), Interval: opts.Failover.interval(),
		Hysteresis: opts.Failover.hysteresis(), Enabled: opts.Failover.enabled()}, nil
}

// FinalTag projects the possible final target without loading or running a group.
func FinalTag(raw json.RawMessage, directTag string) (string, error) {
	opts, err := parseFailoverOptions(raw)
	if err != nil {
		return "", err
	}
	return opts.finalTag(directTag), nil
}

// PreferredDirectTag uses the conventional seed, then the first tag in the
// source's stable ordering. An empty catalog retains the conventional value.
func PreferredDirectTag(sortedTags []string) string {
	for _, tag := range sortedTags {
		if tag == DirectTag {
			return tag
		}
	}
	if len(sortedTags) == 0 {
		return DirectTag
	}
	return sortedTags[0]
}
