package failover

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// ValidateGroup checks local topology and the target URL shape, then applies the
// consumer's probe policy. loadTypes is invoked only after decoding options.
// No URL is resolved or contacted by this function. Probe executors still
// enforce their own policy at connection time.
func ValidateGroup(tag string, raw json.RawMessage, loadTypes func() (map[string]string, error), permits func(*url.URL) bool) error {
	opts, err := parseFailoverOptions(raw)
	if err != nil {
		return err
	}
	if len(opts.Outbounds) == 0 {
		return errors.New("failover group needs at least one member")
	}

	if loadTypes == nil {
		return errors.New("failover membership authority is unavailable")
	}
	typeByTag, err := loadTypes()
	if err != nil {
		return err
	}

	seen := make(map[string]struct{}, len(opts.Outbounds))
	for _, member := range opts.Outbounds {
		if member == tag {
			return errors.New("a failover group cannot reference itself")
		}
		if _, duplicate := seen[member]; duplicate {
			return fmt.Errorf("member %q is listed more than once", member)
		}
		seen[member] = struct{}{}
		memberType, exists := typeByTag[member]
		if !exists {
			return fmt.Errorf("failover member %q does not exist", member)
		}
		if memberType == "selector" || memberType == "urltest" || memberType == FailoverType {
			return fmt.Errorf("member %q is a group; failover members must be plain outbounds", member)
		}
	}
	if err := validateFailoverFinal(tag, opts, typeByTag); err != nil {
		return err
	}

	if err := validateProbeTarget(opts.Failover.target(), permits); err != nil {
		return err
	}
	if opts.Failover.Interval != "" {
		duration, err := time.ParseDuration(opts.Failover.Interval)
		if err != nil {
			return fmt.Errorf("invalid probe interval %q", opts.Failover.Interval)
		}
		if duration < MinInterval {
			return fmt.Errorf("probe interval must be >= %s", MinInterval)
		}
	}
	if opts.Failover.Hysteresis < 0 {
		return errors.New("hysteresis must be >= 1")
	}
	return nil
}

func validateFailoverFinal(groupTag string, opts failoverOptions, typeByTag map[string]string) error {
	final := opts.finalChoice()
	switch final {
	case "":
		return nil
	case FailoverFinalDirect:
		return nil
	case FailoverFinalReject:
		if _, exists := typeByTag[FailoverRejectOutboundTag]; exists {
			return fmt.Errorf("outbound tag %q is reserved for failover reject support", FailoverRejectOutboundTag)
		}
		return nil
	}
	if final == groupTag {
		return errors.New("a failover final outbound cannot reference the failover group itself")
	}
	finalType, exists := typeByTag[final]
	if !exists {
		return fmt.Errorf("failover final outbound %q does not exist", final)
	}
	if finalType == "selector" || finalType == "urltest" || finalType == FailoverType {
		return fmt.Errorf("final outbound %q is a group; failover final must be direct, reject, or a plain outbound", final)
	}
	return nil
}

func validateProbeTarget(rawURL string, permits func(*url.URL) bool) error {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid probe target: %v", err)
	}
	switch strings.ToLower(parsed.Scheme) {
	case "http", "https":
	default:
		return errors.New("probe target must be an http(s) URL")
	}
	if parsed.Hostname() == "" {
		return errors.New("probe target must include a host")
	}
	if parsed.User != nil {
		return errors.New("probe target must not include userinfo")
	}
	if permits == nil || !permits(parsed) {
		return errors.New("probe target host is not allowed")
	}
	return nil
}
