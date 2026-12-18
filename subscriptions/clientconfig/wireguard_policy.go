package clientconfig

import (
	"bytes"
	"encoding/json"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// peerPolicy configures the client only. It cannot change the serving peer's
// options or route authority.
type peerPolicy struct {
	PublicEndpoint   string          `json:"publicEndpoint"`
	DNS              json.RawMessage `json:"dns"`
	ClientAllowedIPs []string        `json:"clientAllowedIPs"`
	ClientKeepalive  *uint16         `json:"clientKeepalive"`
}

func ValidatePeerPolicy(extension []byte) error {
	_, _, err := peerDeliveryPolicy(extension)
	return err
}

func peerDeliveryPolicy(extension []byte) (peerPolicy, string, error) {
	var policy peerPolicy
	if len(extension) > 1<<20 || len(extension) > 0 && json.Unmarshal(extension, &policy) != nil {
		return policy, "", ErrPeerConfigUnavailable
	}
	if policy.PublicEndpoint != "" {
		host, port, err := net.SplitHostPort(policy.PublicEndpoint)
		number, portErr := strconv.ParseUint(port, 10, 16)
		if err != nil || portErr != nil || number == 0 || !ValidPeerHost(host) {
			return policy, "", ErrPeerConfigUnavailable
		}
	}
	if len(policy.ClientAllowedIPs) > 128 || policy.ClientAllowedIPs != nil && len(policy.ClientAllowedIPs) == 0 {
		return policy, "", ErrPeerConfigUnavailable
	}
	for _, prefix := range policy.ClientAllowedIPs {
		if _, err := netip.ParsePrefix(prefix); err != nil {
			return policy, "", ErrPeerConfigUnavailable
		}
	}
	if policy.ClientKeepalive != nil && *policy.ClientKeepalive > 3600 {
		return policy, "", ErrPeerConfigUnavailable
	}
	// Keep the legacy comma-separated representation and accept the native
	// managed-endpoint list without rewriting either representation on read.
	dns := "1.1.1.1, 9.9.9.9"
	if len(policy.DNS) > 0 && !bytes.Equal(bytes.TrimSpace(policy.DNS), []byte("null")) {
		var text string
		if json.Unmarshal(policy.DNS, &text) == nil {
			if text != "" {
				dns = text
			}
		} else {
			var list []string
			if json.Unmarshal(policy.DNS, &list) != nil || len(list) > 32 {
				return policy, "", ErrPeerConfigUnavailable
			}
			for _, value := range list {
				if !ValidPeerHost(value) {
					return policy, "", ErrPeerConfigUnavailable
				}
			}
			dns = strings.Join(list, ", ")
		}
	}
	if !peerConfigLine(dns) {
		return policy, "", ErrPeerConfigUnavailable
	}
	if dns != "" {
		for _, value := range strings.Split(dns, ",") {
			if !ValidPeerHost(strings.TrimSpace(value)) {
				return policy, "", ErrPeerConfigUnavailable
			}
		}
	}
	return policy, dns, nil
}
