// Package transportshape describes the outer socket of a selected Core outbound.
// Its facts do not authorize a socket, peer, or route.
package transportshape

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/AviaryDevs/solovey-host/network/intent"
)

type IPFamily uint8

const (
	FamilyFromProfile IPFamily = 0 // A hostname can use either admitted family.
	FamilyIPv4        IPFamily = 4
	FamilyIPv6        IPFamily = 6

	DNSFamilyIPv4 = FamilyIPv4
	DNSFamilyIPv6 = FamilyIPv6
)

// OuterSocket identifies the proxy transport, not its inner destinations.
// The zero value represents the existing destination-dependent Direct path.
type OuterSocket struct {
	Kind       string                `json:"kind"`
	Port       uint16                `json:"port"`
	Family     IPFamily              `json:"family,omitempty"`
	Network    OuterNetwork          `json:"network,omitempty"`
	PortRanges []intent.PortInterval `json:"portRanges,omitempty"` // Complete port set when the transport can select from ranges.
}

type OuterNetwork string

const (
	OuterTCP    OuterNetwork = "tcp"
	OuterUDP    OuterNetwork = "udp"
	OuterTCPUDP OuterNetwork = "tcp+udp"
)

// Transports() returns the network on the configured server socket, not the
// logical network of a proxied request. The existing fixed kinds keep their
// contract; variable transports are supplied by the provider projection.
func (s OuterSocket) Transports() OuterNetwork {
	switch s.Kind {
	case "http", "anytls", "shadowtls", "ssh", "socks", "snell":
		if s.Network == "" {
			return OuterTCP
		}
	case "hysteria", "hysteria2", "tuic":
		if s.Network == "" {
			return OuterUDP
		}
	case "sudoku":
		if s.Network == OuterTCP {
			return s.Network
		}
	case "vless", "vmess", "trojan", "trusttunnel", "mieru":
		if s.Network == OuterTCP || s.Network == OuterUDP {
			return s.Network
		}
	case "naive":
		if s.Family == FamilyIPv4 && (s.Network == OuterTCP || s.Network == OuterUDP) {
			return s.Network
		}
	case "shadowsocks":
		if s.Network == OuterTCP || s.Network == OuterUDP || s.Network == OuterTCPUDP {
			return s.Network
		}
	}
	return ""
}

func (s OuterSocket) IsZero() bool {
	return s.Kind == "" && s.Port == 0 && s.Family == FamilyFromProfile && s.Network == "" && len(s.PortRanges) == 0
}

func (s OuterSocket) Equal(other OuterSocket) bool {
	return s.Kind == other.Kind && s.Port == other.Port && s.Family == other.Family && s.Network == other.Network &&
		slices.Equal(s.PortRanges, other.PortRanges)
}

func (s OuterSocket) Valid() bool {
	if s.Kind == "" {
		return s.IsZero()
	}
	if s.Transports() == "" || (s.Family != FamilyFromProfile && s.Family != FamilyIPv4 && s.Family != FamilyIPv6) {
		return false
	}
	if len(s.PortRanges) == 0 {
		return s.Port != 0
	}
	if s.Port != 0 || (s.Kind != "hysteria" && s.Kind != "hysteria2" && s.Kind != "mieru") {
		return false
	}
	for i, span := range s.PortRanges {
		if span.First == 0 || span.Last < span.First || i > 0 && uint32(span.First) <= uint32(s.PortRanges[i-1].Last)+1 {
			return false
		}
	}
	return true
}

// DialBinding records the effective native settings requested for admission.
// The caller resolves the interface against its own admitted profile.
type DialBinding struct {
	Interface           string     `json:"interface,omitempty"`
	IPv4                netip.Addr `json:"ipv4,omitzero"`
	IPv6                netip.Addr `json:"ipv6,omitzero"`
	RoutingMark         uint32     `json:"routingMark,omitempty"`
	AutoDetectInterface bool       `json:"autoDetectInterface,omitempty"`
}

func (d DialBinding) Valid() bool {
	if d.AutoDetectInterface && (d.Interface != "" || d.IPv4.IsValid() || d.IPv6.IsValid()) {
		return false
	}
	return len(d.Interface) <= 15 && !strings.ContainsAny(d.Interface, "\x00/ \t\r\n") &&
		(!d.IPv4.IsValid() || d.IPv4.Is4() && d.IPv4.IsGlobalUnicast()) &&
		(!d.IPv6.IsValid() || d.IPv6.Is6() && !d.IPv6.Is4In6() && d.IPv6.Zone() == "" && d.IPv6.IsGlobalUnicast())
}
