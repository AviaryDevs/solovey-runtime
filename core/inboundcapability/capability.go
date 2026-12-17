// Package inboundcapability evaluates native fallback shapes for the selected Core.
package inboundcapability

import (
	"sort"
	"strings"

	contract "github.com/AviaryDevs/solovey-host/coreruntime/inboundcontrol"
)

// IdentityVerifier validates the consumer's known provider/build evidence. The
// resolver neither trusts a label in the input nor admits an inbound mutation.
type IdentityVerifier func(contract.CoreRuntimeIdentityV1) bool

// ResolveNativeFallbackCapabilityV1 resolves the provider's supported shape.
// The composition supplies its verified identity predicate and attaches its
// own qualification revision to the returned value. A missing verifier never
// promotes a fallback to supported.
func ResolveNativeFallbackCapabilityV1(input contract.CapabilityInputV1, verify IdentityVerifier) contract.NativeFallbackCapabilityV1 {
	result := contract.NativeFallbackCapabilityV1{
		Disposition: contract.CapabilityUnknown, Variant: contract.NativeFallbackNone,
	}
	inboundType := strings.ToLower(strings.TrimSpace(input.InboundType))
	if !input.ShapeKnown {
		result.ReasonCodes = []contract.ReasonCode{contract.ReasonInboundShapeUnknown}
		return result
	}
	if input.Listener.Port == 0 {
		result.ReasonCodes = []contract.ReasonCode{contract.ReasonListenerPortInvalid}
		return result
	}
	switch inboundType {
	case "hysteria", "hysteria2", "tuic", "quic":
		result.Disposition = contract.CapabilityOutOfScope
		result.ReasonCodes = []contract.ReasonCode{contract.ReasonProtocolOutOfScope}
		return result
	case "vless":
		return resolveVLESSCapability(input, result, verify)
	case "trojan":
		return resolveTrojanCapability(input, result, verify)
	default:
		result.Disposition = contract.CapabilityUnsupported
		result.ReasonCodes = []contract.ReasonCode{contract.ReasonInboundTypeUnsupported}
		return result
	}
}

func resolveVLESSCapability(input contract.CapabilityInputV1, result contract.NativeFallbackCapabilityV1, verify IdentityVerifier) contract.NativeFallbackCapabilityV1 {
	if !input.TLS.Enabled {
		result.Disposition = contract.CapabilityUnsupported
		result.ReasonCodes = []contract.ReasonCode{contract.ReasonVLESSFallbackUnavailable}
		return result
	}
	if !input.TLS.Reality.Enabled {
		result.Disposition = contract.CapabilityUnsupported
		result.ReasonCodes = []contract.ReasonCode{contract.ReasonVLESSOrdinaryTLSUnsupported}
		return result
	}
	if input.Listener.Network != "tcp" {
		result.Disposition = contract.CapabilityUnsupported
		result.ReasonCodes = []contract.ReasonCode{contract.ReasonListenerNetworkUnknown}
		return result
	}
	if input.Transport.Present {
		result.Disposition = contract.CapabilityUnsupported
		result.ReasonCodes = []contract.ReasonCode{contract.ReasonV2RayTransportUnsupported}
		return result
	}
	if input.TLS.Reality.Handshake.Kind != "tcp_host_port" {
		result.Disposition = contract.CapabilityUnsupported
		result.ReasonCodes = []contract.ReasonCode{contract.ReasonRealityTargetNotTCP}
		return result
	}
	if verify == nil || !verify(input.Runtime) {
		result.ReasonCodes = []contract.ReasonCode{contract.ReasonRuntimeIdentityUnverified}
		return result
	}
	if !input.Runtime.WithUTLS {
		result.Disposition = contract.CapabilityUnsupported
		result.ReasonCodes = []contract.ReasonCode{contract.ReasonWithUTLSRequired}
		return result
	}
	result.Disposition = contract.CapabilitySupportedNaturalFallback
	result.Variant = contract.NativeFallbackVLESSRealityTCP
	result.NaturalInvalidTrafficFallback = true
	return result
}

func resolveTrojanCapability(input contract.CapabilityInputV1, result contract.NativeFallbackCapabilityV1, verify IdentityVerifier) contract.NativeFallbackCapabilityV1 {
	if input.Listener.Network != "tcp" {
		result.Disposition = contract.CapabilityUnsupported
		result.ReasonCodes = []contract.ReasonCode{contract.ReasonListenerNetworkUnknown}
		return result
	}
	if input.Transport.Present {
		result.Disposition = contract.CapabilityUnsupported
		result.ReasonCodes = []contract.ReasonCode{contract.ReasonV2RayTransportUnsupported}
		return result
	}
	if input.Multiplex.Present {
		result.Disposition = contract.CapabilityUnsupported
		result.ReasonCodes = []contract.ReasonCode{contract.ReasonTrojanMultiplexUnproven}
		return result
	}
	if !input.TLS.Enabled {
		if len(input.ALPNFallbacks) > 0 {
			result.Disposition = contract.CapabilityUnsupported
			result.ReasonCodes = []contract.ReasonCode{contract.ReasonTrojanTLSRequired}
			return result
		}
		result.Disposition = contract.CapabilityNotShipped
		result.ReasonCodes = []contract.ReasonCode{contract.ReasonTrojanTLSRequired}
		return result
	}
	if !input.DefaultFallback.Present && len(input.ALPNFallbacks) == 0 {
		result.Disposition = contract.CapabilityUnsupported
		result.ReasonCodes = []contract.ReasonCode{contract.ReasonTrojanFallbackNotConfigured}
		return result
	}
	if input.DefaultFallback.Present && input.DefaultFallback.Kind != "tcp_host_port" {
		result.Disposition = contract.CapabilityUnsupported
		result.ReasonCodes = []contract.ReasonCode{contract.ReasonFallbackTargetNotTCP}
		return result
	}
	if len(input.ALPNFallbacks) > 0 {
		if len(input.TLS.ALPN) == 0 {
			result.Disposition = contract.CapabilityUnsupported
			result.ReasonCodes = []contract.ReasonCode{contract.ReasonTrojanALPNSetUnknown}
			return result
		}
		if !exhaustiveALPN(input.TLS.ALPN, input.ALPNFallbacks) {
			result.Disposition = contract.CapabilityUnsupported
			result.ReasonCodes = []contract.ReasonCode{contract.ReasonTrojanALPNNotExhaustive}
			return result
		}
	}
	if verify == nil || !verify(input.Runtime) {
		result.ReasonCodes = []contract.ReasonCode{contract.ReasonRuntimeIdentityUnverified}
		return result
	}
	result.Disposition = contract.CapabilitySupported
	result.NaturalInvalidTrafficFallback = true
	switch {
	case input.DefaultFallback.Present && len(input.ALPNFallbacks) > 0:
		result.Variant = contract.NativeFallbackTrojanDefaultALPNTCP
	case len(input.ALPNFallbacks) > 0:
		result.Variant = contract.NativeFallbackTrojanALPNTCP
	default:
		result.Variant = contract.NativeFallbackTrojanDefaultTCP
	}
	return result
}

func exhaustiveALPN(admitted []string, fallbacks []contract.ALPNFallbackShapeV1) bool {
	for _, value := range admitted {
		if !ALPNNameValidV1(value) {
			return false
		}
	}
	expected := exactStrings(admitted)
	actual := make([]string, 0, len(fallbacks))
	for _, fallback := range fallbacks {
		if !ALPNNameValidV1(fallback.ALPN) || !fallback.Target.Present || fallback.Target.Kind != "tcp_host_port" {
			return false
		}
		actual = append(actual, fallback.ALPN)
	}
	actual = exactStrings(actual)
	if len(expected) != len(actual) {
		return false
	}
	for index := range expected {
		if expected[index] != actual[index] {
			return false
		}
	}
	return true
}

func exactStrings(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	sort.Strings(result)
	return result
}

// ALPNNameValidV1 validates the exact case-sensitive Core fallback map key.
func ALPNNameValidV1(value string) bool {
	if value == "" || value != strings.TrimSpace(value) || len(value) > 64 ||
		strings.ContainsAny(value, "\\:?#&={}[]<>\"'\r\n\t ") || strings.HasPrefix(value, "/") ||
		strings.HasPrefix(value, "./") || strings.HasPrefix(value, "../") || strings.Contains(value, "/./") ||
		strings.Contains(value, "/../") || strings.HasSuffix(value, "/.") || strings.HasSuffix(value, "/..") {
		return false
	}
	return true
}
