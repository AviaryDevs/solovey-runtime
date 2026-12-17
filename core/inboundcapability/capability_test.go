package inboundcapability

import (
	"slices"
	"testing"

	contract "github.com/AviaryDevs/solovey-host/coreruntime/inboundcontrol"
)

func baseCapabilityInput(inboundType string) contract.CapabilityInputV1 {
	return contract.CapabilityInputV1{
		Runtime: fixtureIdentity(true), ShapeKnown: true, InboundType: inboundType,
		Listener: contract.ListenerShapeV1{Network: "tcp", AddressFamily: "ipv4", Bind: "0.0.0.0", Port: 443},
	}
}

func TestVLESSPlainAndOrdinaryTLSAreUnsupported(t *testing.T) {
	plain := resolveFixtureCapability(baseCapabilityInput("vless"))
	if plain.Disposition != contract.CapabilityUnsupported || !containsReason(plain.ReasonCodes, contract.ReasonVLESSFallbackUnavailable) {
		t.Fatalf("plain VLESS = %#v", plain)
	}
	tlsInput := baseCapabilityInput("vless")
	tlsInput.TLS.Enabled = true
	tlsResult := resolveFixtureCapability(tlsInput)
	if tlsResult.Disposition != contract.CapabilityUnsupported || !containsReason(tlsResult.ReasonCodes, contract.ReasonVLESSOrdinaryTLSUnsupported) {
		t.Fatalf("TLS VLESS = %#v", tlsResult)
	}
}

func TestQualifiedTCPVLESSRealityRequiresWithUTLS(t *testing.T) {
	input := baseCapabilityInput("vless")
	input.TLS = contract.TLSShapeV1{Enabled: true, Reality: contract.RealityShapeV1{Present: true, Enabled: true, Handshake: contract.TargetShapeV1{Present: true, Kind: "tcp_host_port"}}}
	result := resolveFixtureCapability(input)
	if result.Disposition != contract.CapabilitySupportedNaturalFallback || result.Variant != contract.NativeFallbackVLESSRealityTCP ||
		!result.NaturalInvalidTrafficFallback || result.ForcedSameSubjectDecoyRoute {
		t.Fatalf("VLESS REALITY = %#v", result)
	}
	input.Runtime = fixtureIdentity(false)
	result = resolveFixtureCapability(input)
	if result.Disposition != contract.CapabilityUnsupported || !containsReason(result.ReasonCodes, contract.ReasonWithUTLSRequired) {
		t.Fatalf("VLESS REALITY without with_utls = %#v", result)
	}
}

func TestVLESSRealityRejectsUnixTransportAndUnknownShape(t *testing.T) {
	input := baseCapabilityInput("vless")
	input.TLS = contract.TLSShapeV1{Enabled: true, Reality: contract.RealityShapeV1{Present: true, Enabled: true, Handshake: contract.TargetShapeV1{Present: true, Kind: "unix"}}}
	if result := resolveFixtureCapability(input); result.Disposition != contract.CapabilityUnsupported || !containsReason(result.ReasonCodes, contract.ReasonRealityTargetNotTCP) {
		t.Fatalf("Unix target = %#v", result)
	}
	input.TLS.Reality.Handshake.Kind = "tcp_host_port"
	input.Transport = contract.TransportShapeV1{Present: true, Type: "ws"}
	if result := resolveFixtureCapability(input); result.Disposition != contract.CapabilityUnsupported || !containsReason(result.ReasonCodes, contract.ReasonV2RayTransportUnsupported) {
		t.Fatalf("transport = %#v", result)
	}
	input.ShapeKnown = false
	if result := resolveFixtureCapability(input); result.Disposition != contract.CapabilityUnknown {
		t.Fatalf("unknown shape = %#v", result)
	}
}

func TestTrojanTLSDefaultAndExhaustiveALPNAreSupported(t *testing.T) {
	input := baseCapabilityInput("trojan")
	input.TLS = contract.TLSShapeV1{Enabled: true}
	input.DefaultFallback = contract.TargetShapeV1{Present: true, Kind: "tcp_host_port"}
	result := resolveFixtureCapability(input)
	if result.Disposition != contract.CapabilitySupported || result.Variant != contract.NativeFallbackTrojanDefaultTCP || !result.NaturalInvalidTrafficFallback || result.ForcedSameSubjectDecoyRoute {
		t.Fatalf("Trojan default = %#v", result)
	}
	input.TLS.ALPN = []string{"http/1.1", "h2"}
	input.ALPNFallbacks = []contract.ALPNFallbackShapeV1{
		{ALPN: "h2", Target: contract.TargetShapeV1{Present: true, Kind: "tcp_host_port"}},
		{ALPN: "http/1.1", Target: contract.TargetShapeV1{Present: true, Kind: "tcp_host_port"}},
	}
	result = resolveFixtureCapability(input)
	if result.Disposition != contract.CapabilitySupported || result.Variant != contract.NativeFallbackTrojanDefaultALPNTCP {
		t.Fatalf("Trojan ALPN = %#v", result)
	}
}

func TestTrojanALPNFailsClosed(t *testing.T) {
	input := baseCapabilityInput("trojan")
	input.TLS = contract.TLSShapeV1{Enabled: true, ALPN: []string{"h2", "http/1.1"}}
	input.ALPNFallbacks = []contract.ALPNFallbackShapeV1{{ALPN: "h2", Target: contract.TargetShapeV1{Present: true, Kind: "tcp_host_port"}}}
	if result := resolveFixtureCapability(input); result.Disposition != contract.CapabilityUnsupported || !containsReason(result.ReasonCodes, contract.ReasonTrojanALPNNotExhaustive) {
		t.Fatalf("partial ALPN = %#v", result)
	}
	input.TLS.Enabled = false
	if result := resolveFixtureCapability(input); result.Disposition != contract.CapabilityUnsupported || !containsReason(result.ReasonCodes, contract.ReasonTrojanTLSRequired) {
		t.Fatalf("ALPN without TLS = %#v", result)
	}
}

func TestTrojanALPNCoverageUsesExactRuntimeKeys(t *testing.T) {
	input := baseCapabilityInput("trojan")
	input.TLS = contract.TLSShapeV1{Enabled: true, ALPN: []string{"h2"}}
	input.ALPNFallbacks = []contract.ALPNFallbackShapeV1{{ALPN: " h2", Target: contract.TargetShapeV1{Present: true, Kind: "tcp_host_port"}}}
	result := resolveFixtureCapability(input)
	if result.Disposition != contract.CapabilityUnsupported || !containsReason(result.ReasonCodes, contract.ReasonTrojanALPNNotExhaustive) {
		t.Fatalf("non-exact ALPN map = %#v", result)
	}
}

func TestTrojanNonTLSTransportAndMultiplexAreNotAdmitted(t *testing.T) {
	nonTLS := resolveFixtureCapability(baseCapabilityInput("trojan"))
	if nonTLS.Disposition != contract.CapabilityNotShipped {
		t.Fatalf("non-TLS Trojan = %#v", nonTLS)
	}
	input := baseCapabilityInput("trojan")
	input.TLS.Enabled = true
	input.DefaultFallback = contract.TargetShapeV1{Present: true, Kind: "tcp_host_port"}
	input.Transport = contract.TransportShapeV1{Present: true, Type: "grpc"}
	if result := resolveFixtureCapability(input); result.Disposition != contract.CapabilityUnsupported {
		t.Fatalf("Trojan transport = %#v", result)
	}
	input.Transport = contract.TransportShapeV1{}
	input.Multiplex = contract.MultiplexShapeV1{Present: true, Enabled: true}
	if result := resolveFixtureCapability(input); result.Disposition != contract.CapabilityUnsupported || !containsReason(result.ReasonCodes, contract.ReasonTrojanMultiplexUnproven) {
		t.Fatalf("Trojan multiplex = %#v", result)
	}
}

func TestDatagramProtocolsAreOutOfScopeAndUnknownRuntimeBlocksAdmission(t *testing.T) {
	for _, inboundType := range []string{"hysteria", "hysteria2", "tuic", "quic"} {
		input := baseCapabilityInput(inboundType)
		input.Listener.Network = "udp"
		if result := resolveFixtureCapability(input); result.Disposition != contract.CapabilityOutOfScope {
			t.Fatalf("%s = %#v", inboundType, result)
		}
	}
	input := baseCapabilityInput("vless")
	input.Runtime = contract.CoreRuntimeIdentityV1{}
	input.TLS = contract.TLSShapeV1{Enabled: true, Reality: contract.RealityShapeV1{Present: true, Enabled: true, Handshake: contract.TargetShapeV1{Present: true, Kind: "tcp_host_port"}}}
	if result := resolveFixtureCapability(input); result.Disposition != contract.CapabilityUnknown || !containsReason(result.ReasonCodes, contract.ReasonRuntimeIdentityUnverified) {
		t.Fatalf("unknown runtime = %#v", result)
	}
}

func fixtureIdentity(withUTLS bool) contract.CoreRuntimeIdentityV1 {
	return contract.CoreRuntimeIdentityV1{WithUTLS: withUTLS, IdentityRevision: "fixture-identity"}
}

func resolveFixtureCapability(input contract.CapabilityInputV1) contract.NativeFallbackCapabilityV1 {
	return ResolveNativeFallbackCapabilityV1(input, func(identity contract.CoreRuntimeIdentityV1) bool {
		return identity.IdentityRevision == "fixture-identity"
	})
}

func containsReason(reasons []contract.ReasonCode, want contract.ReasonCode) bool {
	return slices.Contains(reasons, want)
}

func TestResolutionCannotTrustAnUnverifiedProviderLabel(t *testing.T) {
	input := baseCapabilityInput("trojan")
	input.TLS.Enabled = true
	input.DefaultFallback = contract.TargetShapeV1{Present: true, Kind: "tcp_host_port"}
	input.Runtime.State = contract.RuntimeIdentityVerified
	for _, verify := range []IdentityVerifier{nil, func(contract.CoreRuntimeIdentityV1) bool { return false }} {
		result := ResolveNativeFallbackCapabilityV1(input, verify)
		if result.Disposition != contract.CapabilityUnknown || result.NaturalInvalidTrafficFallback ||
			!containsReason(result.ReasonCodes, contract.ReasonRuntimeIdentityUnverified) {
			t.Fatalf("unverified fallback was promoted: %+v", result)
		}
	}
}
