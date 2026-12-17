package resourceinventory

import (
	"encoding/json"
	"github.com/AviaryDevs/solovey-host/componenthost/deploymentidentity"
	"strconv"
	"strings"
	"testing"
	"time"

	hostresources "github.com/AviaryDevs/solovey-host/componenthost/resources"
	coreinboundcontrol "github.com/AviaryDevs/solovey-host/coreruntime/inboundcontrol"
)

func TestInboundResourceUsesStableIDAndSafeListenerFacts(t *testing.T) {
	snapshot := inventorySnapshot(17, "trojan", "tcp", coreinboundcontrol.CapabilitySupported)
	snapshot.Tag = "renamable"
	snapshot.TLS.Enabled = true
	snapshot.Listener.ProxyProtocol = true
	item := projectFixture(snapshot)
	if item.ID != "core:inbound:17" || item.Protocol != "stream" || item.Port != 443 || !item.Public {
		t.Fatalf("inbound resource = %#v", item)
	}
	if item.Capabilities.AcceptsProxyProtocol != hostresources.CapabilityYes || item.Capabilities.CanServeFallback != hostresources.CapabilityYes {
		t.Fatalf("inbound capabilities = %#v", item.Capabilities)
	}
	payload, _ := json.Marshal(item)
	if strings.Contains(string(payload), "password") {
		t.Fatalf("raw inbound options leaked: %s", payload)
	}
}

func TestInboundResourcePreservesNeutralAuthenticationFacts(t *testing.T) {
	snapshot := inventorySnapshot(101, "http", "tcp", coreinboundcontrol.CapabilityUnsupported)
	snapshot.Authentication = coreinboundcontrol.AuthenticationShapeV1{Known: true, Expected: true}
	item := projectFixture(snapshot)
	if item.Endpoints[0].AuthenticationExpected != hostresources.CapabilityYes {
		t.Fatalf("authenticated HTTP endpoint = %#v", item.Endpoints[0])
	}
	snapshot.Authentication.Expected = false
	item = projectFixture(snapshot)
	if item.Endpoints[0].AuthenticationExpected != hostresources.CapabilityNo {
		t.Fatalf("anonymous HTTP endpoint = %#v", item.Endpoints[0])
	}
}

func TestCapabilityUnknownAndFalseRemainDistinct(t *testing.T) {
	udp := projectFixture(inventorySnapshot(18, "hysteria2", "udp", coreinboundcontrol.CapabilityOutOfScope))
	if udp.Capabilities.CanServeFallback != hostresources.CapabilityNo {
		t.Fatalf("UDP fallback capability = %q, want explicit no", udp.Capabilities.CanServeFallback)
	}
	if udp.Capabilities.SupportsGracefulDrain != hostresources.CapabilityUnknown || udp.Capabilities.RequiresACMEHTTP01 != hostresources.CapabilityUnknown {
		t.Fatalf("unknown capabilities were collapsed into false: %#v", udp.Capabilities)
	}
}

func TestEveryCurrentInboundYieldsTypedEndpointOrExplicitUnknown(t *testing.T) {
	types := []string{"direct", "http", "mixed", "naive", "shadowtls", "shadowsocks", "socks", "trojan", "vless", "vmess", "anytls", "hysteria", "hysteria2", "tuic", "tun", "redirect", "tproxy", "future-unknown"}
	for index, inboundType := range types {
		t.Run(inboundType, func(t *testing.T) {
			network := "tcp"
			switch inboundType {
			case "hysteria", "hysteria2", "tuic":
				network = "udp"
			case "mixed", "shadowsocks", "socks":
				network = "tcp_udp"
			case "direct", "tun", "redirect", "tproxy", "future-unknown":
				network = "unknown"
			}
			item := projectFixture(inventorySnapshot(uint(index+1), inboundType, network, coreinboundcontrol.CapabilityUnknown))
			if len(item.Endpoints) == 0 {
				t.Fatal("inbound yielded no endpoint facts")
			}
			for _, endpoint := range item.Endpoints {
				if endpoint.Schema != hostresources.EndpointSchemaV1 || endpoint.ResourceID != item.ID {
					t.Fatalf("endpoint identity = %#v", endpoint)
				}
				if !endpoint.Known() && len(endpoint.ReasonCodes) == 0 {
					t.Fatalf("unknown endpoint has no reason: %#v", endpoint)
				}
			}
		})
	}
}

func TestDualNetworkInboundKeepsTCPAndUDPSeparate(t *testing.T) {
	snapshot := inventorySnapshot(99, "mixed", "tcp_udp", coreinboundcontrol.CapabilityUnsupported)
	snapshot.Listener.Port = 1080
	item := projectFixture(snapshot)
	if len(item.Endpoints) != 2 || item.Endpoints[0].Key.Network == item.Endpoints[1].Key.Network {
		t.Fatalf("mixed endpoint facts = %#v", item.Endpoints)
	}
}

func TestTrojanTypeAloneDoesNotClaimFallback(t *testing.T) {
	snapshot := inventorySnapshot(100, "trojan", "tcp", coreinboundcontrol.CapabilityUnknown)
	item := projectFixture(snapshot)
	if item.Capabilities.CanServeFallback != hostresources.CapabilityUnknown || item.Endpoints[0].FallbackSupported != hostresources.CapabilityUnknown {
		t.Fatalf("unproven Trojan capability = %#v", item)
	}
}

func inventorySnapshot(id uint, inboundType, network string, disposition coreinboundcontrol.CapabilityDisposition) coreinboundcontrol.InboundFallbackSnapshotV1 {
	return coreinboundcontrol.InboundFallbackSnapshotV1{
		Schema:            coreinboundcontrol.InboundSnapshotSchemaV1,
		InboundDatabaseID: id,
		ResourceID:        "core:inbound:" + strconv.FormatUint(uint64(id), 10),
		Tag:               inboundType + "-tag",
		Type:              inboundType,
		Listener: coreinboundcontrol.ListenerShapeV1{
			Network: network, AddressFamily: "ipv4", Bind: "0.0.0.0", Port: 443,
		},
		InboundOptionsDigest:  strings.Repeat("a", 64),
		ConfigurationRevision: strings.Repeat("c", 64),
		Capability: coreinboundcontrol.NativeFallbackCapabilityV1{
			Disposition: disposition, CapabilityResolverRevision: strings.Repeat("d", 64),
		},
	}
}

func projectFixture(snapshot coreinboundcontrol.InboundFallbackSnapshotV1) hostresources.ProtectableResource {
	return ProjectInbound(snapshot, deploymentidentity.ExpectedApplicationOwnerV1{}, time.Unix(1000, 0))
}
