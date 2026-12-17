package resourceinventory

import (
	"sort"
	"strings"
	"time"

	"github.com/AviaryDevs/solovey-host/componenthost/deploymentidentity"
	hostsurface "github.com/AviaryDevs/solovey-host/componenthost/hostsurface"
	hostresources "github.com/AviaryDevs/solovey-host/componenthost/resources"
	coreinboundcontrol "github.com/AviaryDevs/solovey-host/coreruntime/inboundcontrol"
)

// ProjectInterception derives ordered facts from bounded, already acquired observations.
func ProjectInterception(snapshots []coreinboundcontrol.InboundFallbackSnapshotV1, surfaceSnapshot hostsurface.Snapshot, owner deploymentidentity.ExpectedApplicationOwnerV1, now time.Time) []BoundFact[hostresources.InterceptionInboundFactV1] {
	result := make([]BoundFact[hostresources.InterceptionInboundFactV1], 0, len(snapshots))
	for _, snapshot := range snapshots {
		if !snapshot.Interception.Candidate {
			continue
		}
		kind := hostresources.InterceptionKindV1(strings.ToUpper(snapshot.Interception.Kind))
		if kind != hostresources.InterceptionRedirectV1 && kind != hostresources.InterceptionTProxyV1 {
			continue
		}
		resource := ProjectInbound(snapshot, owner, now)
		if resource.Kind != "inbound" || resource.Owner != "core" {
			continue
		}
		for _, endpoint := range resource.Endpoints {
			if !interceptionNetwork(snapshot.Interception.EffectiveNetworks, endpoint.Key.Network) {
				continue
			}
			observed, listenerState, ownership, reasons := exactInterceptionSurface(surfaceSnapshot, resource.ID, endpoint, now)
			runtimeReady := snapshot.Effective.RuntimeAvailable && snapshot.Effective.Present &&
				snapshot.Effective.ConfigurationProven && len(snapshot.Effective.ReasonCodes) == 0
			if !runtimeReady {
				reasons = append(reasons, "RUNTIME_CONFIGURATION_UNPROVEN")
			}
			if endpoint.Key.AddressFamily == hostresources.AddressFamilyUnknown {
				reasons = append(reasons, "LISTENER_FAMILY_UNKNOWN")
			}
			listenerRevision := hostresources.Revision(struct {
				Schema     string
				EndpointID string
				Owner      string
				Observed   string
			}{"solovey-ui/core-interception-listener/v1", endpoint.ID, resource.Capabilities.OwnerRevision, observedRevision(observed)})
			runtimeRevision := snapshot.Effective.Revision
			if runtimeRevision == "" {
				runtimeRevision = hostresources.Revision("solovey-ui/core-interception-runtime-unavailable/v1")
			}
			generationRevision := snapshot.RuntimeIdentityRevision
			if generationRevision == "" {
				generationRevision = hostresources.Revision("solovey-ui/core-interception-generation-unavailable/v1")
			}
			semanticRevision := snapshot.Interception.SemanticRevision
			if semanticRevision == "" {
				semanticRevision = hostresources.Revision("solovey-ui/core-interception-semantics-unavailable/v1")
			}
			mechanism := snapshot.Interception.OriginalDestinationMechanism
			if mechanism == "" {
				mechanism = "UNKNOWN"
			}
			fact, factErr := hostresources.FinalizeInterceptionFactV1(hostresources.InterceptionInboundFactV1{
				ProviderID: "core", ProviderRevision: hostresources.InterceptionProviderRevisionV1,
				ResourceID: resource.ID, EndpointID: endpoint.ID, InboundDatabaseID: snapshot.InboundDatabaseID,
				InboundTag: snapshot.Tag, Kind: kind, Network: endpoint.Key.Network,
				AddressFamily: endpoint.Key.AddressFamily, ConfiguredBind: endpoint.Key.BindAddress,
				ConfiguredPort: endpoint.Key.Port, ObservedEndpointID: observedID(observed),
				Ownership: ownership, ListenerState: listenerState,
				ConfigurationRevision: snapshot.ConfigurationRevision, RuntimeRevision: runtimeRevision,
				RuntimeGenerationRevision: generationRevision, ListenerRevision: listenerRevision,
				CoreSemanticRevision: semanticRevision, LinuxOnly: snapshot.Interception.LinuxOnly,
				TransparentSocketRequired:    snapshot.Interception.TransparentSocketRequired,
				OriginalDestinationMechanism: mechanism,
				OriginalDestinationPreserved: snapshot.Interception.OriginalDestinationPreserved,
				SourcePreserved:              snapshot.Interception.SourcePreserved,
				PolicyRoutingRequired:        snapshot.Interception.PolicyRoutingRequired,
				BoundedUDPFlowState:          snapshot.Interception.BoundedUDPFlowState,
				HealthCapabilityReady:        false, RuntimeReady: runtimeReady,
				LocalOutputCapture: snapshot.Interception.LocalOutputCapture, TUNOwned: snapshot.Interception.TUNOwned,
				ObservedAt: now.Unix(), ExpiresAt: now.Add(time.Minute).Unix(), ReasonCodes: reasons,
			})
			if factErr == nil {
				result = append(result, BoundFact[hostresources.InterceptionInboundFactV1]{Fact: fact, InboundID: snapshot.InboundDatabaseID})
			}
		}
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].Fact.ResourceID+"\x00"+result[i].Fact.EndpointID <
			result[j].Fact.ResourceID+"\x00"+result[j].Fact.EndpointID
	})
	return result
}

func interceptionNetwork(networks []string, network hostresources.Network) bool {
	for _, value := range networks {
		if strings.EqualFold(value, string(network)) {
			return true
		}
	}
	return false
}

func exactInterceptionSurface(snapshot hostsurface.Snapshot, resourceID string, endpoint hostresources.PublicEndpoint, now time.Time) (
	*hostsurface.HostSurfaceFactV1, hostresources.InterceptionListenerStateV1, hostresources.InterceptionOwnershipV1, []string,
) {
	if snapshot.Truncated {
		return nil, hostresources.InterceptionListenerUnknownV1, hostresources.InterceptionOwnershipUnknownV1,
			[]string{"LISTENER_INVENTORY_TRUNCATED"}
	}
	matches := make([]hostsurface.HostSurfaceFactV1, 0, 1)
	for _, fact := range snapshot.Facts {
		if fact.RegisteredResourceID == resourceID && string(fact.Network) == string(endpoint.Key.Network) &&
			string(fact.Family) == string(endpoint.Key.AddressFamily) &&
			fact.Bind == endpoint.Key.BindAddress && fact.Port == endpoint.Key.Port {
			matches = append(matches, fact)
		}
	}
	if len(matches) == 0 {
		return nil, hostresources.InterceptionListenerUnobservedV1, hostresources.InterceptionOwnershipUnknownV1,
			[]string{"LISTENER_UNOBSERVED"}
	}
	if len(matches) != 1 {
		return nil, hostresources.InterceptionListenerUnknownV1, hostresources.InterceptionOwnershipUnknownV1,
			[]string{"LISTENER_OBSERVATION_AMBIGUOUS"}
	}
	value := matches[0]
	if value.IsStale(now) {
		return &value, hostresources.InterceptionListenerStaleV1, hostresources.InterceptionOwnershipUnknownV1,
			[]string{"LISTENER_OBSERVATION_STALE"}
	}
	if value.Classification == hostsurface.ClassificationManagedExact && value.ListenerOwner != nil && value.ListenerOwner.Valid(now) {
		return &value, hostresources.InterceptionListenerObservedExactV1, hostresources.InterceptionProviderManagedV1, nil
	}
	if value.Classification == hostsurface.ClassificationExpectedExternal || value.Classification == hostsurface.ClassificationForeign {
		return &value, hostresources.InterceptionListenerForeignV1, hostresources.InterceptionExternalManagedV1,
			[]string{"LISTENER_EXTERNAL_MANAGED"}
	}
	return &value, hostresources.InterceptionListenerUnknownV1, hostresources.InterceptionOwnershipUnknownV1,
		[]string{"LISTENER_OWNER_UNPROVEN"}
}

func observedID(value *hostsurface.HostSurfaceFactV1) string {
	if value == nil {
		return ""
	}
	return value.ID
}

func observedRevision(value *hostsurface.HostSurfaceFactV1) string {
	if value == nil {
		return "unobserved"
	}
	return hostresources.Revision(struct {
		Schema, ID, Configuration, Classification string
		Cookie                                    uint64
	}{"solovey-ui/core-interception-observed-listener/v1", value.ID, value.ConfigurationRevision, string(value.Classification), value.SocketCookie})
}
