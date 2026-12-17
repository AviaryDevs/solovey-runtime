package resourceinventory

import (
	"slices"
	"sort"
	"time"

	"github.com/AviaryDevs/solovey-host/componenthost/deploymentidentity"
	hostsurface "github.com/AviaryDevs/solovey-host/componenthost/hostsurface"
	hostresources "github.com/AviaryDevs/solovey-host/componenthost/resources"
	coreinboundcontrol "github.com/AviaryDevs/solovey-host/coreruntime/inboundcontrol"
)

// ProjectLocalProxy derives ordered facts from bounded, already acquired observations.
func ProjectLocalProxy(snapshots []coreinboundcontrol.InboundFallbackSnapshotV1, surfaceSnapshot hostsurface.Snapshot, resourceSnapshot hostresources.ResourceSnapshot, protectedKinds []string, owner deploymentidentity.ExpectedApplicationOwnerV1, now time.Time) []BoundFact[hostresources.LocalProxyFactV1] {
	result := make([]BoundFact[hostresources.LocalProxyFactV1], 0, len(snapshots))
	for _, snapshot := range snapshots {
		if !snapshot.LocalProxy.Candidate || (snapshot.Type != "socks" && snapshot.Type != "http" && snapshot.Type != "mixed") {
			continue
		}
		resource := ProjectInbound(snapshot, owner, now)
		if resource.Kind != "inbound" || resource.Owner != "core" {
			continue
		}
		for _, endpoint := range resource.Endpoints {
			if endpoint.Key.Network != hostresources.NetworkTCP {
				continue
			}
			observed, observationReasons := exactLocalProxySurface(surfaceSnapshot, resource.ID, endpoint, now)
			ownership := hostresources.LocalProxyOwnershipUnknown
			if observed != nil {
				switch observed.Classification {
				case hostsurface.ClassificationManagedExact:
					ownership = hostresources.LocalProxyProviderManaged
				case hostsurface.ClassificationExpectedExternal, hostsurface.ClassificationForeign:
					ownership = hostresources.LocalProxyExternalManaged
				}
			}
			management, recovery, exclusionRevision, recoveryRevision, exclusionReasons := localProxyExclusions(resourceSnapshot, resource.ID, endpoint, protectedKinds)
			reasons := append(observationReasons, exclusionReasons...)
			runtimeReady := snapshot.Effective.RuntimeAvailable && snapshot.Effective.Present &&
				snapshot.Effective.ConfigurationProven && len(snapshot.Effective.ReasonCodes) == 0
			if !runtimeReady {
				reasons = append(reasons, "RUNTIME_CONFIGURATION_UNPROVEN")
			}
			if snapshot.LocalProxy.SystemProxyEnabled {
				reasons = append(reasons, "SYSTEM_PROXY_ENABLED_NOT_SHIPPED")
			}
			protocols := make([]hostresources.LocalProxyProtocolV1, 0, len(snapshot.LocalProxy.Protocols))
			for _, protocol := range snapshot.LocalProxy.Protocols {
				protocols = append(protocols, hostresources.LocalProxyProtocolV1(protocol))
			}
			authentication := hostresources.LocalProxyAuthenticationUnknown
			if snapshot.LocalProxy.Authentication.Known {
				authentication = hostresources.LocalProxyAuthenticationAbsent
				if snapshot.LocalProxy.Authentication.Expected {
					authentication = hostresources.LocalProxyAuthenticationPresent
				}
			}
			tlsState := hostresources.LocalProxyTLSUnknown
			if snapshot.LocalProxy.Candidate {
				tlsState = hostresources.LocalProxyTLSDisabled
				if snapshot.LocalProxy.TLS.Enabled {
					tlsState = hostresources.LocalProxyTLSEnabled
				}
			}
			systemProxy := hostresources.LocalProxySystemProxyUnknown
			if snapshot.LocalProxy.SystemProxyKnown {
				systemProxy = hostresources.LocalProxySystemProxyDisabled
				if snapshot.LocalProxy.SystemProxyEnabled {
					systemProxy = hostresources.LocalProxySystemProxyEnabled
				}
			}
			healthRevision := hostresources.Revision(struct {
				Schema, Runtime, Configuration, Protocol string
				Ready                                    bool
			}{"solovey-ui/core-local-proxy-health-capability/v1", snapshot.Effective.Revision,
				snapshot.ConfigurationRevision, snapshot.LocalProxy.ProtocolRevision, runtimeReady})
			fact, factErr := hostresources.NewLocalProxyFactV1(hostresources.LocalProxyFactV1{
				ProviderID: "core", ContributorID: "core", InboundDatabaseID: snapshot.InboundDatabaseID,
				InboundType: snapshot.Type, ConfigurationRevision: snapshot.ConfigurationRevision,
				EffectiveRuntimeRevision: snapshot.Effective.Revision, RuntimeIdentityRevision: snapshot.RuntimeIdentityRevision,
				ProviderRevision:   hostresources.LocalProxyProviderRevisionV1,
				CapabilityRevision: hostresources.LocalProxyCapabilityRevisionV1, OwnerRevision: resource.Capabilities.OwnerRevision,
				HealthRevision: healthRevision, CapacityRevision: hostresources.Revision("solovey-ui/core-local-proxy-capacity-bounded/v1"),
				ManagementExclusionRevision: exclusionRevision, RecoveryPathRevision: recoveryRevision,
				Ownership: ownership, Protocols: protocols, Authentication: authentication,
				AuthenticationCount:    snapshot.LocalProxy.Authentication.Count,
				AuthenticationRevision: snapshot.LocalProxy.Authentication.Revision,
				TLS:                    tlsState, TLSRevision: snapshot.LocalProxy.TLSRevision,
				SystemProxy: systemProxy, SystemProxyRevision: snapshot.LocalProxy.SystemProxyRevision,
				DependentUDPAssociation: snapshot.LocalProxy.DependentUDPAssociation,
				StaticUDPListener:       snapshot.LocalProxy.StaticUDPListener, RuntimeReady: runtimeReady,
				HealthCapabilityReady: runtimeReady, CapacityReady: true,
				ManagementCollision: management, RecoveryPathCollision: recovery,
				ObservedAt: now.Unix(), ExpiresAt: now.Add(time.Minute).Unix(), ReasonCodes: reasons,
			}, resource, endpoint, observed)
			if factErr == nil {
				result = append(result, BoundFact[hostresources.LocalProxyFactV1]{Fact: fact, InboundID: snapshot.InboundDatabaseID})
			}
		}
	}
	sort.Slice(result, func(i, j int) bool {
		return result[i].Fact.ResourceID+"\x00"+result[i].Fact.EndpointID <
			result[j].Fact.ResourceID+"\x00"+result[j].Fact.EndpointID
	})
	return result
}

func exactLocalProxySurface(snapshot hostsurface.Snapshot, resourceID string, endpoint hostresources.PublicEndpoint, now time.Time) (*hostsurface.HostSurfaceFactV1, []string) {
	if snapshot.Truncated {
		return nil, []string{"LISTENER_INVENTORY_TRUNCATED"}
	}
	matches := make([]hostsurface.HostSurfaceFactV1, 0, 1)
	for _, fact := range snapshot.Facts {
		if fact.RegisteredResourceID == resourceID && fact.Network == hostsurface.NetworkTCP &&
			fact.Bind == endpoint.Key.BindAddress && fact.Port == endpoint.Key.Port {
			matches = append(matches, fact)
		}
	}
	if len(matches) == 0 {
		return nil, []string{"LISTENER_UNOBSERVED"}
	}
	if len(matches) != 1 {
		return nil, []string{"LISTENER_OBSERVATION_AMBIGUOUS"}
	}
	value := matches[0]
	if value.IsStale(now) {
		return &value, []string{"LISTENER_OBSERVATION_STALE"}
	}
	if value.Classification != hostsurface.ClassificationManagedExact || value.ListenerOwner == nil ||
		!value.ListenerOwner.Valid(now) {
		return &value, []string{"LISTENER_OWNER_UNPROVEN"}
	}
	return &value, nil
}

func localProxyExclusions(snapshot hostresources.ResourceSnapshot, resourceID string, endpoint hostresources.PublicEndpoint, protectedKinds []string) (hostresources.CapabilityValue, hostresources.CapabilityValue, string, string, []string) {
	type exclusionItem struct {
		ResourceID string
		EndpointID string
		Collision  bool
	}
	items := make([]exclusionItem, 0)
	reasons := []string(nil)
	if len(snapshot.Errors) != 0 {
		reasons = append(reasons, "MANAGEMENT_INVENTORY_UNAVAILABLE")
		return hostresources.CapabilityUnknown, hostresources.CapabilityUnknown,
			hostresources.Revision(struct {
				Schema string
				Bad    bool
			}{"solovey-ui/local-proxy-management-exclusion/v1", true}),
			hostresources.Revision(struct {
				Schema string
				Bad    bool
			}{"solovey-ui/local-proxy-recovery-exclusion/v1", true}), reasons
	}
	collision := false
	for _, resource := range snapshot.Resources {
		if resource.ID == resourceID || !slices.Contains(protectedKinds, resource.Kind) {
			continue
		}
		for _, candidate := range resource.Endpoints {
			same := candidate.Key.Network == endpoint.Key.Network && candidate.Key.AddressFamily == endpoint.Key.AddressFamily &&
				candidate.Key.BindAddress == endpoint.Key.BindAddress && candidate.Key.Port == endpoint.Key.Port
			items = append(items, exclusionItem{ResourceID: resource.ID, EndpointID: candidate.ID, Collision: same})
			collision = collision || same
		}
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].ResourceID+"\x00"+items[i].EndpointID < items[j].ResourceID+"\x00"+items[j].EndpointID
	})
	management := hostresources.CapabilityNo
	recovery := hostresources.CapabilityNo
	if collision {
		management, recovery = hostresources.CapabilityYes, hostresources.CapabilityYes
		reasons = append(reasons, "MANAGEMENT_LISTENER_COLLISION")
	}
	return management, recovery,
		hostresources.Revision(struct {
			Schema string
			Items  []exclusionItem
		}{"solovey-ui/local-proxy-management-exclusion/v1", items}),
		hostresources.Revision(struct {
			Schema string
			Items  []exclusionItem
		}{"solovey-ui/local-proxy-recovery-exclusion/v1", items}), reasons
}
