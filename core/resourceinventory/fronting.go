package resourceinventory

import (
	"sort"
	"time"

	"github.com/AviaryDevs/solovey-host/componenthost/deploymentidentity"
	hostresources "github.com/AviaryDevs/solovey-host/componenthost/resources"
	coreinboundcontrol "github.com/AviaryDevs/solovey-host/coreruntime/inboundcontrol"
)

// ProjectFronting derives ordered facts from bounded, already acquired observations.
func ProjectFronting(snapshots []coreinboundcontrol.InboundFallbackSnapshotV1, owner deploymentidentity.ExpectedApplicationOwnerV1, now time.Time) []BoundFact[hostresources.FrontingBackendFactV1] {
	result := make([]BoundFact[hostresources.FrontingBackendFactV1], 0, len(snapshots))
	for _, snapshot := range snapshots {
		resource := ProjectInbound(snapshot, owner, now)
		if resource.Kind != "inbound" || resource.Owner != "core" || !resource.Capabilities.Known {
			continue
		}
		for _, endpoint := range resource.Endpoints {
			if endpoint.Key.Network != hostresources.NetworkTCP || endpoint.Intent != hostresources.EndpointIntentLocal {
				continue
			}
			healthReady := snapshot.Effective.RuntimeAvailable && snapshot.Effective.Present && snapshot.Effective.ConfigurationProven &&
				snapshot.Effective.Revision != "" && len(snapshot.Effective.ReasonCodes) == 0
			reasons := []string(nil)
			if !healthReady {
				reasons = []string{"core_backend_health_unavailable"}
			}
			fact, factErr := hostresources.NewFrontingBackendFactV1(hostresources.FrontingBackendFactV1{
				ProviderID: "core", ContributorID: "core", ProviderRevision: "core-fronting-backend-v1",
				HealthRevision: hostresources.Revision(struct {
					Schema, EffectiveRevision, ConfigurationRevision string
					RuntimeAvailable, Present, ConfigurationProven   bool
				}{"solovey-ui/core-fronting-health/v1", snapshot.Effective.Revision, snapshot.ConfigurationRevision,
					snapshot.Effective.RuntimeAvailable, snapshot.Effective.Present, snapshot.Effective.ConfigurationProven}),
				CapacityRevision: hostresources.Revision("solovey-ui/core-fronting-capacity-unbounded/v1"),
				Ownership:        hostresources.FrontingBackendProviderManaged, AcceptsProxyProtocol: endpoint.ProxyProtocol,
				CanReachManagement: hostresources.CapabilityNo, HealthReady: healthReady, CapacityReady: true,
				ObservedAt: now.Unix(), ExpiresAt: now.Add(time.Minute).Unix(), ReasonCodes: reasons,
			}, resource, endpoint)
			if factErr == nil {
				result = append(result, BoundFact[hostresources.FrontingBackendFactV1]{Fact: fact, InboundID: snapshot.InboundDatabaseID})
			}
		}
	}
	sort.Slice(result, func(i, j int) bool {
		left := result[i].Fact.ResourceID + "\x00" + result[i].Fact.EndpointID
		right := result[j].Fact.ResourceID + "\x00" + result[j].Fact.EndpointID
		return left < right
	})
	return result
}
