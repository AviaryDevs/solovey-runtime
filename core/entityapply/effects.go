// Package entityapply executes the ordered local Core effects of a saved change.
package entityapply

// Changes describes removals and reloads of previously persisted entities.
// The consumer decides when the new persisted state is visible to its applier.
type Changes struct {
	Inbounds  ObjectChanges
	Outbounds ObjectChanges
	Endpoints ObjectChanges
	Services  ObjectChanges
}

// ObjectChanges identifies the old live tags and the desired rows to reload.
type ObjectChanges struct {
	RemoveTags []string
	ReloadIDs  []uint
}

// ObjectApplier resolves desired rows through the consumer's persistence adapter.
// It performs live effects without exposing the underlying store to Runtime.
type ObjectApplier interface {
	RemoveOutbounds(tags []string) error
	RemoveEndpoints(tags []string) error
	RemoveInbounds(tags []string) error
	RemoveServices(tags []string) error
	RestartOutbounds(ids []uint) error
	RestartEndpoints(ids []uint) error
	RestartInbounds(ids []uint) error
	RestartServices(ids []uint) error
}

// ExecuteObjectChanges removes old objects before reloading any desired row.
// It stops on the first error; rollback and recovery are owned by the caller.
func ExecuteObjectChanges(plan Changes, applier ObjectApplier) error {
	if err := executeObjectRemovals(plan, applier); err != nil {
		return err
	}
	if outboundIDs := plan.Outbounds.ReloadIDs; len(outboundIDs) > 0 {
		if err := applier.RestartOutbounds(outboundIDs); err != nil {
			return err
		}
	}
	if endpointIDs := plan.Endpoints.ReloadIDs; len(endpointIDs) > 0 {
		if err := applier.RestartEndpoints(endpointIDs); err != nil {
			return err
		}
	}
	if inboundIDs := plan.Inbounds.ReloadIDs; len(inboundIDs) > 0 {
		if err := applier.RestartInbounds(inboundIDs); err != nil {
			return err
		}
	}
	if serviceIDs := plan.Services.ReloadIDs; len(serviceIDs) > 0 {
		if err := applier.RestartServices(serviceIDs); err != nil {
			return err
		}
	}
	return nil
}

func executeObjectRemovals(plan Changes, applier ObjectApplier) error {
	if removedOutboundTags := plan.Outbounds.RemoveTags; len(removedOutboundTags) > 0 {
		if err := applier.RemoveOutbounds(removedOutboundTags); err != nil {
			return err
		}
	}
	if removedEndpointTags := plan.Endpoints.RemoveTags; len(removedEndpointTags) > 0 {
		if err := applier.RemoveEndpoints(removedEndpointTags); err != nil {
			return err
		}
	}
	if removedInboundTags := plan.Inbounds.RemoveTags; len(removedInboundTags) > 0 {
		if err := applier.RemoveInbounds(removedInboundTags); err != nil {
			return err
		}
	}
	if removedServiceTags := plan.Services.RemoveTags; len(removedServiceTags) > 0 {
		if err := applier.RemoveServices(removedServiceTags); err != nil {
			return err
		}
	}
	return nil
}
