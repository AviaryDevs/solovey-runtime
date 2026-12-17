package planner

import (
	networkintent "github.com/AviaryDevs/solovey-host/network/intent"
	contract "github.com/AviaryDevs/solovey-host/network/planning"
	"github.com/AviaryDevs/solovey-platform/capability"
)

// ProtectionPort binds the shared Network Planner to the Host protection contract.
type ProtectionPort struct{}

// The concrete owner handles stay private. Neither a serialized view nor a
// feature-defined implementation can reconstruct an accepted owner receipt.
type protectionPlan struct{ value ProtectionPlan }

func (p protectionPlan) Revision() string                { return p.value.Revision() }
func (p protectionPlan) Intent() contract.Intent         { return p.value.Intent() }
func (p protectionPlan) Resources() []contract.Ownership { return p.value.Resources() }
func (p protectionPlan) Enforcement() networkintent.ProtectionEnforcementIntent {
	return p.value.Enforcement()
}

type acceptedPlan struct{ value Accepted }

func (p acceptedPlan) PlanRevision() string    { return p.value.PlanRevision() }
func (p acceptedPlan) CandidateDigest() string { return p.value.CandidateDigest() }

func ownerFacts(value contract.Facts) Facts {
	return Facts{HostRef: value.HostRef, Revision: value.Revision, CapabilityRevision: value.CapabilityRevision,
		Capability:        capability.Fact{Availability: capability.Availability(value.Capability.Availability), Backend: value.Capability.Backend, Reason: value.Capability.Reason},
		InventoryComplete: value.InventoryComplete, Resources: value.Resources, Allocations: value.Allocations, Continuity: value.Continuity}
}

func (ProtectionPort) CompileProtection(intent networkintent.ProtectionEnforcementIntent, facts contract.Facts) (contract.ProtectionPlan, error) {
	value, err := CompileProtection(intent, ownerFacts(facts))
	if err != nil {
		return nil, err
	}
	return protectionPlan{value: value}, nil
}

func (ProtectionPort) Accept(value contract.ProtectionPlan, facts contract.Facts, digest string) (contract.Accepted, error) {
	owned, ok := value.(protectionPlan)
	if !ok {
		return nil, &contract.Conflict{Reason: contract.InvalidIntent, ResourceRef: contract.ProtectionResourceRef}
	}
	accepted, err := Accept(owned.value.Plan, ownerFacts(facts), digest)
	if err != nil {
		return nil, err
	}
	return acceptedPlan{value: accepted}, nil
}

func (ProtectionPort) CheckAccepted(value contract.Accepted, facts contract.Facts, digest string) error {
	owned, ok := value.(acceptedPlan)
	if !ok {
		return &contract.Conflict{Reason: contract.CandidateChanged, ResourceRef: contract.ProtectionResourceRef}
	}
	return CheckAccepted(owned.value, ownerFacts(facts), digest)
}

func (ProtectionPort) CompareResource(expected contract.Ownership, revision string, available bool, actual []contract.Allocation) []contract.Drift {
	return CompareResource(expected, revision, available, actual)
}

func (ProtectionPort) CheckRollback(intent contract.RollbackIntent) error {
	return CheckRollback(intent)
}
