package resourceinventory

import (
	"errors"
	"time"

	"github.com/AviaryDevs/solovey-host/componenthost/resources"
)

// ProposeFrontingLease resolves a fresh, exact backend and constructs a lease.
// The caller owns exclusion against other leases, replay, and atomic storage.
func ProposeFrontingLease(facts []BoundFact[resources.FrontingBackendFactV1], request resources.AcquireEndpointLeaseRequestV1, now time.Time) (uint, resources.EndpointLeaseV1, error) {
	if err := request.Validate(); err != nil {
		return 0, resources.EndpointLeaseV1{}, err
	}
	ref := request.ExactReference
	id := resolveInbound(facts, func(fact resources.FrontingBackendFactV1) error {
		return resources.ResolveExactFrontingBackendV1(ref, fact, now)
	})
	if id == 0 {
		return 0, resources.EndpointLeaseV1{}, errors.New("fronting_backend_reference_v1_stale")
	}
	lease, err := resources.FinalizeEndpointLeaseV1(resources.EndpointLeaseV1{
		LeaseID:             coreLeaseID("core-endpoint-", request.HolderID, ref.CanonicalReferenceRevision),
		AuthorityProviderID: ref.ProviderID, HolderID: request.HolderID, ExactReference: ref,
		State: resources.EndpointLeaseReserved, IssuedAt: now.Unix(), RenewedAt: now.Unix(),
		ExpiresAt: expiration(now, request.FreshnessSeconds), ReasonCodes: []string{},
	})
	return id, lease, err
}

// ProposeLocalProxyGuardLease does not persist or activate the proposed guard.
func ProposeLocalProxyGuardLease(facts []BoundFact[resources.LocalProxyFactV1], request resources.AcquireLocalProxyGuardLeaseRequestV1, now time.Time) (uint, resources.LocalProxyGuardLeaseV1, error) {
	if err := request.Validate(); err != nil {
		return 0, resources.LocalProxyGuardLeaseV1{}, err
	}
	ref := request.ExactReference
	id := resolveInbound(facts, func(fact resources.LocalProxyFactV1) error {
		return resources.ResolveExactLocalProxyV1(ref, fact, now)
	})
	if id == 0 {
		return 0, resources.LocalProxyGuardLeaseV1{}, errors.New("local_proxy_reference_v1_stale")
	}
	lease, err := resources.FinalizeLocalProxyGuardLeaseV1(resources.LocalProxyGuardLeaseV1{
		LeaseID:             coreLeaseID("core-local-proxy-", request.HolderID, ref.CanonicalReferenceRevision),
		AuthorityProviderID: ref.ProviderID, HolderID: request.HolderID, ExactReference: ref,
		State: resources.EndpointLeaseReserved, IssuedAt: now.Unix(), RenewedAt: now.Unix(),
		ExpiresAt: expiration(now, request.FreshnessSeconds), ReasonCodes: []string{},
	})
	return id, lease, err
}

// ProposeInterceptionLease uses only the supplied facts and exact reference.
func ProposeInterceptionLease(facts []BoundFact[resources.InterceptionInboundFactV1], request resources.AcquireInterceptionLeaseRequestV1, now time.Time) (uint, resources.InterceptionLeaseV1, error) {
	if err := request.Validate(); err != nil {
		return 0, resources.InterceptionLeaseV1{}, err
	}
	ref := request.ExactReference
	id := resolveInbound(facts, func(fact resources.InterceptionInboundFactV1) error {
		return resources.ResolveExactInterceptionV1(ref, fact, now)
	})
	if id == 0 {
		return 0, resources.InterceptionLeaseV1{}, errors.New("interception_reference_v1_stale")
	}
	lease, err := resources.FinalizeInterceptionLeaseV1(resources.InterceptionLeaseV1{
		LeaseID:             coreLeaseID("core-interception-", request.HolderID, ref.CanonicalReferenceRevision),
		AuthorityProviderID: ref.ProviderID, HolderID: request.HolderID, ExactReference: ref,
		State: resources.EndpointLeaseReserved, IssuedAt: now.Unix(), RenewedAt: now.Unix(),
		ExpiresAt: expiration(now, request.FreshnessSeconds),
	})
	return id, lease, err
}

func resolveInbound[T any](facts []BoundFact[T], exact func(T) error) uint {
	for _, value := range facts {
		if exact(value.Fact) == nil {
			return value.InboundID
		}
	}
	return 0
}

func coreLeaseID(prefix, holder, reference string) string {
	return prefix + resources.Revision(struct{ Holder, Reference string }{holder, reference})[:32]
}

func expiration(now time.Time, seconds uint32) int64 {
	return now.Add(time.Duration(seconds) * time.Second).Unix()
}

// AdvanceFrontingLease builds the next value for a caller-validated mutation.
// It verifies the old revision but does not replace a storage-level CAS.
func AdvanceFrontingLease(current resources.EndpointLeaseV1, cas resources.EndpointLeaseCASV1, mutation resources.EndpointLeaseMutation, now time.Time) (resources.EndpointLeaseV1, error) {
	next := current
	switch mutation {
	case resources.EndpointLeaseFence:
		next.State = resources.EndpointLeaseMutationPending
	case resources.EndpointLeaseActivate:
		next.State = resources.EndpointLeaseActive
	case resources.EndpointLeaseRelease:
		next.State, next.ReleasedAt = resources.EndpointLeaseReleased, now.Unix()
	default:
		return resources.EndpointLeaseV1{}, errors.New("endpoint_lease_transition_illegal")
	}
	next, err := resources.FinalizeEndpointLeaseV1(next)
	if err != nil || resources.ValidateEndpointLeaseTransitionV1(current, next, cas, mutation, now) != nil {
		return resources.EndpointLeaseV1{}, resources.ErrEndpointLeaseConflictV1
	}
	return next, nil
}

// AdvanceLocalProxyGuardLease proposes a transition after request validation.
func AdvanceLocalProxyGuardLease(current resources.LocalProxyGuardLeaseV1, expected string, mutation resources.EndpointLeaseMutation, freshness uint32, now time.Time) (resources.LocalProxyGuardLeaseV1, error) {
	next := current
	next.State, next.RenewedAt, next.ExpiresAt, next.ReleasedAt = leaseMutation(mutation, freshness, now, current.RenewedAt, current.ExpiresAt, current.ReleasedAt)
	next, err := resources.FinalizeLocalProxyGuardLeaseV1(next)
	if err != nil || resources.ValidateLocalProxyGuardLeaseTransitionV1(current, next, expected, mutation, now) != nil {
		return resources.LocalProxyGuardLeaseV1{}, resources.ErrLocalProxyGuardLeaseConflictV1
	}
	return next, nil
}

// AdvanceInterceptionLease proposes a transition after request validation.
func AdvanceInterceptionLease(current resources.InterceptionLeaseV1, expected string, mutation resources.EndpointLeaseMutation, freshness uint32, now time.Time) (resources.InterceptionLeaseV1, error) {
	next := current
	next.State, next.RenewedAt, next.ExpiresAt, next.ReleasedAt = leaseMutation(mutation, freshness, now, current.RenewedAt, current.ExpiresAt, current.ReleasedAt)
	next, err := resources.FinalizeInterceptionLeaseV1(next)
	if err != nil || resources.ValidateInterceptionLeaseTransitionV1(current, next, expected, mutation, now) != nil {
		return resources.InterceptionLeaseV1{}, resources.ErrInterceptionLeaseConflictV1
	}
	return next, nil
}

func leaseMutation(mutation resources.EndpointLeaseMutation, freshness uint32, now time.Time, renewed, expires, released int64) (resources.EndpointLeaseState, int64, int64, int64) {
	switch mutation {
	case resources.EndpointLeaseFence:
		return resources.EndpointLeaseMutationPending, renewed, expires, released
	case resources.EndpointLeaseActivate:
		return resources.EndpointLeaseActive, renewed, expires, released
	case resources.EndpointLeaseRenew:
		return resources.EndpointLeaseActive, now.Unix(), expiration(now, freshness), released
	case resources.EndpointLeaseRelease:
		return resources.EndpointLeaseReleased, renewed, expires, now.Unix()
	default:
		return "", renewed, expires, released
	}
}
