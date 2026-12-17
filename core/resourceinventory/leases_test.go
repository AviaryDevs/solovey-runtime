package resourceinventory

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/AviaryDevs/solovey-host/componenthost/deploymentidentity"
	"github.com/AviaryDevs/solovey-host/componenthost/resources"
	"github.com/AviaryDevs/solovey-host/coreruntime/inboundcontrol"
)

func TestFrontingLeaseProposalBindsExactSnapshotAndFencesRevision(t *testing.T) {
	now := time.Unix(1_800_000_000, 0).UTC()
	snapshot := inventorySnapshot(17, "trojan", "tcp", inboundcontrol.CapabilitySupported)
	snapshot.Listener.Bind = "127.0.0.1"
	snapshot.Listener.Port = 2443
	snapshot.Effective = inboundcontrol.EffectiveInboundV1{
		RuntimeAvailable: true, Present: true, Type: snapshot.Type, Tag: snapshot.Tag,
		Revision: strings.Repeat("e", 64), ConfigurationProven: true,
	}
	facts := ProjectFronting([]inboundcontrol.InboundFallbackSnapshotV1{snapshot}, deploymentidentity.ExpectedApplicationOwnerV1{}, now)
	if len(facts) != 1 {
		t.Fatalf("expected exactly one backend, got %v", facts)
	}
	ref, err := resources.ReferenceFrontingBackendV1(facts[0].Fact, resources.ProxyModeOff, now)
	if err != nil {
		t.Fatal(err)
	}
	req := resources.AcquireEndpointLeaseRequestV1{RequestID: "acquire", HolderID: "fixture", Purpose: resources.EndpointLeasePurposeL4FrontingV1,
		ExactReference: ref, FreshnessSeconds: 120}
	id, lease, err := ProposeFrontingLease(facts, req, now)
	wantID := "core-endpoint-" + resources.Revision(struct{ Holder, Reference string }{req.HolderID, ref.CanonicalReferenceRevision})[:32]
	if err != nil || id != 17 || lease.LeaseID != wantID || lease.State != resources.EndpointLeaseReserved || lease.ExpiresAt != now.Unix()+120 {
		t.Fatalf("unexpected lease=%+v, id=%d, err=%v", lease, id, err)
	}
	if id, _, err := ProposeFrontingLease(facts, req, now.Add(2*time.Minute)); id != 0 || err == nil {
		t.Fatalf("expired observation proposed a lease: id=%d err=%v", id, err)
	}
	cas := resources.EndpointLeaseCASV1{RequestID: "fence", LeaseID: lease.LeaseID, ExpectedRevision: lease.LeaseRevision}
	if _, err := AdvanceFrontingLease(lease, cas, resources.EndpointLeaseActivate, now); !errors.Is(err, resources.ErrEndpointLeaseConflictV1) {
		t.Fatalf("activation without fence: %v", err)
	}
	fenced, err := AdvanceFrontingLease(lease, cas, resources.EndpointLeaseFence, now)
	if err != nil || fenced.State != resources.EndpointLeaseMutationPending || fenced.LeaseRevision == cas.ExpectedRevision {
		t.Fatalf("fence did not advance revision: %+v %v", fenced, err)
	}
	if _, err := AdvanceFrontingLease(fenced, cas, resources.EndpointLeaseActivate, now); !errors.Is(err, resources.ErrEndpointLeaseConflictV1) {
		t.Fatalf("stale CAS was accepted: %v", err)
	}
	cas.RequestID, cas.ExpectedRevision = "activate", fenced.LeaseRevision
	active, err := AdvanceFrontingLease(fenced, cas, resources.EndpointLeaseActivate, now)
	if err != nil || active.State != resources.EndpointLeaseActive || active.ExactReference != ref {
		t.Fatalf("activation changed the authority: %+v %v", active, err)
	}
}
