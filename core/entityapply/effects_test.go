package entityapply

import (
	"errors"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

type recordingObjectApplier struct {
	calls []string
	fail  string
}

func (r *recordingObjectApplier) record(call string) error {
	r.calls = append(r.calls, call)
	if r.fail == call {
		return errors.New(call + " failed")
	}
	return nil
}

func (r *recordingObjectApplier) RemoveOutbounds(tags []string) error {
	return r.record("remove outbounds:" + strings.Join(tags, ","))
}

func (r *recordingObjectApplier) RemoveEndpoints(tags []string) error {
	return r.record("remove endpoints:" + strings.Join(tags, ","))
}

func (r *recordingObjectApplier) RemoveInbounds(tags []string) error {
	return r.record("remove inbounds:" + strings.Join(tags, ","))
}

func (r *recordingObjectApplier) RemoveServices(tags []string) error {
	return r.record("remove services:" + strings.Join(tags, ","))
}

func (r *recordingObjectApplier) RestartOutbounds(ids []uint) error {
	return r.record("restart outbounds:" + joinUint(ids))
}

func (r *recordingObjectApplier) RestartEndpoints(ids []uint) error {
	return r.record("restart endpoints:" + joinUint(ids))
}

func (r *recordingObjectApplier) RestartInbounds(ids []uint) error {
	return r.record("restart inbounds:" + joinUint(ids))
}

func (r *recordingObjectApplier) RestartServices(ids []uint) error {
	return r.record("restart services:" + joinUint(ids))
}

func TestExecuteObjectChangesRemovesBeforeRestarting(t *testing.T) {
	plan := Changes{
		Outbounds: ObjectChanges{ReloadIDs: []uint{11}, RemoveTags: []string{"old-out"}},
		Endpoints: ObjectChanges{ReloadIDs: []uint{22}, RemoveTags: []string{"old-endpoint"}},
		Inbounds:  ObjectChanges{ReloadIDs: []uint{33}, RemoveTags: []string{"old-in"}},
		Services:  ObjectChanges{ReloadIDs: []uint{55, 44}, RemoveTags: []string{"old-service"}},
	}

	recorder := &recordingObjectApplier{}
	if err := ExecuteObjectChanges(plan, recorder); err != nil {
		t.Fatalf("ExecuteObjectChanges returned error: %v", err)
	}

	want := []string{
		"remove outbounds:old-out",
		"remove endpoints:old-endpoint",
		"remove inbounds:old-in",
		"remove services:old-service",
		"restart outbounds:11",
		"restart endpoints:22",
		"restart inbounds:33",
		"restart services:55,44",
	}
	if !reflect.DeepEqual(recorder.calls, want) {
		t.Fatalf("calls mismatch:\n got: %#v\nwant: %#v", recorder.calls, want)
	}
}

func TestExecuteObjectChangesStopsOnRemovalError(t *testing.T) {
	plan := Changes{
		Outbounds: ObjectChanges{ReloadIDs: []uint{11}, RemoveTags: []string{"old-out"}},
		Endpoints: ObjectChanges{ReloadIDs: []uint{22}, RemoveTags: []string{"old-endpoint"}},
	}

	recorder := &recordingObjectApplier{fail: "remove endpoints:old-endpoint"}
	if err := ExecuteObjectChanges(plan, recorder); err == nil {
		t.Fatal("ExecuteObjectChanges returned nil, want removal error")
	}

	want := []string{
		"remove outbounds:old-out",
		"remove endpoints:old-endpoint",
	}
	if !reflect.DeepEqual(recorder.calls, want) {
		t.Fatalf("calls mismatch:\n got: %#v\nwant: %#v", recorder.calls, want)
	}
}

func TestExecuteObjectChangesStopsOnReloadError(t *testing.T) {
	plan := Changes{
		Outbounds: ObjectChanges{RemoveTags: []string{"old-out"}},
		Endpoints: ObjectChanges{ReloadIDs: []uint{22}},
		Inbounds:  ObjectChanges{ReloadIDs: []uint{33}},
	}
	recorder := &recordingObjectApplier{fail: "restart endpoints:22"}
	if err := ExecuteObjectChanges(plan, recorder); err == nil {
		t.Fatal("ExecuteObjectChanges returned nil after failed reload")
	}
	want := []string{"remove outbounds:old-out", "restart endpoints:22"}
	if !reflect.DeepEqual(recorder.calls, want) {
		t.Fatalf("calls mismatch:\n got: %#v\nwant: %#v", recorder.calls, want)
	}
}

func TestExecuteObjectChangesEmptyDoesNotUseApplier(t *testing.T) {
	if err := ExecuteObjectChanges(Changes{}, nil); err != nil {
		t.Fatalf("empty changes used an applier: %v", err)
	}
}

func joinUint(values []uint) string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		out = append(out, strconv.FormatUint(uint64(value), 10))
	}
	return strings.Join(out, ",")
}
