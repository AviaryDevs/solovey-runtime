package entityapply

import (
	"errors"
	"reflect"
	"testing"
)

type recordingCore struct {
	calls                 []string
	running               bool
	reloadErr, restartErr error
}

func (r *recordingCore) commit(plan Plan) error {
	return ApplyCommitted(plan, CommittedCore{
		IsRunning: func() bool { return r.running },
		Start:     func() error { r.calls = append(r.calls, "start"); return nil },
		Restart:   func() error { r.calls = append(r.calls, "restart"); return r.restartErr },
		ApplyObjects: func(changes Changes) error {
			if !reflect.DeepEqual(changes.Outbounds.ReloadIDs, []uint{11}) {
				return errors.New("committed change lost its outbound id")
			}
			r.calls = append(r.calls, "reload")
			return r.reloadErr
		},
		OnFullRestart:    func(reason string) { r.calls = append(r.calls, "reason:"+reason) },
		OnPartialFailure: func(err error) { r.calls = append(r.calls, "failed:"+err.Error()) },
	})
}

func TestApplyCommittedFallsBackToFullRestartAfterPartialReloadError(t *testing.T) {
	var plan Plan
	plan.MergeOutboundChange(&Change{ReloadIDs: []uint{11}})
	core := recordingCore{running: true, reloadErr: errors.New("reload failed")}
	if err := core.commit(plan); err != nil {
		t.Fatal(err)
	}
	if want := []string{"reload", "failed:reload failed", "restart"}; !reflect.DeepEqual(core.calls, want) {
		t.Fatalf("lifecycle calls = %v, want %v", core.calls, want)
	}
	core.calls = nil
	core.restartErr = errors.New("restart failed")
	if err := core.commit(plan); !errors.Is(err, core.reloadErr) || !errors.Is(err, core.restartErr) {
		t.Fatalf("both partial apply and recovery failures must be visible: %v", err)
	}
}

func TestApplyCommittedStartsStoppedCoreForObjectChange(t *testing.T) {
	var plan Plan
	plan.MergeOutboundChange(&Change{ReloadIDs: []uint{11}})
	var core recordingCore
	if err := core.commit(plan); err != nil {
		t.Fatal(err)
	}
	if want := []string{"start"}; !reflect.DeepEqual(core.calls, want) {
		t.Fatalf("lifecycle calls = %v, want %v", core.calls, want)
	}
}

func TestApplyCommittedUsesFullRestartForRestartPlan(t *testing.T) {
	var plan Plan
	plan.MergeOutboundChange(&Change{ReloadIDs: []uint{11}, QuiesceCore: true})
	plan.RequireCoreRestart("config changed")
	if !plan.RequiresCoreQuiescence() {
		t.Fatal("planner lost the caller's required pre-commit quiescence")
	}
	core := recordingCore{running: true}
	if err := core.commit(plan); err != nil {
		t.Fatal(err)
	}
	if want := []string{"reason:config changed", "restart"}; !reflect.DeepEqual(core.calls, want) {
		t.Fatalf("lifecycle calls = %v, want %v", core.calls, want)
	}
}

func TestApplyCommittedReturnsRestartFailure(t *testing.T) {
	var plan Plan
	plan.RequireCoreRestart("config changed")
	core := recordingCore{running: true, restartErr: errors.New("restart failed")}
	if err := core.commit(plan); !errors.Is(err, core.restartErr) {
		t.Fatalf("restart failure was not returned: %v", err)
	}
}
