package entityapply

import (
	"errors"
	"fmt"
)

// CommittedCore binds a local Core to the consumer's admitted lifecycle and
// persistence adapter. Start reconciles an intentionally available stopped Core.
// Observers are optional and do not own decisions or retry work.
type CommittedCore struct {
	IsRunning        func() bool
	Start            func() error
	Restart          func() error
	ApplyObjects     func(Changes) error
	OnFullRestart    func(reason string)
	OnPartialFailure func(error)
}

// ApplyCommitted applies a saved change or recovers it with one full restart.
// The caller holds its Core lifecycle ownership and must first commit the store
// and confirm local Core startup/apply is allowed (for example, no maintenance hold).
// This function does not start workers, acquire permissions or commit storage.
func ApplyCommitted(plan Plan, core CommittedCore) error {
	if core.IsRunning == nil || core.Start == nil || core.Restart == nil || core.ApplyObjects == nil {
		return errors.New("committed Core apply binding is incomplete")
	}
	if plan.RequiresCoreRestart() {
		if reason := plan.RestartReason(); reason != "" && core.OnFullRestart != nil {
			core.OnFullRestart(reason)
		}
		if core.IsRunning() {
			if restartErr := core.Restart(); restartErr != nil {
				return fmt.Errorf("restart sing-box after committed configuration change: %w", restartErr)
			}
		} else {
			if startErr := core.Start(); startErr != nil {
				return fmt.Errorf("start sing-box after committed configuration change: %w", startErr)
			}
		}
		return nil
	}
	if !core.IsRunning() {
		if startErr := core.Start(); startErr != nil {
			return fmt.Errorf("start sing-box after committed configuration change: %w", startErr)
		}
		return nil
	}
	if !plan.HasObjectChanges() {
		return nil
	}
	if err := core.ApplyObjects(plan.Changes()); err == nil {
		return nil
	} else {
		if core.OnPartialFailure != nil {
			core.OnPartialFailure(err)
		}
		if restartErr := core.Restart(); restartErr != nil {
			return errors.Join(fmt.Errorf("apply committed sing-box object changes: %w", err),
				fmt.Errorf("restart sing-box after failed partial reload: %w", restartErr))
		}
	}
	return nil
}
