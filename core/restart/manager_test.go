package restart

import (
	"testing"
	"time"
)

func TestManagerDedupesInFlightOperation(t *testing.T) {
	manager := NewManager(time.Hour, func() {})
	started := make(chan struct{})
	release := make(chan struct{})
	done := make(chan error, 1)

	go func() {
		done <- manager.Run(func() error {
			close(started)
			<-release
			return nil
		})
	}()

	<-started
	ran := false
	if err := manager.Run(func() error {
		ran = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if ran {
		t.Fatal("second operation ran while first operation was in flight")
	}

	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := manager.Run(func() error {
		ran = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !ran {
		t.Fatal("operation did not run after in-flight operation completed")
	}
}

func TestManagerCancelPendingDefaultRestart(t *testing.T) {
	called := make(chan struct{}, 1)
	manager := NewManager(50*time.Millisecond, func() {
		called <- struct{}{}
	})

	if err := manager.ScheduleRestart(0); err != nil {
		t.Fatal(err)
	}
	ran := false
	if err := manager.Run(func() error {
		ran = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if ran {
		t.Fatal("operation ran while delayed restart was pending")
	}

	manager.CancelPending()
	if err := manager.Run(func() error {
		ran = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !ran {
		t.Fatal("operation did not run after pending restart was canceled")
	}

	select {
	case <-called:
		t.Fatal("delayed restart signal ran after cancellation")
	case <-time.After(75 * time.Millisecond):
	}
}

func TestScheduledSignalCanSynchronouslyAcquireManager(t *testing.T) {
	completed := make(chan struct{})
	var manager *Manager
	manager = NewManager(time.Millisecond, func() {
		if err := manager.RunBlocking(func() error {
			close(completed)
			return nil
		}); err != nil {
			t.Error(err)
		}
	})
	if err := manager.ScheduleRestart(0); err != nil {
		t.Fatal(err)
	}
	select {
	case <-completed:
	case <-time.After(time.Second):
		t.Fatal("synchronous restart could not reacquire manager")
	}
}
