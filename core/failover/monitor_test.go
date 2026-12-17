package failover

import (
	"context"
	"testing"
	"time"
)

func newTestMonitor(now func() time.Time, probe func(string) bool, active *string, switches *[]string) (*Monitor, Ports) {
	return NewMonitor(now), Ports{
		Probe:  func(_ context.Context, tag, _ string) bool { return probe(tag) },
		Active: func(string) (string, bool) { return *active, true },
		Select: func(_, target string) error { *switches = append(*switches, target); *active = target; return nil },
	}
}

func TestMonitorFailoverThenHysteresisFailback(t *testing.T) {
	currentTime := time.Unix(1000, 0)
	active := "a"
	var switches []string
	health := map[string]bool{"a": true, "b": true}
	job, ports := newTestMonitor(func() time.Time { return currentTime }, func(tag string) bool { return health[tag] }, &active, &switches)
	group := Group{Tag: "g", Members: []string{"a", "b"}, ProbeTarget: "https://example.com", Interval: 30 * time.Second, Hysteresis: 2, Enabled: true}
	tick := func() {
		job.Tick(t.Context(), group, "", ports)
		currentTime = currentTime.Add(group.Interval)
	}
	tick()
	health["a"] = false
	tick()
	health["a"] = true
	tick()
	tick()
	if len(switches) != 2 || switches[0] != "b" || switches[1] != "a" {
		t.Fatalf("switches = %v, want [b a]", switches)
	}
}

func TestMonitorAllDownUsesDirect(t *testing.T) {
	now := time.Unix(1000, 0)
	active := "a"
	var switches []string
	job, ports := newTestMonitor(func() time.Time { return now }, func(string) bool { return false }, &active, &switches)
	group := Group{Tag: "g", Members: []string{"a", "b"}, ProbeTarget: "https://example.com", Interval: 30 * time.Second, Hysteresis: 2, Enabled: true}
	job.Tick(t.Context(), group, "direct", ports)
	if len(switches) != 1 || switches[0] != "direct" {
		t.Fatalf("switches = %v, want [direct]", switches)
	}
}

func TestMonitorAllDownUsesConfiguredFinal(t *testing.T) {
	now := time.Unix(1000, 0)
	active := "a"
	var switches []string
	job, ports := newTestMonitor(func() time.Time { return now }, func(string) bool { return false }, &active, &switches)
	group := Group{
		Tag:         "g",
		Members:     []string{"a", "b"},
		FinalTag:    "backup-final",
		ProbeTarget: "https://example.com",
		Interval:    30 * time.Second,
		Hysteresis:  2,
		Enabled:     true,
	}
	job.Tick(t.Context(), group, "direct", ports)
	if len(switches) != 1 || switches[0] != "backup-final" {
		t.Fatalf("switches = %v, want [backup-final]", switches)
	}
}

func TestMonitorDisabledGroupIsSkipped(t *testing.T) {
	now := time.Unix(1000, 0)
	active := "a"
	var switches []string
	job, ports := newTestMonitor(func() time.Time { return now }, func(string) bool { return false }, &active, &switches)
	group := Group{Tag: "g", Members: []string{"a"}, ProbeTarget: "https://example.com", Interval: 30 * time.Second, Hysteresis: 2}
	job.Tick(t.Context(), group, "direct", ports)
	if len(switches) != 0 {
		t.Fatalf("disabled group switched: %v", switches)
	}
}

func TestMonitorAllDownEdgeOnlyOnce(t *testing.T) {
	job := new(groupState)
	if !job.recordAllDownEdge(true) {
		t.Fatal("first all-down transition should alert")
	}
	if job.recordAllDownEdge(true) {
		t.Fatal("steady all-down state should not alert again")
	}
	if job.recordAllDownEdge(false) {
		t.Fatal("recovery transition should not alert")
	}
	if !job.recordAllDownEdge(true) {
		t.Fatal("second down edge after recovery should alert")
	}
}

func TestMonitorExplicitAllDownPolicies(t *testing.T) {
	for _, tc := range []struct{ policy, final, want string }{
		{"hold_current", "", "b"},
		{"block", FailoverRejectOutboundTag, FailoverRejectOutboundTag},
		{"direct", "direct", "direct"},
		{"", "b", "b"},
	} {
		t.Run(tc.policy+tc.final, func(t *testing.T) {
			active := "b"
			var switches []string
			job, ports := newTestMonitor(func() time.Time { return time.Unix(1000, 0) }, func(string) bool { return false }, &active, &switches)
			group := Group{Tag: "group", Members: []string{"a", "b"}, FinalTag: tc.final, AllDownPolicy: tc.policy, Interval: time.Minute, Hysteresis: 2, Enabled: true}
			job.Tick(t.Context(), group, "direct", ports)
			if active != tc.want {
				t.Fatalf("all-down %q selected %q, want %q", tc.policy, active, tc.want)
			}
		})
	}
}
