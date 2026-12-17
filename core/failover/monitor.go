package failover

import (
	"context"
	"slices"
	"sync"
	"time"
)

const probeConcurrency = 4

type groupState struct {
	lastProbe            time.Time
	lastAllDown, probing bool
	health               map[string]MemberHealth
}

// Monitor owns consecutive health, the per-group probe interval, and edge
// detection. It starts no background job; consumers schedule admitted ticks.
type Monitor struct {
	mu     sync.Mutex
	states map[string]*groupState
	now    func() time.Time
}

func NewMonitor(now func() time.Time) *Monitor {
	if now == nil {
		now = time.Now
	}
	return &Monitor{states: map[string]*groupState{}, now: now}
}

// Ports bind admitted probes and current runtime selector operations. Sample
// is an optional synchronous observation hook, called before any switch. It
// receives a copy so an observation sink cannot influence selection.
type Ports struct {
	Probe  func(context.Context, string, string) bool
	Active func(string) (string, bool)
	Select func(string, string) error
	Sample func(map[string]MemberHealth)
}

type Observation struct {
	Active      string
	Snapshot    map[string]MemberHealth
	Decision    Decision
	AllDownEdge bool
}

// Tick evaluates one due, enabled group. false means no probe or other side
// effect occurred. A refused switch retains the prior active member and does
// not consume an alert edge. An overlapping tick for the same group is inert.
func (m *Monitor) Tick(ctx context.Context, group Group, directTag string, ports Ports) (Observation, bool, error) {
	if m == nil || ctx == nil || ctx.Err() != nil || !group.Enabled || len(group.Members) == 0 ||
		ports.Probe == nil || ports.Active == nil || ports.Select == nil {
		return Observation{}, false, nil
	}
	m.mu.Lock()
	if m.states == nil {
		m.states = make(map[string]*groupState)
	}
	now := m.now
	if now == nil {
		now = time.Now
	}
	state := m.states[group.Tag]
	if state == nil {
		state = &groupState{health: map[string]MemberHealth{}}
		m.states[group.Tag] = state
	}
	due := !state.probing && (state.lastProbe.IsZero() || now().Sub(state.lastProbe) >= group.Interval)
	if due {
		state.probing = true
	}
	m.mu.Unlock()
	if !due {
		return Observation{}, false, nil
	}
	defer func() { m.mu.Lock(); state.probing = false; m.mu.Unlock() }()

	results := probeMembers(ctx, group, ports.Probe)
	for i, member := range group.Members {
		health := state.health[member]
		if results[i] {
			health.ConsecutiveUp++
			health.ConsecutiveDown = 0
		} else {
			health.ConsecutiveDown++
			health.ConsecutiveUp = 0
		}
		state.health[member] = health
	}
	m.mu.Lock()
	state.lastProbe = now()
	m.mu.Unlock()
	snapshot := copyHealth(state.health)
	if ports.Sample != nil {
		ports.Sample(copyHealth(snapshot))
	}
	current, _ := ports.Active(group.Tag)
	fallback := group.FinalTag
	if fallback == "" && group.AllDownPolicy == "" && !slices.Contains(group.Members, directTag) {
		fallback = directTag
	}
	decision := SelectMember(DecisionInput{Members: group.Members, Health: snapshot, Current: current, Hysteresis: group.Hysteresis,
		DirectFallback: fallback, AllDownPolicy: group.AllDownPolicy})
	result := Observation{Active: current, Snapshot: snapshot, Decision: decision}
	if decision.ShouldSwitch {
		if err := ports.Select(group.Tag, decision.Target); err != nil {
			return result, true, err
		}
		result.Active = decision.Target
	}
	result.AllDownEdge = state.recordAllDownEdge(decision.AllDown)
	return result, true, nil
}

func (s *groupState) recordAllDownEdge(allDown bool) bool {
	edge := allDown && !s.lastAllDown
	s.lastAllDown = allDown
	return edge
}

func copyHealth(in map[string]MemberHealth) map[string]MemberHealth {
	out := make(map[string]MemberHealth, len(in))
	for tag, health := range in {
		out[tag] = health
	}
	return out
}

func probeMembers(ctx context.Context, group Group, probe func(context.Context, string, string) bool) []bool {
	ctx, cancel := context.WithTimeout(ctx, group.Interval)
	defer cancel()
	results := make([]bool, len(group.Members))
	workers := min(probeConcurrency, len(results))
	var wait sync.WaitGroup
	for worker := range workers {
		wait.Go(func() {
			for i := worker; i < len(results); i += workers {
				results[i] = probe(ctx, group.Members[i], group.ProbeTarget)
			}
		})
	}
	wait.Wait()
	return results
}
