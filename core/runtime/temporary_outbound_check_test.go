package runtime

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

func TestTemporaryOutboundProbeRunsSelectedRuntime(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer server.Close()
	outbounds := []json.RawMessage{json.RawMessage(`{"type":"direct","tag":"fixture"}`)}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if got := CheckTemporaryOutbounds(ctx, outbounds, []string{"missing", "fixture"}, server.URL); !got.OK {
		t.Fatalf("temporary Core did not run the admitted Direct candidate: %+v", got)
	}
	if got := CheckTemporaryOutbounds(ctx, outbounds, []string{"missing"}, server.URL); got.Error != CheckOutboundErrorNotFound {
		t.Fatalf("single candidate changed its error class: %+v", got)
	}
	if got := CheckTemporaryOutbounds(ctx, outbounds, []string{"missing", "also-missing"}, server.URL); got.Error != "outbound_group_failed" {
		t.Fatalf("failed group changed its error class: %+v", got)
	}
}

func TestTemporaryOutboundProbeBoundsConcurrencyAndSelectsFastestSuccess(t *testing.T) {
	tags := make([]string, 2*temporaryOutboundWorkers+1)
	for i := range tags {
		tags[i] = strconv.Itoa(i + 1)
	}
	var active, peak, calls atomic.Int32
	result := checkTemporaryOutboundTags(t.Context(), tags, "fixture", func(_ context.Context, tag, _ string) CheckOutboundResult {
		current := active.Add(1)
		defer active.Add(-1)
		calls.Add(1)
		for highest := peak.Load(); current > highest && !peak.CompareAndSwap(highest, current); highest = peak.Load() {
		}
		delay, _ := strconv.Atoi(tag)
		if delay == 1 {
			return CheckOutboundResult{Error: CheckOutboundErrorNotFound}
		}
		return CheckOutboundResult{OK: true, Delay: uint16(delay)}
	})
	if !result.OK || result.Delay != 2 || int(calls.Load()) != len(tags) || peak.Load() > temporaryOutboundWorkers {
		t.Fatalf("bounded group probe changed: result=%+v calls=%d peak=%d", result, calls.Load(), peak.Load())
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	calls.Store(0)
	result = checkTemporaryOutboundTags(ctx, tags, "fixture", func(context.Context, string, string) CheckOutboundResult {
		calls.Add(1)
		return CheckOutboundResult{OK: true}
	})
	if result.Error != "outbound_group_failed" || calls.Load() != 0 {
		t.Fatalf("canceled group executed a probe: result=%+v calls=%d", result, calls.Load())
	}
}
