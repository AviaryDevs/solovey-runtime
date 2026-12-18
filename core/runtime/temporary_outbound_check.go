package runtime

import (
	"context"
	"encoding/json"
	"sync"
)

const temporaryOutboundWorkers = 8

// CheckTemporaryOutbounds starts an isolated Core for the caller's prepared
// outbounds and probes the selected tags. It does not consult Panel storage or
// mutate a product's active Core. The caller admits the target and candidates.
func CheckTemporaryOutbounds(ctx context.Context, outbounds []json.RawMessage, tags []string, target string) (result CheckOutboundResult) {
	defer func() {
		if recover() != nil {
			result = CheckOutboundResult{Error: CheckOutboundErrorFailed}
		}
	}()
	config, err := json.Marshal(map[string]any{
		"log":       map[string]any{"disabled": true},
		"outbounds": outbounds,
	})
	if err != nil {
		return CheckOutboundResult{Error: ClassifyOutboundCheckError(err)}
	}
	instance := NewCore()
	defer func() { _ = instance.Stop() }()
	if err := instance.Start(config); err != nil {
		return CheckOutboundResult{Error: ClassifyOutboundCheckError(err)}
	}
	return checkTemporaryOutboundTags(ctx, tags, target, instance.CheckOutbound)
}

func checkTemporaryOutboundTags(ctx context.Context, tags []string, target string, probe func(context.Context, string, string) CheckOutboundResult) CheckOutboundResult {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(tags) == 0 {
		return CheckOutboundResult{Error: CheckOutboundErrorInvalidRequest}
	}
	if len(tags) == 1 {
		return probe(ctx, tags[0], target)
	}

	results := make([]CheckOutboundResult, len(tags))
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range min(temporaryOutboundWorkers, len(tags)) {
		wg.Go(func() {
			for index := range jobs {
				if err := ctx.Err(); err != nil {
					results[index] = CheckOutboundResult{Error: ClassifyOutboundCheckError(err)}
					continue
				}
				results[index] = probe(ctx, tags[index], target)
			}
		})
	}
	for index := range tags {
		jobs <- index
	}
	close(jobs)
	wg.Wait()

	var best CheckOutboundResult
	for _, result := range results {
		if result.OK && (!best.OK || result.Delay < best.Delay) {
			best = result
		}
	}
	if best.OK {
		return best
	}
	return CheckOutboundResult{Error: "outbound_group_failed"}
}
