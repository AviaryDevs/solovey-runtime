package logging

import (
	"context"

	"github.com/sagernet/sing-box/log"
)

// Sink is the narrow integration point for a host or Panel to receive Core
// log observations. Calls can originate from multiple Runtime instances.
// Implementations must not call back into the originating factory or Core.
type Sink interface {
	Log(level log.Level, tag, message string)
}

// SinkFunc adapts a function without forcing consumers to define a package.
type SinkFunc func(level log.Level, tag, message string)

func (f SinkFunc) Log(level log.Level, tag, message string) { f(level, tag, message) }

type sinkContextKey struct{}

func WithSink(ctx context.Context, sink Sink) context.Context {
	return context.WithValue(ctx, sinkContextKey{}, sink)
}

func sinkFromContext(ctx context.Context) Sink {
	if ctx == nil {
		return nil
	}
	sink, _ := ctx.Value(sinkContextKey{}).(Sink)
	return sink
}
