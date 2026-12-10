package runtime

import (
	"context"
	"sync"
	"sync/atomic"

	corebox "github.com/AviaryDevs/solovey-runtime/core/box"
	corelogging "github.com/AviaryDevs/solovey-runtime/core/logging"
	coreprovider "github.com/AviaryDevs/solovey-runtime/core/provider"
	"github.com/AviaryDevs/solovey-runtime/core/registry"
	"github.com/AviaryDevs/solovey-runtime/core/tracker"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"
)

type Core struct {
	lifecycle         sync.RWMutex
	outboundDials     sync.WaitGroup
	mutation          sync.RWMutex
	access            sync.RWMutex
	ctx               context.Context
	parentContext     context.Context
	isRunning         bool
	instance          *corebox.Box
	inboundManager    adapter.InboundManager
	outboundManager   adapter.OutboundManager
	serviceManager    adapter.ServiceManager
	endpointManager   adapter.EndpointManager
	router            adapter.Router
	factory           log.Factory
	ipObserver        tracker.IPObserver
	statsTracker      *tracker.StatsTracker
	connTracker       *tracker.ConnTracker
	managedDirect     *corebox.ManagedDirect
	managerGeneration uint64
	effectiveInbounds map[string]InboundRuntimeRecord
	tuicPacketStreams map[string]adapter.Outbound // set under the lifecycle or mutation lock
	endpointRevisions map[string]uint64
	probeHealth       recentProbeHealth
	privateAPI        *privateAPI
	prepareAPI        func(context.Context, *option.Options) (context.Context, *privateAPI, error)
	lifecycleState    string
	logSubscribers    atomic.Int32
	snapshotReaders   atomic.Int32
	probeSlots        chan struct{}
	selectionProvider func() coreprovider.Identity
	logSink           corelogging.Sink
	providerCatalog   *coreprovider.Catalog
}

func NewCore(observers ...tracker.IPObserver) *Core {
	options := CoreOptions{}
	if len(observers) > 0 {
		options.IPObserver = observers[0]
	}
	return NewCoreWithOptions(options)
}

// CoreOptions contains only host-supplied integrations. Runtime owns the
// lifecycle and never reaches into a consumer's logger or storage.
type CoreOptions struct {
	IPObserver      tracker.IPObserver
	LogSink         corelogging.Sink
	SSMCacheRoot    string
	ProviderCatalog *coreprovider.Catalog
}

func NewCoreWithOptions(options CoreOptions) *Core {
	ctx := context.Background()
	if options.SSMCacheRoot != "" {
		ctx = registry.WithSSMCacheRoot(ctx, options.SSMCacheRoot)
	}
	ctx = registry.Context(ctx)
	if options.LogSink != nil {
		ctx = corelogging.WithSink(ctx, options.LogSink)
	}
	core := &Core{
		ctx:               ctx,
		isRunning:         false,
		instance:          nil,
		lifecycleState:    "stopped",
		probeSlots:        make(chan struct{}, 4),
		effectiveInbounds: make(map[string]InboundRuntimeRecord),
		logSink:           options.LogSink,
		providerCatalog:   options.ProviderCatalog,
	}
	core.ipObserver = options.IPObserver
	core.ctx = service.ContextWith(core.ctx, core)
	return core
}
