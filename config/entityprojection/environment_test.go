package entityprojection

import (
	"runtime"
	"testing"
)

func TestDNSObservationSeparatesBuildAndRuntime(t *testing.T) {
	var resolver Resolver
	for _, test := range []struct {
		name        string
		environment Environment
		mdns        bool
		resolved    bool
		dependency  bool
	}{
		{"unobserved", Environment{}, false, false, false},
		{"no multicast", Environment{InterfacesAvailable: true}, false, false, false},
		{"free bus", Environment{SystemBusAvailable: true, Resolve1Name: Resolve1NameUnclaimed}, false, true, true},
		{"own bus", Environment{SystemBusAvailable: true, Resolve1Name: Resolve1NameCurrentProcess}, false, true, true},
		{"occupied bus", Environment{SystemBusAvailable: true, Resolve1Name: Resolve1NameOtherProcess}, false, false, true},
		{"unknown owner", Environment{SystemBusAvailable: true}, false, false, true},
		{"multicast", Environment{InterfacesAvailable: true, Interfaces: []Interface{{Name: "fixture", Eligible: true}}}, true, false, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			mdns := resolver.ResolveWithEnvironment("dns", "mdns", test.environment)
			if !mdns.Known || !mdns.Registered || !mdns.Compiled || mdns.Available != test.mdns {
				t.Fatalf("mDNS build/runtime distinction: %+v", mdns)
			}
			for _, category := range []string{"dns", "services"} {
				resolved := resolver.ResolveWithEnvironment(category, "resolved", test.environment)
				if !resolved.Known || resolved.Available != (runtime.GOOS == "linux" && test.resolved) || *resolved.PlatformDependencyAvailable != test.dependency {
					t.Fatalf("resolved build/runtime distinction: %+v", resolved)
				}
			}
			if !resolver.ResolveWithEnvironment("dns", "local", test.environment).Available {
				t.Fatal("environment constrained unrelated DNS")
			}
		})
	}
}
