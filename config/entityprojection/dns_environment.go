package entityprojection

import (
	"github.com/AviaryDevs/solovey-runtime/config/compatibility"
	"github.com/AviaryDevs/solovey-runtime/config/diagnostics"
)

func (r Resolver) DNSRuntimeFindings(config []byte, environment Environment) []diagnostics.Finding {
	fact := func(category, kind string) compatibility.DNSCapability {
		outcome := r.ResolveWithEnvironment(category, kind, environment)
		return compatibility.DNSCapability{Available: outcome.Available, Reason: outcome.Reason}
	}
	return compatibility.DNSRuntimeFindings(config, compatibility.DNSRuntimeEnvironment{
		MDNS: fact("dns", "mdns"), ResolvedDNS: fact("dns", "resolved"),
		ResolvedService: fact("services", "resolved"), MulticastInterfaces: environment.MulticastNames(),
	})
}

func (r Resolver) CurrentDNSRuntimeFindings(config []byte) []diagnostics.Finding {
	if compatibility.HasSelectedDNSTransport(config) {
		return r.DNSRuntimeFindings(config, ObserveEnvironment())
	}
	return nil
}
