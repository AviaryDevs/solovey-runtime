// Package entityprojection resolves the serving view of desired network entities
// without retaining their options or changing the underlying desired state.
package entityprojection

import (
	"github.com/AviaryDevs/solovey-runtime/config/groupcomposition"
	"github.com/AviaryDevs/solovey-runtime/core/registry"
)

type Fact struct {
	registry.Fact
	RuntimeType                 string `json:"runtimeType"`
	ContextSupported            bool   `json:"contextSupported"`
	Available                   bool   `json:"available"`
	RequiredProvider            string `json:"requiredProvider,omitempty"`
	RuntimeEligible             *bool  `json:"runtimeEligible,omitempty"`
	PlatformDependencyAvailable *bool  `json:"platformDependencyAvailable,omitempty"`
}

// Identity describes a caller's desired-state vocabulary. Hidden aliases are
// accepted only in rendered Core options, not as standalone desired entities.
type Identity struct {
	RuntimeType string
	Hidden      bool
	Known       bool // Recognized by the caller even outside this category.
}

// Resolver uses the linked Core registry by default. A consumer may map its
// stored vocabulary and name its pinned provider without changing eligibility.
type Resolver struct {
	Identify             func(category, kind string) Identity
	RequiredProviderName func(buildTag string) string
}

func (r Resolver) identity(category, kind string) Identity {
	if r.Identify != nil {
		return r.Identify(category, kind)
	}
	if category == "inbounds" || category == "outbounds" {
		return Identity{RuntimeType: groupcomposition.RuntimeType(kind)}
	}
	return Identity{RuntimeType: kind}
}

func (r Resolver) Resolve(category, kind string) Fact {
	identity := r.identity(category, kind)
	runtimeFact := registry.Resolve(category, identity.RuntimeType)
	var environment Environment
	if runtimeFact.RuntimeDependency != "" {
		environment = ObserveEnvironment()
	}
	return r.resolve(kind, identity, runtimeFact, environment)
}

func (r Resolver) ResolveWithEnvironment(category, kind string, environment Environment) Fact {
	identity := r.identity(category, kind)
	return r.resolve(kind, identity, registry.Resolve(category, identity.RuntimeType), environment)
}

func (r Resolver) resolve(kind string, identity Identity, runtimeFact registry.Fact, environment Environment) Fact {
	contextSupported := runtimeFact.Known && !identity.Hidden
	if !contextSupported {
		runtimeFact.Known = runtimeFact.Known || identity.Known
		for _, fact := range registry.Facts() {
			if fact.Type == kind {
				runtimeFact.Known = true
				break
			}
		}
		if runtimeFact.Known {
			runtimeFact.Reason = "KNOWN_BUT_UNSUPPORTED_ENTITY_CONTEXT"
		}
	}
	runtimeFact.Type = kind
	eligible, dependencyAvailable, reason := environmentEligibility(runtimeFact.RuntimeDependency, environment)
	if contextSupported && runtimeFact.Available() && reason != "" {
		runtimeFact.Reason = reason
	}
	var requiredProvider string
	if r.RequiredProviderName != nil {
		requiredProvider = r.RequiredProviderName(runtimeFact.BuildTag)
	}
	return Fact{Fact: runtimeFact, RuntimeType: identity.RuntimeType, ContextSupported: contextSupported, RequiredProvider: requiredProvider,
		RuntimeEligible: &eligible, PlatformDependencyAvailable: &dependencyAvailable,
		Available: contextSupported && runtimeFact.Available() && eligible && dependencyAvailable}
}
