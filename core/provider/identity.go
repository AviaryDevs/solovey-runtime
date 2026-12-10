// Package provider observes the embedded engine's source identity. It owns no
// selection setting, persistence, installation, artifact trust or runtime switch.
package provider

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"runtime/debug"
	"strings"
	"sync"
)

const (
	Schema       = "solovey.core-provider-identity/v1"
	EngineModule = "github.com/sagernet/sing-box"
	Verified     = "VERIFIED"
	Unknown      = "UNKNOWN"
)

// Source describes an immutable, checksum-bound source, not operational support.
// The provider release and the engine semantic version can differ.
type Source struct {
	ID                     string `json:"id"`
	Name                   string `json:"name"`
	ProviderVersion        string `json:"providerVersion"`
	RuntimeSemanticVersion string `json:"runtimeSemanticVersion"`
	Module                 string `json:"module"`
	ModuleSum              string `json:"moduleSum"`
	SourceRepository       string `json:"sourceRepository"`
	SourceRevision         string `json:"sourceRevision"`
	UpstreamRepository     string `json:"upstreamRepository"`
	UpstreamRevision       string `json:"upstreamRevision"`
}

type Identity struct {
	Schema string `json:"schema"`
	State  string `json:"state"`
	Source
	// A module checksum is never an artifact digest. Artifact/Trust must supply
	// independently observed, verified binary identity at the deployment layer.
	ArtifactDigest string   `json:"artifactDigest"`
	ArtifactState  string   `json:"artifactState"`
	ReasonCodes    []string `json:"reasonCodes"`
	Revision       string   `json:"revision"`
}

type pinFile struct {
	Schema          string   `json:"schema"`
	DefaultProvider string   `json:"defaultProvider"`
	Sources         []Source `json:"sources"`
	BuildFlavors    []struct {
		ID             string   `json:"id"`
		ProviderTag    string   `json:"providerTag"`
		BuildTags      []string `json:"buildTags"`
		SourceRevision string   `json:"sourceRevision"`
	} `json:"buildFlavors"`
}

// Catalog matches build metadata to immutable source records supplied by the
// composing application. It does not embed or approve any release policy.
type Catalog struct {
	pins    pinFile
	current func() Identity
}

// NewCatalog decodes the composing application's provider declarations. Only
// trusted build inputs should be passed here, never runtime or request data.
func NewCatalog(data []byte) (*Catalog, error) {
	var c Catalog
	if err := json.Unmarshal(data, &c.pins); err != nil {
		return nil, err
	}
	c.current = sync.OnceValue(c.observe)
	return &c, nil
}

func (c *Catalog) DefaultID() string { return c.pins.DefaultProvider }

// MatchesBuildPin excludes recognized sources not pinned by a build flavor.
func (c *Catalog) MatchesBuildPin(identity Identity) bool {
	if !c.SourceIdentityVerified(identity) {
		return false
	}
	for _, flavor := range c.pins.BuildFlavors {
		if flavor.ID == identity.ID && flavor.SourceRevision == identity.SourceRevision {
			return true
		}
	}
	return false
}

// RequiredProviderName projects the provider selector into capability
// explanations. Optional component tags in a build flavor do not change the
// provider a capability requires. This grants no install or runtime authority.
func (c *Catalog) RequiredProviderName(buildTags string) string {
	tags := "," + buildTags + ","
	for _, flavor := range c.pins.BuildFlavors {
		if flavor.ProviderTag == "" || !strings.Contains(tags, ","+flavor.ProviderTag+",") {
			continue
		}
		for _, source := range c.pins.Sources {
			if source.ID == flavor.ID {
				return source.Name
			}
		}
	}
	return ""
}

// Current requires a complete source pin and never infers a provider from a
// missing dependency, a version prefix, a filename or a user setting.
func (c *Catalog) Current() Identity {
	if c == nil || c.current == nil {
		return unresolved("ENGINE_SOURCE_UNVERIFIED")
	}
	identity := c.current()
	identity.ReasonCodes = append([]string(nil), identity.ReasonCodes...)
	return identity
}

// SourceIdentityVerified checks a complete source projection from this owner.
// It grants no artifact trust or installation authority.
func (c *Catalog) SourceIdentityVerified(identity Identity) bool {
	if c == nil || identity.Schema != Schema || identity.State != Verified || identity.Revision == "" {
		return false
	}
	for _, source := range c.pins.Sources {
		if identity.Source == source {
			revision := identity.Revision
			identity.Revision = ""
			return finish(identity).Revision == revision
		}
	}
	return false
}

func (c *Catalog) observe() Identity {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return unresolved("BUILD_INFO_UNAVAILABLE")
	}
	return c.Resolve(info)
}

func (c *Catalog) Resolve(info *debug.BuildInfo) Identity {
	engine, reason := engineDependency(info)
	if reason != "" {
		return unresolved(reason)
	}
	for _, source := range c.pins.Sources {
		if moduleSourceMatches(engine, source) {
			return finish(Identity{Schema: Schema, State: Verified, Source: source,
				ArtifactState: Unknown, ReasonCodes: []string{"ARTIFACT_DIGEST_NOT_OBSERVED"}})
		}
	}
	return unresolved("ENGINE_SOURCE_UNVERIFIED")
}

// ModuleSourceMatches compares observed module facts with a separately supplied
// immutable source declaration. It grants no source qualification, publisher
// trust or installation authority. Unlike Resolve, it does not require that a
// future signed source already appear in this process's compiled catalog.
func ModuleSourceMatches(info *debug.BuildInfo, source Source) bool {
	engine, reason := engineDependency(info)
	return reason == "" && moduleSourceMatches(engine, source)
}

// ResolveModule observes an exact linked module tuple in the compiled catalog.
// It has no original engine-requirement fact. Callers reading build metadata
// use Resolve; capability owners separately check their observed requirement.
// This projection grants no artifact trust or capability qualification.
func (c *Catalog) ResolveModule(module, version, sum string) Identity {
	for _, source := range c.pins.Sources {
		if module == source.Module && version == source.ProviderVersion && sum == source.ModuleSum {
			return finish(Identity{Schema: Schema, State: Verified, Source: source,
				ArtifactState: Unknown, ReasonCodes: []string{"ARTIFACT_DIGEST_NOT_OBSERVED"}})
		}
	}
	return unresolved("ENGINE_SOURCE_UNVERIFIED")
}

func engineDependency(info *debug.BuildInfo) (*debug.Module, string) {
	if info == nil {
		return nil, "BUILD_INFO_UNAVAILABLE"
	}
	var engine *debug.Module
	for _, module := range info.Deps {
		if module == nil || module.Path != EngineModule {
			continue
		}
		if engine != nil {
			return nil, "ENGINE_MODULE_AMBIGUOUS"
		}
		engine = module
	}
	if engine == nil {
		return nil, "ENGINE_MODULE_UNAVAILABLE"
	}
	if engine.Replace != nil && engine.Replace.Replace != nil {
		return nil, "ENGINE_REPLACEMENT_UNVERIFIED"
	}
	return engine, ""
}

func moduleSourceMatches(engine *debug.Module, source Source) bool {
	if engine == nil || source.Module == "" || source.ProviderVersion == "" || source.ModuleSum == "" ||
		source.RuntimeSemanticVersion == "" || engine.Version != "v"+source.RuntimeSemanticVersion {
		return false
	}
	if engine.Replace != nil {
		engine = engine.Replace
	}
	return engine.Replace == nil && engine.Path == source.Module && engine.Version == source.ProviderVersion && engine.Sum == source.ModuleSum
}

func unresolved(reason string) Identity {
	return finish(Identity{Schema: Schema, State: Unknown, ArtifactState: Unknown,
		ReasonCodes: []string{reason, "ARTIFACT_DIGEST_NOT_OBSERVED"}})
}

func finish(identity Identity) Identity {
	encoded, _ := json.Marshal(identity)
	digest := sha256.Sum256(encoded)
	identity.Revision = hex.EncodeToString(digest[:])
	return identity
}
