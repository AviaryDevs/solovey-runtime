// Package candidate prepares a complete Core configuration from desired state.
// It does not publish assets, commit storage, or install a runtime.
package candidate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/AviaryDevs/solovey-runtime/config/baseconfig"
	"github.com/AviaryDevs/solovey-runtime/config/compatibility"
	"github.com/AviaryDevs/solovey-runtime/config/diagnostics"
	"github.com/AviaryDevs/solovey-runtime/config/entityprojection"
	"github.com/AviaryDevs/solovey-runtime/config/protocol"
	"github.com/AviaryDevs/solovey-runtime/config/rules"
	"github.com/AviaryDevs/solovey-runtime/config/tagrefs"
	"github.com/AviaryDevs/solovey-runtime/config/tlschecks"
)

type Projection struct {
	Config                 []byte
	Eligibility            entityprojection.Report
	RuleCompatibility      []rules.RuleFinding
	DNSCompatibility       []diagnostics.Finding
	HTTPCompatibility      []diagnostics.Finding
	TLSCompatibility       []diagnostics.Finding
	TransportCompatibility []diagnostics.Finding
	OptionsCompatibility   []diagnostics.Finding
}

// RenderSection serializes selected rows to the pinned Core vocabulary. A
// caller supplies this adapter to resolve its credentials and owned options.
// A nil renderer is valid only for a section with no serving entities.
type RenderSection func([]tagrefs.Entity) ([]json.RawMessage, error)

type Input struct {
	Base                     []byte
	Upgrade                  bool
	ReadDesired              func() (tagrefs.ProjectionRows, error)
	Inbounds, Outbounds      RenderSection
	Services, Endpoints      RenderSection
	ReadCertificateProviders func() ([]tlschecks.ProviderDefinition, error)
	ObserveRuleUpgrade       func(rules.RuleFinding)
}

// Policy supplies composer-specific paths, identities and explicit admissions.
// Candidate generation does not authorize installation or platform effects.
type Policy struct {
	Entities                    entityprojection.Resolver
	ManagedRuleSet              compatibility.ManagedRuleSet
	SSMCacheRoot                string
	AdmitTLS                    tlschecks.OptionAdmission
	ValidateCertificateProvider tlschecks.ProviderValidator
}

func (p Policy) ProjectCertificates(config []byte, definitions []tlschecks.ProviderDefinition) (tlschecks.CertificateProjection, error) {
	validate := p.ValidateCertificateProvider
	if validate == nil {
		validate = func(tlschecks.ProviderDefinition, bool) error {
			return errors.New("TLS provider authorization is unavailable")
		}
	}
	return tlschecks.ProjectCertificateProviders(config, definitions, validate)
}

// Build runs transforms and diagnostics in install-candidate order. Eligibility
// precedes all rendering; providers are read only after the merged DNS checks.
// On compatibility rejection Config retains the original merged candidate at
// the same stages as the strict save path. A rejected candidate is not runnable.
func Build(input Input, policy Policy) (Projection, error) {
	data := input.Base
	var optionCompatibility []diagnostics.Finding
	var ruleCompatibility []rules.RuleFinding
	if input.Upgrade {
		base, err := compatibility.PrepareBaseOptionsUpgrade(data)
		optionCompatibility = base.Findings
		if err != nil {
			return Projection{OptionsCompatibility: optionCompatibility}, err
		}
		ruleUpgrade, err := rules.PrepareRuleUpgrade(base.Candidate)
		ruleCompatibility = ruleUpgrade.Findings
		if err != nil {
			return Projection{RuleCompatibility: ruleCompatibility, OptionsCompatibility: optionCompatibility}, err
		}
		data = ruleUpgrade.Candidate
		if input.ObserveRuleUpgrade != nil {
			for _, finding := range ruleCompatibility {
				input.ObserveRuleUpgrade(finding)
			}
		}
	} else if _, err := rules.ValidateRuleConditions(data); err != nil {
		return Projection{}, err
	}
	var desired tagrefs.ProjectionRows
	if input.ReadDesired != nil {
		var err error
		desired, err = input.ReadDesired()
		if err != nil {
			return Projection{}, err
		}
	}
	selected, err := policy.Entities.Select(desired)
	if err != nil {
		return Projection{}, err
	}
	eligibility, err := selected.ValidateReferences(data)
	if err != nil {
		return Projection{Eligibility: eligibility}, err
	}
	var sections baseconfig.RuntimeSections
	for _, section := range []struct {
		name   string
		rows   []tagrefs.Entity
		render RenderSection
		target *any
	}{
		{"inbounds", selected.Included.Inbounds, input.Inbounds, &sections.Inbounds},
		{"outbounds", selected.Included.Outbounds, input.Outbounds, &sections.Outbounds},
		{"services", selected.Included.Services, input.Services, &sections.Services},
		{"endpoints", selected.Included.Endpoints, input.Endpoints, &sections.Endpoints},
	} {
		if section.render == nil {
			if len(section.rows) != 0 {
				return Projection{}, fmt.Errorf("Core candidate renderer is required for %s", section.name)
			}
			*section.target = []json.RawMessage{}
			continue
		}
		rendered, err := section.render(section.rows)
		if err != nil {
			return Projection{}, err
		}
		*section.target = rendered
	}
	config, err := baseconfig.MergeRuntimeConfig(data, sections)
	projection := Projection{Config: config, Eligibility: eligibility, RuleCompatibility: ruleCompatibility, OptionsCompatibility: optionCompatibility}
	if err != nil {
		return projection, err
	}
	original := config
	var dnsAvailability []diagnostics.Finding
	config, dnsAvailability, err = compatibility.ProjectDNSCapabilities(config)
	projection.DNSCompatibility = append(projection.DNSCompatibility, dnsAvailability...)
	if err != nil {
		return projection, err
	}
	projection.Config = config
	if !bytes.Equal(input.Base, data) {
		original, err = baseconfig.MergeRuntimeConfig(input.Base, sections)
		if err != nil {
			return projection, err
		}
	}
	var definitions []tlschecks.ProviderDefinition
	if input.ReadCertificateProviders != nil {
		definitions, err = input.ReadCertificateProviders()
		if err != nil {
			return projection, err
		}
	}
	certificates, certificateErr := policy.ProjectCertificates(config, definitions)
	projection.TLSCompatibility = certificates.Findings
	if certificateErr != nil {
		projection.Config = original
		return projection, certificateErr
	}
	config = certificates.Candidate
	projection.Config = config
	projection.OptionsCompatibility = append(projection.OptionsCompatibility, policy.OwnerOptionsFindings(config)...)
	if err := diagnostics.FirstError(projection.OptionsCompatibility); err != nil {
		projection.Config = original
		return projection, err
	}
	if input.Upgrade {
		transports, transportErr := protocol.PrepareConfigUpgrade(config)
		projection.TransportCompatibility = transports.Findings
		if transportErr != nil {
			projection.Config = original
			return projection, transportErr
		}
		config = transports.Candidate
		projection.Config = config
	}
	projection.TransportCompatibility = append(projection.TransportCompatibility, (protocol.Validator{AdmitTLS: policy.AdmitTLS}).ConfigFindings(config)...)
	projection.TLSCompatibility = append(projection.TLSCompatibility, tlschecks.TLSConfigFindings(config, policy.AdmitTLS)...)
	if semanticErr := diagnostics.FirstError(append(append([]diagnostics.Finding{}, projection.TLSCompatibility...), projection.TransportCompatibility...)); semanticErr != nil {
		projection.Config = original
		return projection, semanticErr
	}
	if input.Upgrade {
		upgraded, upgradeErr := compatibility.PrepareHTTPUpgrade(config, policy.ManagedRuleSet)
		projection.HTTPCompatibility = upgraded.Findings
		projection.Config = upgraded.Candidate
		err = upgradeErr
	} else {
		projection.HTTPCompatibility, err = compatibility.ValidateHTTPConfig(config, policy.ManagedRuleSet)
	}
	if err != nil {
		projection.Config = original
		return projection, err
	}
	config = projection.Config
	if input.Upgrade {
		upgraded, upgradeErr := compatibility.PrepareDNSUpgrade(config)
		projection.DNSCompatibility = append(projection.DNSCompatibility, upgraded.Findings...)
		projection.Config = upgraded.Candidate
		err = upgradeErr
	} else {
		var findings []diagnostics.Finding
		findings, err = compatibility.ValidateDNSConfig(config)
		projection.DNSCompatibility = append(projection.DNSCompatibility, findings...)
	}
	projection.DNSCompatibility = append(projection.DNSCompatibility, compatibility.TUNDNSFindings(config)...)
	projection.DNSCompatibility = append(projection.DNSCompatibility, policy.Entities.CurrentDNSRuntimeFindings(projection.Config)...)
	if err == nil {
		err = diagnostics.FirstError(projection.DNSCompatibility)
	}
	if err != nil {
		projection.Config = original
	}
	return projection, err
}
