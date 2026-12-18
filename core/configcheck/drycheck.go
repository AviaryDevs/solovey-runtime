// Package configcheck validates a prepared candidate against the linked Core.
package configcheck

import (
	"context"

	"github.com/AviaryDevs/solovey-runtime/config/candidate"
	"github.com/AviaryDevs/solovey-runtime/config/compatibility"
	"github.com/AviaryDevs/solovey-runtime/config/diagnostics"
	"github.com/AviaryDevs/solovey-runtime/config/protocol"
	"github.com/AviaryDevs/solovey-runtime/config/rules"
	"github.com/AviaryDevs/solovey-runtime/config/tlschecks"
	corebox "github.com/AviaryDevs/solovey-runtime/core/box"
	corelogging "github.com/AviaryDevs/solovey-runtime/core/logging"
	"github.com/AviaryDevs/solovey-runtime/core/registry"
	"github.com/sagernet/sing-box/option"
)

type DryChecker struct {
	Policy candidate.Policy
}

func (c DryChecker) ValidateConfig(sbConfig []byte) error {
	ctx, opt, err := c.decodeConfig(sbConfig)
	if err != nil {
		return err
	}
	instance, err := corebox.NewBox(corebox.Options{Context: corelogging.WithDryValidation(ctx), Options: opt})
	if err != nil {
		return err
	}
	return instance.Close()
}

// ValidateConfigShape uses the same owner checks and pinned decoder without
// constructing transports or reading local rule-set/certificate files. Draft
// previews use it before the asset owner prepares the complete apply candidate.
func (c DryChecker) ValidateConfigShape(sbConfig []byte) error {
	_, _, err := c.decodeConfig(sbConfig)
	return err
}

func (c DryChecker) decodeConfig(sbConfig []byte) (context.Context, option.Options, error) {
	ctx := registry.Context(registry.WithSSMCacheRoot(context.Background(), c.Policy.SSMCacheRoot))
	var opt option.Options
	if err := diagnostics.FirstError(c.Policy.OwnerOptionsFindings(sbConfig)); err != nil {
		return ctx, opt, err
	}
	certificates, _ := c.Policy.ProjectCertificates(sbConfig, nil)
	if err := diagnostics.FirstError(certificates.Findings); err != nil {
		return ctx, opt, err
	}
	if err := diagnostics.FirstError(tlschecks.TLSConfigFindings(sbConfig, c.Policy.AdmitTLS)); err != nil {
		return ctx, opt, err
	}
	if err := diagnostics.FirstError((protocol.Validator{AdmitTLS: c.Policy.AdmitTLS}).ConfigFindings(sbConfig)); err != nil {
		return ctx, opt, err
	}
	if _, err := rules.ValidateRuleConditions(sbConfig); err != nil {
		return ctx, opt, err
	}
	if _, err := compatibility.ValidateDNSConfig(sbConfig); err != nil {
		return ctx, opt, err
	}
	if err := diagnostics.FirstError(c.Policy.Entities.CurrentDNSRuntimeFindings(sbConfig)); err != nil {
		return ctx, opt, err
	}
	if _, err := compatibility.ValidateHTTPConfig(sbConfig, c.Policy.ManagedRuleSet); err != nil {
		return ctx, opt, err
	}
	if err := diagnostics.FirstError(compatibility.TUNDNSFindings(sbConfig)); err != nil {
		return ctx, opt, err
	}
	if err := opt.UnmarshalJSONContext(ctx, sbConfig); err != nil {
		return ctx, opt, err
	}
	return ctx, opt, nil
}
