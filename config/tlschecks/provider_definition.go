package tlschecks

import (
	"bytes"
	"context"
	"encoding/json"

	"github.com/AviaryDevs/solovey-runtime/config/compatibility"
	"github.com/AviaryDevs/solovey-runtime/config/diagnostics"
	"github.com/AviaryDevs/solovey-runtime/core/registry"
	"github.com/sagernet/sing-box/option"
	sbjson "github.com/sagernet/sing/common/json"
)

const LegacyInlineMode = "legacy_inline"
const NativeProviderMode = "native"
const MaxProviderOptionsBytes = 1 << 20

// ProviderDefinition is private candidate/runtime material. Never
// serialize it into a public status, log, or API view.
type ProviderDefinition struct {
	Tag         string          `json:"tag"`
	Type        string          `json:"type"`
	RuntimeMode string          `json:"runtimeMode"`
	Options     json.RawMessage `json:"options"`
}

// ValidateProviderSchema checks the runtime mode and pinned option grammar.
// The caller must separately authorize the provider identity, type and sources.
func ValidateProviderSchema(provider ProviderDefinition, activation bool) error {
	reject := func(code, message string) error {
		return &diagnostics.Rejection{Finding: NewFinding("certificate_providers", code, diagnostics.Error, message)}
	}
	if provider.RuntimeMode != LegacyInlineMode && provider.RuntimeMode != NativeProviderMode {
		return reject("TLS_PROVIDER_MODE_INVALID", "Select the accepted legacy adapter or the current native provider mode.")
	}
	if activation && !registry.Resolve("certificateProviders", provider.Type).Available() {
		return reject("TLS_PROVIDER_UNAVAILABLE", "The provider is not available in this build and product composition.")
	}
	var options map[string]json.RawMessage
	if len(provider.Options) > MaxProviderOptionsBytes || json.Unmarshal(provider.Options, &options) != nil || options == nil {
		return reject("TLS_PROVIDER_OPTIONS_INVALID", "Provider options must be an object accepted by the pinned schema.")
	}
	if provider.Type == "acme" {
		var authority string
		_ = json.Unmarshal(options["provider"], &authority)
		if _, err := compatibility.ACMEAuthority(authority); err != nil {
			return reject("TLS_ACME_AUTHORITY_INVALID", "Select an accepted ACME authority.")
		}
	}
	if provider.RuntimeMode == LegacyInlineMode {
		if provider.Type != "acme" {
			return reject("TLS_PROVIDER_MODE_INVALID", "Only ACME has a legacy inline adapter.")
		}
		// Decode the accepted legacy grammar; do not translate to native HTTP semantics.
		raw, _ := json.Marshal(map[string]any{"enabled": true, "acme": json.RawMessage(provider.Options)})
		var tls option.InboundTLSOptions
		if sbjson.UnmarshalContext(registry.Context(context.Background()), raw, &tls) != nil {
			return reject("TLS_PROVIDER_OPTIONS_INVALID", "Legacy ACME options are rejected by the pinned schema.")
		}
	} else {
		options["type"], _ = json.Marshal(provider.Type)
		options["tag"], _ = json.Marshal(provider.Tag)
		raw, _ := json.Marshal(options)
		var pinned option.CertificateProvider
		if pinned.UnmarshalJSONContext(registry.Context(context.Background()), raw) != nil {
			return reject("TLS_PROVIDER_OPTIONS_INVALID", "Native provider options are rejected by the pinned schema.")
		}
	}
	return nil
}

// ProviderOptionsEqual compares the value and number spellings of decoded options.
func ProviderOptionsEqual(a, b []byte) bool {
	var left, right any
	d := json.NewDecoder(bytes.NewReader(a))
	d.UseNumber()
	if d.Decode(&left) != nil {
		return false
	}
	d = json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if d.Decode(&right) != nil {
		return false
	}
	x, _ := json.Marshal(left)
	y, _ := json.Marshal(right)
	return bytes.Equal(x, y)
}

// NewFinding creates a TLS diagnostic from a structural path and fixed text.
func NewFinding(path, code, severity, message string) diagnostics.Finding {
	outcome := diagnostics.AutomaticDiagnostic
	if severity == diagnostics.Error {
		outcome = diagnostics.ManualRequired
	}
	return diagnostics.Finding{Kind: "tls", Path: path, Code: code, Severity: severity, Message: message, MigrationOutcome: outcome, AutomaticAvailable: severity != diagnostics.Error, OperatorActionRequired: severity == diagnostics.Error}
}
