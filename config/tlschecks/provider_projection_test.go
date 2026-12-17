package tlschecks

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/AviaryDevs/solovey-runtime/config/diagnostics"
)

func TestCertificateProjectionRequiresAdmissionAndKeepsBeforeImage(t *testing.T) {
	const candidate = `{"inbounds":[{"tls":{"enabled":true,"certificate_provider":"local-acme"}}]}`
	definitions := []ProviderDefinition{{Tag: "local-acme", Type: "acme", RuntimeMode: LegacyInlineMode, Options: json.RawMessage(`{"provider":"letsencrypt"}`)}}
	t.Run("no authority", func(t *testing.T) {
		got, err := ProjectCertificateProviders([]byte(candidate), definitions, nil)
		if err == nil || string(got.Candidate) != candidate {
			t.Fatalf("missing authority did not preserve source: %v", err)
		}
	})
	t.Run("activation denied", func(t *testing.T) {
		var called bool
		got, err := ProjectCertificateProviders([]byte(candidate), definitions, func(d ProviderDefinition, active bool) error {
			called = active && d.Tag == "local-acme"
			return errors.New("without admission")
		})
		var rejection *diagnostics.Rejection
		if !called || !errors.As(err, &rejection) || rejection.Finding.Code != "TLS_PROVIDER_UNAVAILABLE" || string(got.Candidate) != candidate {
			t.Fatalf("denied activation did not preserve source: %v", err)
		}
	})
	t.Run("legacy adapter", func(t *testing.T) {
		var calls []bool
		got, err := ProjectCertificateProviders([]byte(candidate), definitions, func(d ProviderDefinition, active bool) error {
			calls = append(calls, active)
			return nil
		})
		if err != nil || !slices.Equal(calls, []bool{true}) || len(got.Findings) != 1 || got.Findings[0].Code != "TLS_ACME_COMPATIBILITY_PRESERVED" ||
			!strings.Contains(string(got.Candidate), `"acme":{"provider":"letsencrypt"}`) || strings.Contains(string(got.Candidate), "certificate_provider") {
			t.Fatalf("legacy projection changed compatibility behavior: %v, %v", got.Findings, err)
		}
	})
}

func TestNaiveKeepsCallerAndProviderFindings(t *testing.T) {
	source := json.RawMessage(`{"enabled":true,"insecure":true}`)
	findings := NaiveOutboundTLSFindings("outbounds[1].tls", source, func(path string, _, _, _ json.RawMessage) []diagnostics.Finding {
		return []diagnostics.Finding{NewFinding(path, "AUTHORITY_FIXTURE", diagnostics.Error, "Denied by caller.")}
	})
	if len(findings) != 2 || findings[0].Code != "AUTHORITY_FIXTURE" || findings[1].Code != "NAIVE_TLS_OPTION_UNSUPPORTED" || findings[1].Path != "outbounds[1].tls.insecure" {
		t.Fatalf("lost caller or provider findings: %+v", findings)
	}
}
