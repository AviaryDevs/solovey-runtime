package candidate_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/AviaryDevs/solovey-runtime/config/baseconfig"
	"github.com/AviaryDevs/solovey-runtime/config/candidate"
	"github.com/AviaryDevs/solovey-runtime/config/entityprojection"
	"github.com/AviaryDevs/solovey-runtime/config/tagrefs"
	"github.com/AviaryDevs/solovey-runtime/config/tlschecks"
)

func TestCandidateChecksRulesAndEligibilityBeforeRendering(t *testing.T) {
	reader := func() (tagrefs.ProjectionRows, error) {
		return tagrefs.ProjectionRows{Outbounds: []tagrefs.Entity{{ID: 42, Tag: "saved", Type: "not-linked", Options: json.RawMessage(`{}`)}}}, nil
	}
	input := candidate.Input{
		Base: []byte(`{"route":{"rules":[{"type":"logical","mode":"and","action":"route","outbound":"saved","rules":[{"domain":"example.test","action":"route","outbound":"saved"}]}]}}`),
		ReadDesired: func() (tagrefs.ProjectionRows, error) {
			t.Fatal("read desired state before rejecting invalid rules")
			return tagrefs.ProjectionRows{}, nil
		},
		Outbounds: func([]tagrefs.Entity) ([]json.RawMessage, error) {
			t.Fatal("unavailable reference reached rendering")
			return nil, nil
		},
	}
	if result, err := candidate.Build(input, candidate.Policy{}); err == nil || result.Config != nil {
		t.Fatalf("invalid rules did not stop preparation: %v", err)
	}
	input.Base = []byte(`{"route":{"final":"saved","rules":[]}}`)
	input.ReadDesired = reader
	result, err := candidate.Build(input, candidate.Policy{})
	var rejected *entityprojection.Rejection
	if !errors.As(err, &rejected) || rejected.ReasonCode() != "CAPABILITY_REFERENCE_UNAVAILABLE" || len(result.Eligibility.References) != 1 || result.Config != nil {
		t.Fatalf("reference failure lost eligibility diagnostics: %+v, %v", result, err)
	}
	if result.Eligibility.References[0].Entity.ID != 42 {
		t.Fatal("reference diagnostic lost caller identity")
	}
}

func TestCandidateRestoresOriginalProjectionOnLaterRejection(t *testing.T) {
	base := []byte(`{"experimental":{"debug":{"oom_killer":null}},"route":{"rules":[]}}`)
	inbounds := []json.RawMessage{json.RawMessage(`{"type":"tun","tag":"tap"}`)}
	empty := []json.RawMessage{}
	original, err := baseconfig.MergeRuntimeConfig(base, baseconfig.RuntimeSections{Inbounds: inbounds, Outbounds: empty, Services: empty, Endpoints: empty})
	if err != nil {
		t.Fatal(err)
	}
	var calls []string
	render := func(name string, data []json.RawMessage) candidate.RenderSection {
		return func([]tagrefs.Entity) ([]json.RawMessage, error) {
			calls = append(calls, name)
			return data, nil
		}
	}
	result, err := candidate.Build(candidate.Input{
		Base: base, Upgrade: true,
		ReadDesired: func() (tagrefs.ProjectionRows, error) {
			calls = append(calls, "desired")
			return tagrefs.ProjectionRows{}, nil
		},
		Inbounds: render("inbounds", inbounds), Outbounds: render("outbounds", empty),
		Services: render("services", empty), Endpoints: render("endpoints", empty),
		ReadCertificateProviders: func() ([]tlschecks.ProviderDefinition, error) {
			calls = append(calls, "certificates")
			return nil, nil
		},
	}, candidate.Policy{})
	if err == nil || !strings.Contains(err.Error(), "tun_dns_mode_manual") || !bytes.Equal(result.Config, original) {
		t.Fatalf("late rejection did not return original merged bytes: %s, %v", result.Config, err)
	}
	if len(result.OptionsCompatibility) != 1 || len(result.DNSCompatibility) == 0 {
		t.Fatalf("lost stage findings: %+v", result)
	}
	if want := []string{"desired", "inbounds", "outbounds", "services", "endpoints", "certificates"}; !reflect.DeepEqual(calls, want) {
		t.Fatalf("candidate stage order: got %v, want %v", calls, want)
	}
}
