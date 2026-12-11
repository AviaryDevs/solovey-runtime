package baseconfig

import (
	"encoding/json"
	"errors"
	"strconv"
	"testing"
)

func TestMergeRuntimeConfigSetsRuntimeSections(t *testing.T) {
	base := json.RawMessage(`{
  "log": { "level": "info" },
  "dns": { "servers": [], "rules": [] },
  "route": { "rules": [] },
  "experimental": {},
  "certificate": { "store": "mozilla" },
  "inbounds": [{ "tag": "stale-in" }],
  "outbounds": [{ "tag": "stale-out" }],
  "services": [{ "tag": "stale-service" }],
  "endpoints": [{ "tag": "stale-endpoint" }],
  "future_top_level": { "enabled": true }
}`)

	built, err := MergeRuntimeConfig(base, RuntimeSections{
		Inbounds:  []map[string]any{{"tag": "runtime-in"}},
		Outbounds: []map[string]any{{"tag": "runtime-out"}},
		Services:  []map[string]any{{"tag": "runtime-service"}},
		Endpoints: []map[string]any{{"tag": "runtime-endpoint"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	var config map[string]json.RawMessage
	if err := json.Unmarshal(built, &config); err != nil {
		t.Fatal(err)
	}
	for _, section := range []string{"certificate", "future_top_level", "dns", "route"} {
		if _, ok := config[section]; !ok {
			t.Fatalf("%s section was not preserved: %s", section, string(built))
		}
	}
	assertSectionTag(t, config, sectionInbounds, "runtime-in", true)
	assertSectionTag(t, config, sectionInbounds, "stale-in", false)
	assertSectionTag(t, config, sectionOutbounds, "runtime-out", true)
	assertSectionTag(t, config, sectionOutbounds, "stale-out", false)
	assertSectionTag(t, config, sectionServices, "runtime-service", true)
	assertSectionTag(t, config, sectionServices, "stale-service", false)
	assertSectionTag(t, config, sectionEndpoints, "runtime-endpoint", true)
	assertSectionTag(t, config, sectionEndpoints, "stale-endpoint", false)
}

func TestMergeRuntimeConfigRejectsInvalidBaseJSON(t *testing.T) {
	if _, err := MergeRuntimeConfig(json.RawMessage(`not json`), RuntimeSections{}); err == nil {
		t.Fatal("MergeRuntimeConfig must reject malformed base JSON")
	}
}

func assertSectionTag(t *testing.T, config map[string]json.RawMessage, section string, tag string, want bool) {
	t.Helper()
	var rows []map[string]any
	if err := json.Unmarshal(config[section], &rows); err != nil {
		t.Fatalf("unmarshal %s: %v", section, err)
	}
	for _, row := range rows {
		if row["tag"] == tag {
			if !want {
				t.Fatalf("%s unexpectedly contained %q: %s", section, tag, string(config[section]))
			}
			return
		}
	}
	if want {
		t.Fatalf("%s did not contain %q: %s", section, tag, string(config[section]))
	}
}

func TestMergeRuntimeConfigPreservesSerializedDocument(t *testing.T) {
	const base = `{"services":[{"tag":"old"}],"future":{"raw":"<&>","number":1e+05},"route":{"final":"main"}}`
	sections := RuntimeSections{
		Inbounds:  json.RawMessage(`[ { "type": "fixture", "tag": "in<&>" } ]`),
		Outbounds: []map[string]string{{"tag": "main", "type": "direct"}},
		Services:  []json.RawMessage{},
	}
	want := `{
  "endpoints": null,
  "future": {
    "raw": "\u003c\u0026\u003e",
    "number": 1e+05
  },
  "inbounds": [
    {
      "type": "fixture",
      "tag": "in\u003c\u0026\u003e"
    }
  ],
  "outbounds": [
    {
      "tag": "main",
      "type": "direct"
    }
  ],
  "route": {
    "final": "main"
  },
  "services": []
}`
	input := json.RawMessage(base)
	got, err := MergeRuntimeConfig(input, sections)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("serialized configuration changed:\n got: %s\nwant: %s", got, want)
	}
	if string(input) != base {
		t.Fatal("merge mutated the input document")
	}
}

type marshaledSection func() ([]byte, error)

func (m marshaledSection) MarshalJSON() ([]byte, error) { return m() }

func TestMergeRuntimeConfigKeepsFirstSectionError(t *testing.T) {
	want := errors.New("invalid outbound options")
	var visits []string
	section := func(name string, err error) marshaledSection {
		return func() ([]byte, error) {
			visits = append(visits, name)
			return []byte("[]"), err
		}
	}
	result, err := MergeRuntimeConfig(json.RawMessage(`{}`), RuntimeSections{
		Inbounds:  section("inbounds", nil),
		Outbounds: section("outbounds", want),
		Services:  section("services", errors.New("invalid service options")),
	})
	if result != nil || !errors.Is(err, want) || len(visits) != 2 || visits[0] != "inbounds" || visits[1] != "outbounds" {
		t.Fatalf("merge lost section error precedence: got %s, %v, visits %v", result, err, visits)
	}
}

func BenchmarkMergeRuntimeConfig(b *testing.B) {
	base := json.RawMessage(DefaultBaseConfig)
	outbounds := make([]map[string]string, 64)
	for i := range outbounds {
		outbounds[i] = map[string]string{"tag": "out-" + strconv.Itoa(i), "type": "direct"}
	}
	sections := RuntimeSections{Outbounds: outbounds}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := MergeRuntimeConfig(base, sections); err != nil {
			b.Fatal(err)
		}
	}
}
