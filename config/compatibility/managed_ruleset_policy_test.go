package compatibility

import "testing"

func TestManagedRuleSetUsesOnlyComposerPaths(t *testing.T) {
	managed := ManagedRuleSet{Tag: "managed", StoredPath: "rulesets/preset.srs", RuntimePath: "/cache/rulesets/preset.srs"}
	for _, path := range []string{managed.StoredPath, managed.RuntimePath} {
		config := []byte(`{"route":{"rule_set":[{"type":"local","tag":"managed","format":"binary","path":"` + path + `"}]}}`)
		if findings := RuleSetFindings(config, false, managed); len(findings) != 0 {
			t.Fatalf("managed path %q: %+v", path, findings)
		}
	}
	conflict := []byte(`{"route":{"rule_set":[{"type":"local","tag":"managed","format":"binary","path":"/another/file.srs"}]}}`)
	findings := RuleSetFindings(conflict, false, managed)
	if len(findings) != 1 || findings[0].Code != "ruleset_managed_identity_conflict" {
		t.Fatalf("reserved tag did not reject conflicting path: %+v", findings)
	}
}
