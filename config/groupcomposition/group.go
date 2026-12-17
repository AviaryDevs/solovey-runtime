// Package groupcomposition validates and renders native Core group references.
// Callers project their desired entity rows before selecting a provider.
package groupcomposition

import "encoding/json"

type Entity struct {
	Tag     string
	Type    string
	Options json.RawMessage
}

// Native Core failover is distinct from the Panel managed failover policy.
func IsGroup(kind string) bool { return kind == "bond" || kind == "core-failover" }

// IsResolvedGroup is for native configuration, where failover is the actual
// provider group rather than the managed outbound selector policy.
func IsResolvedGroup(kind string) bool { return kind == "failover" || IsGroup(kind) }

func RuntimeType(kind string) string {
	if kind == "core-failover" {
		return "failover"
	}
	return kind
}
