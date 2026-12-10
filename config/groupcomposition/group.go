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
