// Package nestedrules supplies immutable legacy inputs to owner tests and to
// consumer backup, migration and recovery tests. Do not import it in binaries.
package nestedrules

import "embed"

//go:embed testdata/nested_rules_v2026.3.3/*.json
var fixtures embed.FS

// Read returns an independent copy of a named historical JSON fixture.
func Read(filename string) ([]byte, error) {
	return fixtures.ReadFile("testdata/nested_rules_v2026.3.3/" + filename)
}
