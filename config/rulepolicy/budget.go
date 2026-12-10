// Package rulepolicy owns the shared budget for recursive Core rules.
package rulepolicy

const (
	MaxDepth = 64
	MaxNodes = 4096 // Per DNS/route tree, including roots.
)
