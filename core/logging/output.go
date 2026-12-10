package logging

import (
	"slices"
	"strings"
)

// IsSafeLogOutputPath reports whether a sing-box log.output value is safe to
// use as a file destination. Only stdout/stderr and relative paths with no
// parent traversal are allowed.
func IsSafeLogOutputPath(output string) bool {
	switch output {
	case "", "stdout", "stderr":
		return true
	}
	normalized := strings.ReplaceAll(output, "\\", "/")
	if strings.HasPrefix(normalized, "/") {
		return false
	}
	if len(normalized) >= 2 && normalized[1] == ':' && isASCIILetter(normalized[0]) {
		return false
	}
	return !slices.Contains(strings.Split(normalized, "/"), "..")
}

func isASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}
