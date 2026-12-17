package inboundshape

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	contract "github.com/AviaryDevs/solovey-host/coreruntime/inboundcontrol"
	"slices"
	"sort"
)

// exactStrings preserves an empty JSON array and does not mutate the snapshot input.
func exactStrings(values []string) []string {
	result := append([]string{}, values...)
	slices.Sort(result)
	return slices.Compact(result)
}

func digestBytes(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

func digestValue(value any) string {
	content, _ := json.Marshal(value)
	return digestBytes(content)
}

// NormalizeReasons returns the bounded, canonical observation reason set.
func NormalizeReasons(values []contract.ReasonCode) []contract.ReasonCode {
	seen := make(map[contract.ReasonCode]struct{}, len(values))
	result := make([]contract.ReasonCode, 0, min(len(values), 32))
	for _, value := range values {
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
		if len(result) == 32 {
			break
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i] < result[j] })
	return result
}
