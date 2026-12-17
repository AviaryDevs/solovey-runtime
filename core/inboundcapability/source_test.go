package inboundcapability

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"testing"
)

func TestShapeRulesSourceMatchesReviewedDigest(t *testing.T) {
	data, err := os.ReadFile("capability.go")
	if err != nil {
		t.Fatal(err)
	}
	got := fmt.Sprintf("%x", sha256.Sum256(bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))))
	if got != ShapeRulesSHA256V1 {
		t.Fatalf("fallback shape source drift: got %s, reviewed %s", got, ShapeRulesSHA256V1)
	}
}
