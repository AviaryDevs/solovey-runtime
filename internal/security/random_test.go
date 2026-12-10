package security

import (
	"regexp"
	"testing"
)

func TestSecureRandomAndUUIDContracts(t *testing.T) {
	value, err := SecureRandom(64)
	if err != nil {
		t.Fatalf("SecureRandom returned error: %v", err)
	}
	if len(value) != 64 || !regexp.MustCompile(`^[A-Za-z0-9]+$`).MatchString(value) {
		t.Fatalf("SecureRandom returned invalid value %q", value)
	}
	if _, err := SecureRandom(0); err == nil {
		t.Fatal("SecureRandom(0) unexpectedly succeeded")
	}

	uuid, err := RandomUUID()
	if err != nil {
		t.Fatalf("RandomUUID returned error: %v", err)
	}
	if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(uuid) {
		t.Fatalf("RandomUUID returned invalid UUID %q", uuid)
	}
}
