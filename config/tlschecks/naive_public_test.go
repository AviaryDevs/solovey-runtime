package tlschecks

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
)

func TestNaivePublicTrustUsesOnlyMatchedPublicCertificate(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
	pin := base64.StdEncoding.EncodeToString(digest[:])
	server := func() *x509.Certificate { return certificate }
	client := map[string]any{"enabled": true, "server_name": "fixture", "certificate_public_key_sha256": []string{pin}}
	before, _ := json.Marshal(client)
	projected, err := NaivePublicTrust(client, server)
	if err != nil {
		t.Fatal(err)
	}
	if _, present := projected["certificate_public_key_sha256"]; present {
		t.Fatal("ignored Naive pin remained in public JSON")
	}
	public := projected["certificate"].([]string)
	if len(public) != 1 || public[0] != string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})) || strings.Contains(public[0], "PRIVATE") {
		t.Fatal("public trust does not preserve the configured key")
	}
	after, _ := json.Marshal(client)
	if string(before) != string(after) {
		t.Fatal("projection changed durable trust")
	}
	for _, pins := range []any{[]string{"wrong"}, []string{pin, "other"}, true, []any{7}} {
		client["certificate_public_key_sha256"] = pins
		if _, err := NaivePublicTrust(client, server); err == nil {
			t.Fatal("unmatched/invalid pins silently ignored")
		}
	}
}
