package tlschecks

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"maps"
)

// NaivePublicTrust adapts one self-signed SPKI pin to the public certificate
// trust source actually consumed by pinned Naive/Cronet. It never exports a
// silently ignored pin, guesses a trust source, or changes durable TLS state.
func NaivePublicTrust(client map[string]any, readPublicLeaf func() *x509.Certificate) (map[string]any, error) {
	value, present := client["certificate_public_key_sha256"]
	if !present || value == nil {
		return client, nil
	}
	var pins []string
	switch list := value.(type) {
	case []string:
		pins = list
	case []any:
		for _, item := range list {
			pin, ok := item.(string)
			if !ok {
				return nil, errors.New("invalid Naive certificate pin")
			}
			pins = append(pins, pin)
		}
	default:
		return nil, errors.New("invalid Naive certificate pin")
	}
	if len(pins) == 0 {
		return client, nil
	}
	if readPublicLeaf == nil || len(pins) != 1 {
		return nil, errors.New("naive JSON requires a trusted certificate profile; this runtime cannot enforce the configured SPKI pins")
	}
	certificate := readPublicLeaf()
	if certificate == nil {
		return nil, errors.New("naive JSON cannot resolve the public certificate for its pin")
	}
	pin := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
	if certificate.CheckSignature(certificate.SignatureAlgorithm, certificate.RawTBSCertificate, certificate.Signature) != nil || base64.StdEncoding.EncodeToString(pin[:]) != pins[0] {
		return nil, errors.New("naive JSON public certificate does not match its configured self-signed pin")
	}
	publicPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw}))
	result := maps.Clone(client)
	delete(result, "certificate_public_key_sha256")
	result["certificate"] = []string{publicPEM}
	return result, nil
}
