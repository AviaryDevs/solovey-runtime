package uri

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"

	"github.com/AviaryDevs/solovey-host/subscriptions/canonical"
	"github.com/AviaryDevs/solovey-runtime/config/tlschecks"
	"github.com/AviaryDevs/solovey-runtime/subscriptions/uri/codec"
)

type Delivery struct {
	Type, Tag, Hostname, CredentialID string
	Inbound                           map[string]any
	Addresses                         json.RawMessage
	HasTLS                            bool
	TLS                               *tlschecks.ClientTLS
}

// GenerateForDelivery projects the supplied client credentials and addresses
// to validated URIs. It does not read credentials or authorize their delivery.
func GenerateForDelivery(clientConfig json.RawMessage, input Delivery) ([]string, error) {
	var tls map[string]interface{}
	if input.HasTLS {
		var err error
		tls, err = prepareTLS(input.TLS)
		if err != nil {
			return nil, err
		}
	}
	var userConfig map[string]map[string]interface{}
	if err := json.Unmarshal(clientConfig, &userConfig); err != nil {
		return nil, fmt.Errorf("decode subscription client config: %w", err)
	}
	publicRemark, err := canonical.ClientPublicRemark(clientConfig)
	if err != nil {
		return nil, err
	}
	Addrs, err := decodeAddresses(input.Addresses)
	if err != nil {
		return nil, err
	}
	if len(Addrs) == 0 {
		Addrs = append(Addrs, map[string]interface{}{
			"server":      input.Hostname,
			"server_port": input.Inbound["listen_port"],
			"remark":      input.Tag,
		})
		if input.HasTLS {
			Addrs[0]["tls"] = tls
		}
	} else {
		for index, addr := range Addrs {
			if addr == nil {
				continue // Reject in address order below, as for any missing server.
			}
			addrRemark, _ := addr["remark"].(string)
			Addrs[index]["remark"] = input.Tag + addrRemark
			if input.HasTLS {
				newTls := map[string]interface{}{}
				for k, v := range tls {
					newTls[k] = v
				}
				// Override tls
				if addrTls, ok := addr["tls"].(map[string]interface{}); ok {
					for k, v := range addrTls {
						newTls[k] = v
					}
				}
				Addrs[index]["tls"] = newTls
			}
		}
	}
	if err := validateLinkAddresses(Addrs); err != nil {
		return nil, err
	}
	if publicRemark != "" {
		original, _ := decodeAddresses(input.Addresses)
		for index, address := range Addrs {
			suffix := ""
			if index < len(original) {
				suffix, _ = original[index]["remark"].(string)
			}
			address["remark"] = publicRemark + suffix
			address["share_name"] = publicRemark + suffix // opt-in for previously unlabelled HTTP/SOCKS URIs
		}
	}
	var sudokuKey string
	if input.Type == "sudoku" {
		keys, _ := userConfig["sudoku"]["keys"].(map[string]any)
		sudokuKey, _ = keys[input.CredentialID].(string)
	}
	links, err := RenderClientLinks(input.Type, userConfig, input.Inbound, Addrs, sudokuKey)
	if err != nil {
		return nil, err
	}
	if len(links) == 0 {
		return nil, fmt.Errorf("subscription inbound %q produced no links", input.Tag)
	}
	links, err = UniqueLinkNames(links)
	if err != nil {
		return nil, err
	}
	for index, link := range links {
		if err := ValidateGeneratedLink(link); err != nil {
			return nil, fmt.Errorf("validate generated subscription link %d for inbound %q: %w", index+1, input.Tag, err)
		}
	}
	return links, nil
}

func validateLinkAddresses(addresses []map[string]interface{}) error {
	for index, address := range addresses {
		host, ok := address["server"].(string)
		if !ok || host == "" {
			return fmt.Errorf("subscription address %d has no server", index+1)
		}
		host, err := codec.NormalizeHost(host)
		if err != nil {
			return fmt.Errorf("subscription address %d has an invalid server", index+1)
		}
		port, ok := address["server_port"].(float64)
		if !ok || math.Trunc(port) != port || port < 1 || port > 65535 {
			return fmt.Errorf("subscription address %d has an invalid port", index+1)
		}
		address["server"] = host
	}
	return nil
}

// ValidateAddresses verifies explicitly persisted subscription address rows.
// An empty/null list is valid and means the caller will use its configured
// hostname and listen port fallback.
func ValidateAddresses(raw json.RawMessage) error {
	addresses, err := decodeAddresses(raw)
	if err != nil {
		return err
	}
	return validateLinkAddresses(addresses)
}

func decodeAddresses(raw json.RawMessage) ([]map[string]interface{}, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	var addresses []map[string]interface{}
	if err := json.Unmarshal(raw, &addresses); err != nil {
		return nil, fmt.Errorf("decode subscription inbound addresses: %w", err)
	}
	return addresses, nil
}

func prepareTLS(t *tlschecks.ClientTLS) (map[string]interface{}, error) {
	if t == nil {
		return nil, errors.New("subscription TLS configuration is unavailable")
	}
	var iTls, oTls map[string]interface{}
	if err := json.Unmarshal(t.Client, &oTls); err != nil {
		return nil, fmt.Errorf("decode subscription TLS client: %w", err)
	}
	if err := json.Unmarshal(t.Server, &iTls); err != nil {
		return nil, fmt.Errorf("decode subscription TLS server: %w", err)
	}
	if iTls == nil || oTls == nil {
		return nil, errors.New("subscription TLS configuration must contain objects")
	}
	for k, v := range iTls {
		switch k {
		case "enabled", "server_name", "alpn":
			oTls[k] = v
		case "reality":
			reality, okReality := v.(map[string]interface{})
			clientReality, okClient := oTls["reality"].(map[string]interface{})
			if !okReality || !okClient {
				continue
			}
			clientReality["enabled"] = reality["enabled"]
			if shortIDs, hasSIds := reality["short_id"].([]interface{}); hasSIds && len(shortIDs) > 0 {
				clientReality["short_id"] = tlschecks.RealityShortID(shortIDs)
			}
			oTls["reality"] = clientReality
		}
	}
	return oTls, nil
}
