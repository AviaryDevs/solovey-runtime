package uri

import (
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net/url"

	"github.com/AviaryDevs/solovey-runtime/config/compatibility"
	"github.com/AviaryDevs/solovey-runtime/subscriptions/uri/codec"
)

type LinkParam struct {
	Key   string
	Value string
}

const defaultTUICUDPRelayMode = "quic"

// mapString returns m[key] as a string, or "" when the key is absent or not a
// string. Inbound/addr maps come from operator-supplied or imported config and
// may be malformed; using these accessors keeps a bad value from panicking the
// subscription request goroutine.
func mapString(m map[string]interface{}, key string) string {
	s, _ := m[key].(string)
	return s
}

// asBool returns v as a bool, or false when v is nil or not a bool.
func asBool(v interface{}) bool {
	b, _ := v.(bool)
	return b
}

// RenderClientLinks converts a native inbound with selected credentials and
// delivery addresses. The caller owns address admission, credential lookup,
// authorization and public labels. The input maps are not modified.
func RenderClientLinks(kind string, userConfig map[string]map[string]any, inbound map[string]any, Addrs []map[string]any, sudokuKey string) ([]string, error) {
	if transport, ok := inbound["transport"].(map[string]any); ok && (transport["type"] == "ws" || transport["type"] == "httpupgrade") {
		inbound = maps.Clone(inbound)
		inbound["transport"] = compatibility.ClientTransportFromInbound(transport)
	}
	if err := validateProjection(kind, inbound, Addrs); err != nil {
		return nil, err
	}
	var err error
	var links []string
	switch kind {
	case "socks":
		links = socksLink(userConfig["socks"], Addrs)
	case "http":
		links = httpLink(userConfig["http"], Addrs)
	case "mixed":
		links = append(
			socksLink(userConfig["socks"], Addrs),
			httpLink(userConfig["http"], Addrs)...,
		)
	case "shadowsocks":
		links = shadowsocksLink(userConfig, inbound, Addrs)
	case "naive":
		links = naiveLink(userConfig["naive"], inbound, Addrs)
	case "hysteria":
		links = hysteriaLink(userConfig["hysteria"], inbound, Addrs)
	case "hysteria2":
		links = hysteria2Link(userConfig["hysteria2"], inbound, Addrs)
	case "tuic":
		links = tuicLink(userConfig["tuic"], inbound, Addrs)
	case "vless":
		links, err = generateEndpointLinks("vless", userConfig["vless"], inbound, Addrs)
	case "anytls":
		links, err = generateEndpointLinks("anytls", userConfig["anytls"], inbound, Addrs)
	case "trojan":
		links, err = generateEndpointLinks("trojan", userConfig["trojan"], inbound, Addrs)
	case "vmess":
		links, err = generateEndpointLinks("vmess", userConfig["vmess"], inbound, Addrs)
	case "mieru":
		credential := userConfig["mieru"]
		links, err = generateEndpointLinks("mieru", map[string]any{"username": credential["name"], "password": credential["password"]}, inbound, Addrs)
	case "sudoku":
		if sudokuKey == "" {
			return nil, errors.New("CLIENT_CREDENTIAL_DELIVERY_UNAVAILABLE")
		}
		links, err = generateEndpointLinks("sudoku", map[string]any{"key": sudokuKey}, inbound, Addrs)
	case "mtproxy":
		secret := mapString(userConfig["mtproxy"], "secret")
		if secret == "" {
			return nil, errors.New("CLIENT_CREDENTIAL_DELIVERY_UNAVAILABLE")
		}
		for _, addr := range Addrs {
			q := url.Values{"server": {mapString(addr, "server")}, "port": {fmt.Sprint(addr["server_port"])}, "secret": {secret}}
			links = append(links, "tg://proxy?"+q.Encode())
		}
	default:
		return nil, fmt.Errorf("unsupported subscription inbound type %q", kind)
	}
	if err != nil {
		return nil, err
	}
	return links, nil
}

// ValidateGeneratedLink verifies the emitted URI using its format's parser.
func ValidateGeneratedLink(link string) error {
	parsed, err := url.Parse(link)
	if err != nil {
		return errors.New("malformed generated subscription link")
	}
	switch parsed.Scheme {
	case "tg":
		if parsed.Host != "proxy" || parsed.Query().Get("secret") == "" {
			return errors.New("invalid MTProxy share link")
		}
		if _, err := codec.NormalizeHost(parsed.Query().Get("server")); err != nil {
			return err
		}
		_, err := parsePortValue(parsed.Query().Get("port"))
		return err
	case "socks5", "http", "https":
		_, _, err := parseStandardProxy(parsed, 0)
		return err
	default:
		_, _, err := Parse(link, 0)
		return err
	}
}

func toBase64(d []byte) string {
	return base64.StdEncoding.EncodeToString(d)
}
