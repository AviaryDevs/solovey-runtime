package localproxyprobe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	componenthealth "github.com/AviaryDevs/solovey-host/componenthost/health"
	hostresources "github.com/AviaryDevs/solovey-host/componenthost/resources"
	"github.com/sagernet/sing-box/option"
	shadowsocks "github.com/sagernet/sing-shadowsocks2"
	M "github.com/sagernet/sing/common/metadata"
)

// UDPRequest binds the Shadowsocks request/response to the effective listener.
type UDPRequest struct {
	Bind              string
	Port              uint16
	AddressFamily     hostresources.AddressFamily
	HydratedInbound   []byte
	ChallengeRevision string
}

// RunShadowsocksUDP sends a challenge to an ephemeral loopback sink through
// the admitted Shadowsocks listener. The caller supplies hydrated credentials,
// a bounded context and checks the configuration and runtime again before
// recording the result.
func RunShadowsocksUDP(ctx context.Context, request UDPRequest) error {
	var options option.ShadowsocksInboundOptions
	if json.Unmarshal(request.HydratedInbound, &options) != nil || strings.TrimSpace(options.Method) == "" {
		return errors.New("plain_udp_probe_configuration_invalid")
	}
	password := options.Password
	if password == "" && len(options.Users) > 0 {
		password = options.Users[0].Password
	}
	if password == "" {
		return errors.New("plain_udp_probe_credentials_unavailable")
	}
	method, err := shadowsocks.CreateMethod(ctx, options.Method, shadowsocks.MethodOptions{Password: password})
	if err != nil {
		return errors.New("plain_udp_probe_method_unavailable")
	}
	network, loopback := "udp4", "127.0.0.1"
	if request.AddressFamily == hostresources.AddressFamilyIPv6 {
		network, loopback = "udp6", "::1"
	}
	echo, err := net.ListenUDP(network, &net.UDPAddr{IP: net.ParseIP(loopback), Port: 0})
	if err != nil {
		return errors.New("plain_udp_probe_fixture_unavailable")
	}
	defer echo.Close()
	echoDone := make(chan error, 1)
	go func() {
		buffer := make([]byte, 256)
		_ = echo.SetReadDeadline(time.Now().Add(componenthealth.MaxProtocolProbeDuration))
		n, peer, readErr := echo.ReadFromUDP(buffer)
		if readErr == nil {
			_, readErr = echo.WriteToUDP(buffer[:n], peer)
		}
		echoDone <- readErr
	}()
	serverHost := request.Bind
	if serverHost == "0.0.0.0" {
		serverHost = "127.0.0.1"
	}
	if serverHost == "::" {
		serverHost = "::1"
	}
	serverAddr, err := net.ResolveUDPAddr(network, net.JoinHostPort(serverHost, strconv.Itoa(int(request.Port))))
	if err != nil {
		return errors.New("plain_udp_probe_target_invalid")
	}
	outConn, err := net.DialUDP(network, nil, serverAddr)
	if err != nil {
		return errors.New("plain_udp_probe_target_unreachable")
	}
	packetConn := method.DialPacketConn(outConn)
	defer packetConn.Close()
	_ = packetConn.SetDeadline(time.Now().Add(componenthealth.MaxProtocolProbeDuration))
	payload := []byte(request.ChallengeRevision)
	destination := M.SocksaddrFromNet(echo.LocalAddr())
	if _, err = packetConn.WriteTo(payload, destination); err != nil {
		return errors.New("plain_udp_probe_request_failed")
	}
	response := make([]byte, 256)
	n, responder, err := packetConn.ReadFrom(response)
	if err != nil {
		return errors.New("plain_udp_probe_response_failed")
	}
	if !bytes.Equal(response[:n], payload) || M.SocksaddrFromNet(responder).Unwrap() != destination.Unwrap() {
		return errors.New("plain_udp_probe_wrong_responder")
	}
	select {
	case echoErr := <-echoDone:
		if echoErr != nil {
			return errors.New("plain_udp_probe_fixture_failed")
		}
	default:
	}
	return nil
}
