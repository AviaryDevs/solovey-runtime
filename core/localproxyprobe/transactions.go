// Package localproxyprobe runs challenge transactions through an already admitted Core listener.
package localproxyprobe

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	componenthealth "github.com/AviaryDevs/solovey-host/componenthost/health"
	hostresources "github.com/AviaryDevs/solovey-host/componenthost/resources"
	coreregistry "github.com/AviaryDevs/solovey-runtime/core/registry"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/auth"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	singhttp "github.com/sagernet/sing/protocol/http"
	"github.com/sagernet/sing/protocol/socks"
)

// TCPRequest binds the transaction to the effective listener and hydrated inbound configuration.
type TCPRequest struct {
	Bind              string
	Port              uint16
	Protocol          hostresources.LocalProxyProtocolV1
	HydratedInbound   []byte
	ChallengeRevision string
}

// RunTCP verifies the requested proxy transaction and, where configured,
// rejects both missing and invalid credentials. It returns only the sink
// revision. The caller owns exact listener and lease admission, a bounded
// context, and the post-transaction check before accepting any evidence.
func RunTCP(ctx context.Context, request TCPRequest) (string, error) {
	config, err := decodeTCPConfig(request.HydratedInbound)
	if err != nil {
		return "", errors.New("local_proxy_probe_configuration_unavailable")
	}
	server, err := localProxyServerAddress(request.Bind, request.Port)
	if err != nil {
		return "", errors.New("local_proxy_probe_listener_invalid")
	}
	dialer := localProxyNetworkDialer{server: server, tlsEnabled: config.tls != nil && config.tls.Enabled}
	if config.tls != nil {
		dialer.serverName = strings.TrimSpace(config.tls.ServerName)
	}
	authRequired := len(config.users) > 0
	positive := false
	missingDenied, invalidDenied := !authRequired, !authRequired
	sinkRevision := ""
	switch request.Protocol {
	case hostresources.LocalProxyProtocolSOCKS4:
		user, ok := socks4ProbeUser(config.users)
		if authRequired && !ok {
			return "", errors.New("local_proxy_probe_credentials_unavailable")
		}
		if authRequired {
			missingDenied, err = negativeSOCKSProbe(ctx, dialer, server, socks.Version4, "", "")
			if err != nil {
				return "", err
			}
			invalidDenied, err = negativeSOCKSProbe(ctx, dialer, server, socks.Version4, invalidProxyCredential(), "")
			if err != nil {
				return "", err
			}
		}
		positive, sinkRevision, err = positiveSOCKSProbe(ctx, dialer, server, socks.Version4, user.Username, "", request.ChallengeRevision)
	case hostresources.LocalProxyProtocolSOCKS5:
		user := firstProxyUser(config.users)
		if authRequired {
			missingDenied, err = negativeSOCKSProbe(ctx, dialer, server, socks.Version5, "", "")
			if err == nil {
				invalidDenied, err = negativeSOCKSProbe(ctx, dialer, server, socks.Version5, invalidProxyCredential(), invalidProxyCredential())
			}
			if err != nil {
				return "", err
			}
		}
		positive, sinkRevision, err = positiveSOCKSProbe(ctx, dialer, server, socks.Version5, user.Username, user.Password, request.ChallengeRevision)
	case hostresources.LocalProxyProtocolHTTPConnect:
		user := firstProxyUser(config.users)
		if authRequired {
			missingDenied, err = negativeHTTPConnectProbe(ctx, dialer, server, auth.User{})
			if err == nil {
				invalidDenied, err = negativeHTTPConnectProbe(ctx, dialer, server, auth.User{Username: invalidProxyCredential(), Password: invalidProxyCredential()})
			}
			if err != nil {
				return "", err
			}
		}
		positive, sinkRevision, err = positiveHTTPConnectProbe(ctx, dialer, server, user, request.ChallengeRevision)
	case hostresources.LocalProxyProtocolHTTPForward:
		user := firstProxyUser(config.users)
		if authRequired {
			missingDenied, err = negativeHTTPForwardProbe(ctx, dialer, server, auth.User{})
			if err == nil {
				invalidDenied, err = negativeHTTPForwardProbe(ctx, dialer, server, auth.User{Username: invalidProxyCredential(), Password: invalidProxyCredential()})
			}
			if err != nil {
				return "", err
			}
			select {
			case <-ctx.Done():
				return "", ctx.Err()
			case <-time.After(100 * time.Millisecond):
			}
		}
		positive, sinkRevision, err = positiveHTTPForwardProbe(ctx, dialer, server, user, request.ChallengeRevision)
		if err != nil {
			// A proxy may close a completed forward response at the body
			// boundary. Permit one bounded fresh transaction to distinguish
			// that transport race from a semantic failure.
			positive, sinkRevision, err = positiveHTTPForwardProbe(ctx, dialer, server, user, request.ChallengeRevision)
		}
	default:
		return "", errors.New("local_proxy_probe_protocol_unavailable")
	}
	if err != nil {
		return "", errors.New("local_proxy_probe_transaction_error")
	}
	if !positive {
		return "", errors.New("local_proxy_probe_positive_transaction_failed")
	}
	if authRequired && !missingDenied {
		return "", errors.New("local_proxy_probe_missing_authentication_denial_failed")
	}
	if authRequired && !invalidDenied {
		return "", errors.New("local_proxy_probe_invalid_authentication_denial_failed")
	}
	return sinkRevision, nil
}

type localProxyProbeConfigV1 struct {
	users []auth.User
	tls   *option.InboundTLSOptions
}

func decodeTCPConfig(content []byte) (localProxyProbeConfigV1, error) {
	parseContext := coreregistry.Context(context.Background())
	var parsed option.Inbound
	if err := parsed.UnmarshalJSONContext(parseContext, content); err != nil {
		return localProxyProbeConfigV1{}, err
	}
	switch typed := parsed.Options.(type) {
	case *option.SocksInboundOptions:
		return localProxyProbeConfigV1{users: append([]auth.User(nil), typed.Users...)}, nil
	case *option.HTTPMixedInboundOptions:
		return localProxyProbeConfigV1{users: append([]auth.User(nil), typed.Users...), tls: typed.TLS}, nil
	default:
		return localProxyProbeConfigV1{}, errors.New("local_proxy_probe_configuration_invalid")
	}
}

type localProxyNetworkDialer struct {
	server     M.Socksaddr
	tlsEnabled bool
	serverName string
}

func (d localProxyNetworkDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if destination.String() != d.server.String() || network != "tcp" {
		return nil, errors.New("local_proxy_probe_dial_target_rejected")
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, network, destination.String())
	if err != nil || !d.tlsEnabled {
		return conn, err
	}
	// TLS identity is not used as the authority boundary here: the provider
	// lease plus exact listener-owner fact bind this local socket. The probe
	// still proves the configured TLS transport completes before proxy bytes.
	tlsConn := tls.Client(conn, &tls.Config{ //nolint:gosec
		MinVersion: tls.VersionTLS12, ServerName: d.serverName, InsecureSkipVerify: true,
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return tlsConn, nil
}

func (localProxyNetworkDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, errors.New("local_proxy_probe_udp_dial_rejected")
}

func localProxyServerAddress(bind string, port uint16) (M.Socksaddr, error) {
	host := strings.TrimSpace(bind)
	if host == "" || host == "*" || host == "0.0.0.0" || host == "::" || port == 0 {
		return M.Socksaddr{}, errors.New("local_proxy_probe_listener_invalid")
	}
	address := M.ParseSocksaddrHostPort(host, port)
	if !address.IsValid() {
		return M.Socksaddr{}, errors.New("local_proxy_probe_listener_invalid")
	}
	return address, nil
}

func positiveSOCKSProbe(ctx context.Context, dialer N.Dialer, server M.Socksaddr, version socks.Version, username, password, challenge string) (bool, string, error) {
	listener, sink, err := newLocalProxyTCPSink(server, challenge)
	if err != nil {
		return false, "", err
	}
	defer listener.Close()
	client := socks.NewClient(dialer, server, version, username, password)
	conn, err := client.DialContext(ctx, "tcp", sink)
	if err != nil {
		return false, "", err
	}
	defer conn.Close()
	if err := roundTripChallenge(conn, challenge); err != nil {
		return false, "", err
	}
	return true, sinkRevision(sink, challenge), nil
}

func negativeSOCKSProbe(ctx context.Context, dialer N.Dialer, server M.Socksaddr, version socks.Version, username, password string) (bool, error) {
	listener, sink, err := newDenialSink(server)
	if err != nil {
		return false, err
	}
	defer listener.Close()
	client := socks.NewClient(dialer, server, version, username, password)
	conn, dialErr := client.DialContext(ctx, "tcp", sink)
	if conn != nil {
		_ = conn.Close()
	}
	reached := denialSinkReached(listener)
	return dialErr != nil && !reached, nil
}

func positiveHTTPConnectProbe(ctx context.Context, dialer N.Dialer, server M.Socksaddr, user auth.User, challenge string) (bool, string, error) {
	listener, sink, err := newLocalProxyTCPSink(server, challenge)
	if err != nil {
		return false, "", err
	}
	defer listener.Close()
	client := singhttp.NewClient(singhttp.Options{Dialer: dialer, Server: server, Username: user.Username, Password: user.Password})
	conn, err := client.DialContext(ctx, "tcp", sink)
	if err != nil {
		return false, "", err
	}
	defer conn.Close()
	if err := roundTripChallenge(conn, challenge); err != nil {
		return false, "", err
	}
	return true, sinkRevision(sink, challenge), nil
}

func negativeHTTPConnectProbe(ctx context.Context, dialer N.Dialer, server M.Socksaddr, user auth.User) (bool, error) {
	listener, sink, err := newDenialSink(server)
	if err != nil {
		return false, err
	}
	defer listener.Close()
	client := singhttp.NewClient(singhttp.Options{Dialer: dialer, Server: server, Username: user.Username, Password: user.Password})
	conn, dialErr := client.DialContext(ctx, "tcp", sink)
	if conn != nil {
		_ = conn.Close()
	}
	return dialErr != nil && !denialSinkReached(listener), nil
}

func positiveHTTPForwardProbe(ctx context.Context, dialer N.Dialer, server M.Socksaddr, user auth.User, challenge string) (bool, string, error) {
	listener, sink, err := newHTTPChallengeSink(server, challenge)
	if err != nil {
		return false, "", err
	}
	defer listener.Close()
	status, body, err := httpForwardRequest(ctx, dialer, server, sink, user, challenge)
	exactResponse := status == http.StatusOK && body == challenge
	if exactResponse {
		// The complete challenge body is authoritative even when Windows
		// reports a connection reset at the response boundary.
		err = nil
	}
	return exactResponse, sinkRevision(sink, challenge), err
}

func negativeHTTPForwardProbe(ctx context.Context, dialer N.Dialer, server M.Socksaddr, user auth.User) (bool, error) {
	listener, sink, err := newDenialSink(server)
	if err != nil {
		return false, err
	}
	defer listener.Close()
	status, _, requestErr := httpForwardRequest(ctx, dialer, server, sink, user, "denied")
	reached := denialSinkReached(listener)
	// The 407 response header is the authentication proof. Some proxy
	// implementations close the response body immediately, which may surface
	// as EOF after the already-valid header has been parsed.
	if status != http.StatusProxyAuthRequired && requestErr == nil {
		return false, errors.New("local_proxy_probe_http_forward_authentication_status_invalid")
	}
	if reached {
		return false, errors.New("local_proxy_probe_http_forward_denial_sink_reached")
	}
	return true, nil
}

func httpForwardRequest(ctx context.Context, dialer N.Dialer, server, sink M.Socksaddr, user auth.User, challenge string) (int, string, error) {
	conn, err := dialer.DialContext(ctx, "tcp", server)
	if err != nil {
		return 0, "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(componenthealth.MaxLocalProxyProbeDurationV1))
	requestURL := &url.URL{Scheme: "http", Host: sink.String(), Path: "/probe/" + challenge}
	request := &http.Request{Method: http.MethodGet, URL: requestURL, Host: sink.String(), Header: make(http.Header)}
	if user.Username != "" {
		credential := base64.StdEncoding.EncodeToString([]byte(user.Username + ":" + user.Password))
		request.Header.Set("Proxy-Authorization", "Basic "+credential)
	}
	if err := request.WriteProxy(conn); err != nil {
		return 0, "", err
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), request)
	if err != nil {
		return 0, "", err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, 1024))
	return response.StatusCode, string(body), err
}

func newLocalProxyTCPSink(server M.Socksaddr, challenge string) (*net.TCPListener, M.Socksaddr, error) {
	listener, sink, err := listenLocalProxySink(server)
	if err != nil {
		return nil, M.Socksaddr{}, err
	}
	go func() {
		_ = listener.SetDeadline(time.Now().Add(componenthealth.MaxLocalProxyProbeDurationV1))
		conn, acceptErr := listener.AcceptTCP()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(componenthealth.MaxLocalProxyProbeDurationV1))
		buffer := make([]byte, len(challenge))
		if _, readErr := io.ReadFull(conn, buffer); readErr == nil && string(buffer) == challenge {
			_, _ = conn.Write(buffer)
		}
	}()
	return listener, sink, nil
}

func newHTTPChallengeSink(server M.Socksaddr, challenge string) (*net.TCPListener, M.Socksaddr, error) {
	listener, sink, err := listenLocalProxySink(server)
	if err != nil {
		return nil, M.Socksaddr{}, err
	}
	go func() {
		_ = listener.SetDeadline(time.Now().Add(componenthealth.MaxLocalProxyProbeDurationV1))
		conn, acceptErr := listener.AcceptTCP()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(componenthealth.MaxLocalProxyProbeDurationV1))
		request, readErr := http.ReadRequest(bufio.NewReader(conn))
		if readErr != nil {
			return
		}
		_ = request.Body.Close()
		if request.URL.Path != "/probe/"+challenge {
			return
		}
		// Response.Write uses the field, not the Content-Length header, to
		// frame the body. The proxy must not need the sink's TCP EOF to
		// finish forwarding the challenge.
		response := &http.Response{
			StatusCode: http.StatusOK, Status: "200 OK", ProtoMajor: 1, ProtoMinor: 1,
			Header:        http.Header{"Content-Type": []string{"text/plain"}},
			ContentLength: int64(len(challenge)),
			Close:         true,
			Body:          io.NopCloser(strings.NewReader(challenge)),
		}
		_ = response.Write(conn)
	}()
	return listener, sink, nil
}

func newDenialSink(server M.Socksaddr) (*net.TCPListener, M.Socksaddr, error) {
	return listenLocalProxySink(server)
}

func listenLocalProxySink(server M.Socksaddr) (*net.TCPListener, M.Socksaddr, error) {
	network, host := "tcp4", "127.0.0.1"
	if server.Addr.Is6() {
		network, host = "tcp6", "::1"
	}
	listener, err := net.ListenTCP(network, &net.TCPAddr{IP: net.ParseIP(host), Port: 0})
	if err != nil {
		return nil, M.Socksaddr{}, errors.New("local_proxy_probe_sink_unavailable")
	}
	return listener, M.SocksaddrFromNet(listener.Addr()), nil
}

func denialSinkReached(listener *net.TCPListener) bool {
	if listener == nil {
		return true
	}
	_ = listener.SetDeadline(time.Now().Add(75 * time.Millisecond))
	conn, err := listener.AcceptTCP()
	if conn != nil {
		_ = conn.Close()
	}
	return err == nil
}

func roundTripChallenge(conn net.Conn, challenge string) error {
	_ = conn.SetDeadline(time.Now().Add(componenthealth.MaxLocalProxyProbeDurationV1))
	if _, err := conn.Write([]byte(challenge)); err != nil {
		return err
	}
	response := make([]byte, len(challenge))
	if _, err := io.ReadFull(conn, response); err != nil || !bytes.Equal(response, []byte(challenge)) {
		return errors.New("local_proxy_probe_wrong_responder")
	}
	return nil
}

func sinkRevision(sink M.Socksaddr, challenge string) string {
	return hostresources.Revision(struct{ Schema, Sink, Challenge string }{
		"solovey-ui/local-proxy-probe-sink/v1", sink.String(), challenge,
	})
}

func firstProxyUser(users []auth.User) auth.User {
	if len(users) == 0 {
		return auth.User{}
	}
	return users[0]
}

func socks4ProbeUser(users []auth.User) (auth.User, bool) {
	if len(users) == 0 {
		return auth.User{}, true
	}
	for _, user := range users {
		if user.Username != "" && user.Password == "" {
			return user, true
		}
	}
	return auth.User{}, false
}

func invalidProxyCredential() string {
	seed := make([]byte, 32)
	_, _ = rand.Read(seed)
	return "invalid-" + hostresources.Revision(seed)[:24]
}

var _ N.Dialer = localProxyNetworkDialer{}
