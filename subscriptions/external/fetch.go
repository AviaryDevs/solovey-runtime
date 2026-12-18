// Package external fetches and probes subscriptions over guarded HTTP transports.
package external

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	subparser "github.com/AviaryDevs/solovey-runtime/subscriptions/parser"
	shareduri "github.com/AviaryDevs/solovey-runtime/subscriptions/uri"
	uricodec "github.com/AviaryDevs/solovey-runtime/subscriptions/uri/codec"
)

const (
	maxExternalSubBytes  = 4 << 20
	maxExternalRedirects = 5
)

var errBlockedExternalAddress = errors.New("private url host is not allowed")

// Policy is supplied by the trusted consumer. A nil address classifier denies
// all destinations. Unrestricted explicitly opts out of address filtering and
// DNS pinning, not the HTTP, redirect, or size limits. Warning receives only
// fixed diagnostics without source URLs or credentials.
type Policy struct {
	IsBlockedAddr func(netip.Addr) bool
	Unrestricted  func() bool
	Warning       func(...any)
}

// Client reuses ordinary HTTP connections. Selected outbounds never fall back
// to the ordinary transport.
type Client struct {
	policy Policy
	direct *http.Client
}

func New(policy Policy) *Client {
	c := &Client{policy: policy}
	c.direct = c.newHTTPClient(nil)
	return c
}

func (c *Client) warn(args ...any) {
	if c.policy.Warning != nil {
		c.policy.Warning(args...)
	}
}

func (c *Client) unrestricted() bool {
	return c.policy.Unrestricted != nil && c.policy.Unrestricted()
}

func (c *Client) isBlocked(addr netip.Addr) bool {
	return c.policy.IsBlockedAddr == nil || c.policy.IsBlockedAddr(addr)
}

func (c *Client) newHTTPClient(dial func(context.Context, string, string) (net.Conn, error)) *http.Client {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	if dial == nil {
		dial = dialer.DialContext
	}
	transport := &http.Transport{
		// These URLs are untrusted and require target-IP validation at the
		// actual dial boundary. An environment proxy would move DNS resolution
		// behind the proxy and bypass that rebinding defense.
		Proxy:                 nil,
		DialContext:           c.validatedDial(dial),
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 10 * time.Second,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConns:          10,
		MaxIdleConnsPerHost:   2,
	}
	return &http.Client{
		Timeout:       15 * time.Second,
		Transport:     transport,
		CheckRedirect: c.checkRedirect,
	}
}

// Validate and pin the destination before handing it to either the host dialer
// or an explicitly selected runtime outbound. A detour cannot bypass the
// subscription owner's private-address and DNS-rebinding boundary.
func (c *Client) validatedDial(dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if c.unrestricted() {
			return dial(ctx, network, addr)
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			if c.isBlocked(addr) {
				return nil, errBlockedExternalAddress
			}
			return dial(ctx, network, net.JoinHostPort(addr.String(), port))
		}
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		var lastErr error
		for _, ip := range ips {
			addr, ok := netip.AddrFromSlice(ip.IP)
			if !ok || c.isBlocked(addr) {
				lastErr = errBlockedExternalAddress
				continue
			}
			conn, err := dial(ctx, network, net.JoinHostPort(addr.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		if lastErr == nil {
			lastErr = errBlockedExternalAddress
		}
		return nil, lastErr
	}
}

func (c *Client) checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= maxExternalRedirects {
		return errors.New("too many redirects")
	}
	req.Header.Del("Authorization")
	req.Header.Del("Cookie")
	req.Header.Del("Referer")
	// Source-owned headers are private to the original request, including
	// custom token headers unknown to net/http's standard sensitive list.
	if names, ok := req.Context().Value(sourceHeaderNamesKey{}).([]string); ok {
		for _, name := range names {
			req.Header.Del(name)
		}
	}
	if req.URL == nil {
		return errors.New("missing redirect url")
	}
	if len(via) > 0 && via[len(via)-1].URL != nil && via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme == "http" {
		return errors.New("subscription redirect downgrades https to http")
	}
	return c.ValidateURLContext(req.Context(), req.URL.String())
}

func (c *Client) Fetch(rawURL string) (string, error) {
	return c.FetchWithUserAgentContext(context.Background(), rawURL, "")
}

func (c *Client) FetchWithUserAgent(rawURL string, userAgent string) (string, error) {
	return c.FetchWithUserAgentContext(context.Background(), rawURL, userAgent)
}

func (c *Client) FetchContext(ctx context.Context, rawURL string) (string, error) {
	return c.FetchWithUserAgentContext(ctx, rawURL, "")
}

func (c *Client) FetchWithUserAgentContext(ctx context.Context, rawURL string, userAgent string) (string, error) {
	return c.FetchWithHeadersContext(ctx, rawURL, userAgent, nil)
}

func (c *Client) FetchWithHeadersContext(ctx context.Context, rawURL string, userAgent string, headers http.Header) (string, error) {
	return c.fetchWithClientContext(ctx, rawURL, userAgent, headers, c.direct)
}

// FetchWithOutboundContext borrows only the explicit outbound's dial authority.
// Its proxy, TLS shortcuts, cookie jar and redirect policy never replace the
// subscription owner's validation. The caller retains ownership of outbound.
func (c *Client) FetchWithOutboundContext(ctx context.Context, rawURL, userAgent string, headers http.Header, outbound *http.Client) (string, error) {
	if outbound == nil {
		return "", errors.New("SUBSCRIPTION_DOWNLOAD_OUTBOUND_UNAVAILABLE")
	}
	transport, ok := outbound.Transport.(*http.Transport)
	if !ok || transport == nil || transport.DialContext == nil {
		return "", errors.New("SUBSCRIPTION_DOWNLOAD_OUTBOUND_UNAVAILABLE")
	}
	client := c.newHTTPClient(transport.DialContext)
	defer client.CloseIdleConnections()
	return c.fetchWithClientContext(ctx, rawURL, userAgent, headers, client)
}

func (c *Client) fetchWithClientContext(ctx context.Context, rawURL string, userAgent string, headers http.Header, client *http.Client) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ValidateFetchHeaders(headers); err != nil {
		return "", err
	}
	if len(headers) != 0 {
		normalized := make(http.Header, len(headers))
		names := make([]string, 0, len(headers))
		for name, values := range headers {
			key := http.CanonicalHeaderKey(name)
			names = append(names, key)
			normalized[key] = append([]string(nil), values...)
		}
		headers = normalized
		ctx = context.WithValue(ctx, sourceHeaderNamesKey{}, names)
	}
	if err := c.ValidateURLContext(ctx, rawURL); err != nil {
		c.warn("sub: external URL validation failed")
		return "", err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	if len(headers) != 0 {
		req.Header = headers.Clone()
	}
	if strings.TrimSpace(userAgent) != "" {
		req.Header.Set("User-Agent", strings.TrimSpace(userAgent))
	}
	// Transport errors can contain source credentials in URL paths or queries.
	// Log only the failed operation; the source owner redacts returned diagnostics.
	response, err := client.Do(req)
	if err != nil {
		if errors.Is(err, errBlockedExternalAddress) {
			c.warn("sub: external URL resolves to blocked address")
			return "", err
		}
		c.warn("sub: HTTP request failed")
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
		return "", fmt.Errorf("unexpected status code: %d", response.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(response.Body, maxExternalSubBytes+1))
	if err != nil {
		c.warn("sub: response body read failed")
		return "", err
	}
	if len(body) > maxExternalSubBytes {
		return "", errors.New("response is too large")
	}

	data := uricodec.DecodeOrOriginal(string(body))
	return data, nil
}

func (c *Client) FetchOutbounds(url string) ([]map[string]interface{}, error) {
	if len(url) == 0 {
		return nil, errors.New("no url")
	}

	data, err := c.Fetch(url)
	if err != nil {
		return nil, err
	}
	return (subparser.SourceParser{Warning: c.warn}).ParseExternalOutbounds(data, shareduri.Parse)
}

func (c *Client) ValidateURL(rawURL string) error {
	return c.ValidateURLContext(context.Background(), rawURL)
}

func (c *Client) ValidateURLContext(ctx context.Context, rawURL string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return err
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return errors.New("unsupported url scheme")
	}
	host := parsed.Hostname()
	if host == "" {
		return errors.New("missing url host")
	}
	if strings.EqualFold(host, "localhost") {
		return errors.New("localhost url is not allowed")
	}
	if c.unrestricted() {
		return nil
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if c.isBlocked(addr) {
			return errors.New("private url host is not allowed")
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return err
	}
	if len(addrs) == 0 {
		return errors.New("url host did not resolve")
	}
	for _, ipAddr := range addrs {
		addr, ok := netip.AddrFromSlice(ipAddr.IP)
		if !ok || c.isBlocked(addr) {
			return errors.New("private url host is not allowed")
		}
	}
	return nil
}
