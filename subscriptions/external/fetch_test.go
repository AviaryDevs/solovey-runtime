package external

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func testClient() *Client {
	return New(Policy{IsBlockedAddr: func(addr netip.Addr) bool {
		return addr != netip.MustParseAddr("93.184.216.34") && addr != netip.MustParseAddr("8.8.8.8")
	}})
}

func TestFetchContextHonorsPreCanceledRequest(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := testClient().FetchContext(ctx, "https://example.com/subscription"); err == nil {
		t.Fatal("pre-canceled subscription fetch should fail")
	}
}

func TestValidateExternalURLRejectsUnsafeTargets(t *testing.T) {
	tests := []string{
		"file:///tmp/sub.txt",
		"http://localhost/sub.txt",
		"http://127.0.0.1/sub.txt",
		"http://10.0.0.1/sub.txt",
		"http://100.64.0.1/sub.txt",
		"http://192.0.2.1/sub.txt",
		"http://198.18.0.1/sub.txt",
		"http://240.0.0.1/sub.txt",
		"http://[::1]/sub.txt",
		"http://[::ffff:127.0.0.1]/sub.txt",
		"http://[2001:db8::1]/sub.txt",
	}
	for _, rawURL := range tests {
		if err := testClient().ValidateURL(rawURL); err == nil {
			t.Fatalf("expected %s to be rejected", rawURL)
		}
	}
}

func TestValidateExternalURLAllowsPrivateTargetsWhenExplicitlyEnabled(t *testing.T) {
	client := New(Policy{Unrestricted: func() bool { return true }})
	if err := client.ValidateURL("http://127.0.0.1/sub.txt"); err != nil {
		t.Fatal(err)
	}
}

func TestFetchRedirectDoesNotLeakSourceCredentialsOrReferer(t *testing.T) {
	client := New(Policy{Unrestricted: func() bool { return true }})
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Referer"); got != "" {
			t.Fatalf("redirect target received Referer %q", got)
		}
		for _, name := range []string{"Authorization", "Cookie", "X-Private-Token", "X-Scopes"} {
			if r.Header.Get(name) != "" {
				t.Errorf("redirect target received a private source header: %s", name)
			}
		}
		_, _ = w.Write([]byte("vless://user@example.com:443#node"))
	}))
	defer target.Close()
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer private-source-canary" || r.Header.Get("X-Private-Token") != "private-source-canary" || len(r.Header.Values("X-Scopes")) != 2 {
			t.Error("original source did not receive its selected request headers")
		}
		http.Redirect(w, r, target.URL+"/sub", http.StatusFound)
	}))
	defer source.Close()

	headers := http.Header{"authorization": {"Bearer private-source-canary"}, "Cookie": {"key=private-source-canary"}, "X-Private-Token": {"private-source-canary"}, "X-Scopes": {"a", "b"}}
	data, err := client.FetchWithHeadersContext(context.Background(), source.URL+"/sub?token=secret", "", headers)
	if err != nil {
		t.Fatal(err)
	}
	if data == "" {
		t.Fatal("expected redirected subscription body")
	}
	if headers.Get("Authorization") != "" || len(map[string][]string(headers)["authorization"]) != 1 {
		t.Fatal("request normalized headers by mutating the caller's captured values")
	}
}

func TestFetchHeadersRejectFramingInjectionAndCaseAliases(t *testing.T) {
	for _, headers := range []http.Header{
		{"Host": {"source.example"}}, {"Content-Length": {"1"}}, {"User-Agent": {"other"}},
		{"Connection": {"keep-alive"}}, {"Proxy-Authorization": {"private-canary"}},
		{"X-Key": {"private-canary\r\nHost: other"}}, {"bad name": {"private-canary"}},
		{"X-Key": {"one"}, "x-key": {"two"}}, {"X-Key": {}},
	} {
		if err := ValidateFetchHeaders(headers); !errors.Is(err, ErrFetchHeadersInvalid) {
			t.Fatal("invalid private request headers were accepted", err)
		}
	}
}

func TestRedirectRejectsDowngradeAndMissingPolicyDenies(t *testing.T) {
	previous, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://93.184.216.34/a", nil)
	next, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://93.184.216.34/b", nil)
	if err := testClient().checkRedirect(next, []*http.Request{previous}); err == nil {
		t.Fatal("allowed a redirect to downgrade HTTPS")
	}
	if err := New(Policy{}).ValidateURL(previous.URL.String()); err == nil {
		t.Fatal("a missing egress policy granted address authority")
	}
}
