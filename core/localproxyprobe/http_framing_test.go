package localproxyprobe

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	componenthealth "github.com/AviaryDevs/solovey-host/componenthost/health"
	M "github.com/sagernet/sing/common/metadata"
)

func TestHTTPChallengeSinkSetsContentLength(t *testing.T) {
	challenge := strings.Repeat("a", 64)
	listener, sink, err := newHTTPChallengeSink(M.ParseSocksaddr("127.0.0.1:1"), challenge)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx := t.Context()
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", sink.String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(componenthealth.MaxLocalProxyProbeDurationV1)); err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+sink.String()+"/probe/"+challenge, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := req.Write(conn); err != nil {
		t.Fatal(err)
	}
	res, err := http.ReadResponse(bufio.NewReader(conn), req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || res.ContentLength != int64(len(challenge)) {
		t.Fatalf("expected an explicitly framed HTTP 200, got status=%d length=%d", res.StatusCode, res.ContentLength)
	}
	body, err := io.ReadAll(res.Body)
	if err != nil || string(body) != challenge {
		t.Fatalf("expected exactly the challenge body, read %d bytes, err=%v", len(body), err)
	}
}
