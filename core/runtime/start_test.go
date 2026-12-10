package runtime

import (
	"testing"

	"github.com/AviaryDevs/solovey-runtime/core/logging"
	"github.com/sagernet/sing-box/log"
)

// TestStartReturnsErrorOnMalformedConfig ensures Core.Start will
// surface a config-unmarshal failure instead of swallowing it. Before the fix,
// Start only logged the error and fell through to NewBox+Start on an empty
// option set (which succeeds because nothing listens), returning nil — so the
// caller marked the core "running" while no inbound was actually serving.
func TestStartReturnsErrorOnMalformedConfig(t *testing.T) {
	c := NewCore()

	err := c.Start([]byte("{ this is not valid sing-box json"))
	if err == nil {
		t.Fatal("Start must return an error when the config cannot be unmarshaled")
	}
	if c.IsRunning() {
		t.Fatal("core must not report running after a failed config parse")
	}
	if c.instance != nil {
		t.Fatal("core must not retain a box instance after a failed config parse")
	}
}

func TestStartDecodeFailureNotifiesHostWithoutConfigContents(t *testing.T) {
	var got []string
	c := NewCoreWithOptions(CoreOptions{LogSink: logging.SinkFunc(func(level log.Level, tag, message string) {
		if level != log.LevelError || tag != "runtime" {
			t.Errorf("unexpected decode event level=%v tag=%q", level, tag)
		}
		got = append(got, message)
	})})
	if err := c.Start([]byte(`{"outbounds":[{"type":"unknown-fixture-type","tag":"private-fixture"}]}`)); err == nil {
		t.Fatal("invalid provider options started")
	}
	if len(got) != 1 || got[0] != "Unable to decode core configuration" || c.IsRunning() {
		t.Fatalf("unexpected decode observations: %v", got)
	}
}
