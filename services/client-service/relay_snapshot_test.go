package clientservice

import (
	"sync/atomic"
	"testing"
)

// На границе разрыва значение может меняться между чтениями одного статуса.
func TestRelaySnapshotUsesSingleObservation(t *testing.T) {
	c, _, _, _ := policyReadyFixture(t, false)
	c.ControlPlaneURL = "https://127.0.0.1:8443"
	var reads atomic.Int32
	r := &c.browser.readiness
	r.mu.Lock()
	r.relay = func() bool { return reads.Add(1)%2 == 0 }
	r.mu.Unlock()
	for _, up := range []bool{false, true} {
		s := c.Snapshot()
		if s.RelayConnected != up || s.Connected != up || (s.ConnectionReason == "READY") != up || (s.BrowserPolicy.Reason == "RELAY_NOT_CONNECTED") == up {
			t.Fatalf("inconsistent status: connected=%t relay=%t reason=%s browser=%s", s.Connected, s.RelayConnected, s.ConnectionReason, s.BrowserPolicy.Reason)
		}
	}
	if n := reads.Load(); n != 2 {
		t.Fatalf("relay observations: %d", n)
	}
}
