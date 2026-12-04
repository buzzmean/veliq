package clientservice

import (
	"context"
	"testing"
)

func TestAntiLossGameScope(t *testing.T) {
	for _, on := range []bool{false, true} {
		service := NewForManifest(context.Background(), Manifest{AdaptiveAntiPacketLossV1: on})
		c, id := gameController(t)
		c.gameAntiLoss = service.gameAntiLoss
		service.Close()
		for _, tc := range []struct {
			proto string
			port  uint16
			game  bool
		}{{"udp", 7766, true}, {"tcp", 443, false}, {"udp", 53, false}} {
			decision := c.Classify(id, policyTuple(tc.proto, tc.port))
			if decision.Flow.GameAntiLoss != (on && tc.game) {
				t.Fatal(on, tc, decision.Flow)
			}
		}
	}
}
