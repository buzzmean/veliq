package clientservice

import (
	"context"
	"testing"
)

func TestUDPSessionResumptionService(t *testing.T) {
	for _, on := range []bool{false, true} {
		c := NewForManifest(context.Background(), Manifest{UDPSessionResumptionV1: on})
		if c.udpResume != on {
			t.Fatal("флаг")
		}
		c.udpResumed.Add(1)
		s := c.Snapshot()
		if on && (s.UDPSessionsResumed == nil || *s.UDPSessionsResumed != 1) || !on && s.UDPSessionsResumed != nil {
			t.Fatal("статус")
		}
		c.Close()
	}
	c, id := gameController(t)
	c.udpResume = true
	if !c.Classify(id, policyTuple("udp", 7766)).Flow.ResumeGame || c.Classify(id, policyTuple("udp", 53)).Flow.ResumeGame {
		t.Fatal("область игровых потоков")
	}
}
