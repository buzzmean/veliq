package clientservice

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
)

func TestSlotViewLifecycle(t *testing.T) {
	c, _, _ := safeFixture(t, true)
	defer c.Close()
	if c.nativeSnapshot().Continuity != nil {
		t.Fatal("unexpected pilot")
	}
	fail := true
	p := continuityPilotFixture([]string{"discord.com"}, func(names []string) error {
		if fail && names != nil {
			return errors.New("private")
		}
		return nil
	})
	c.continuity = p
	if p.set(c.ctx, true) == nil || c.nativeSnapshot().Continuity.State != "CONTINUITY_START_FAILED" {
		t.Fatal("missing failure")
	}
	fail = false
	if err := p.set(c.ctx, true); err != nil {
		t.Fatal(err)
	}
	o := newSlotObservation()
	p.mu.Lock()
	p.session.observations = []*slotObservation{o}
	busy := p.evidence().State
	p.mu.Unlock()
	if busy != "BUSY" {
		t.Fatal(busy)
	}
	f := o.record("voice")
	f.sent.Add(4)
	before := c.nativeSnapshot().Continuity
	f.received.Add(8)
	f.closed.Store(true)
	after := c.nativeSnapshot().Continuity
	if before.State != "PUBLISH_SUCCEEDED" || before.Slots[0].Recent[0].Received != 0 || after.Slots[0].Recent[0].Received != 8 || !after.Slots[0].Recent[0].Closed {
		t.Fatal("bad delta")
	}
	raw, err := json.Marshal(after)
	if err != nil || strings.Contains(string(raw), "discord.com") || strings.Contains(string(raw), "private") {
		t.Fatal("bad serialization")
	}
	if p.set(context.Background(), false) != nil || p.evidence().State != "INACTIVE" {
		t.Fatal("bad stop")
	}
}
func TestSlotBoundedConcurrent(t *testing.T) {
	o := newSlotObservation()
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f := o.record("other")
			_, _ = slotWriter{io.Discard, &f.sent}.Write([]byte("test"))
			_ = o.view(1)
			f.closed.Store(true)
		}()
	}
	wg.Wait()
	v := o.view(1)
	if v.Opened != 32 || v.Omitted != 28 || len(v.Recent) != 4 {
		t.Fatal(v)
	}
	for i, f := range v.Recent {
		if f.ID != uint64(32-i) || !f.Closed || f.Sent != 4 || f.Received != 0 {
			t.Fatal(f)
		}
	}
}

func TestSlotOldestDuplexSurvivesRing(t *testing.T) {
	o := newSlotObservation()
	first := o.record("codex")
	first.sent.Add(1)
	if len(o.view(1).OldestDuplex) != 0 {
		t.Fatal("one way counted")
	}
	first.received.Add(2)
	chat := o.record("chat")
	chat.sent.Add(3)
	chat.received.Add(4)
	for i := 0; i < 100; i++ {
		f := o.record("other")
		f.closed.Store(true)
	}
	next := o.record("codex")
	next.sent.Add(5)
	next.received.Add(6)
	v := o.view(1)
	if v.ActiveCount != 3 || len(v.OldestDuplex) != 2 || v.OldestDuplex[0].ID != first.id || v.OldestDuplex[1].ID != chat.id || v.Recent[3].ID <= chat.id {
		t.Fatal(v)
	}
	first.closed.Store(true)
	chat.closed.Store(true)
	v = o.view(1)
	if v.ActiveCount != 1 || len(v.OldestDuplex) != 1 || v.OldestDuplex[0].ID != next.id {
		t.Fatal(v)
	}
	next.closed.Store(true)
	if v = o.view(1); v.ActiveCount != 0 || len(v.OldestDuplex) != 0 {
		t.Fatal(v)
	}
}
