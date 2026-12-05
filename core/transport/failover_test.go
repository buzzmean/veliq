package transport

import (
	"net/netip"
	"testing"
	"time"
)

func TestFailoverLostPacketsAndEgress(t *testing.T) {
	start := time.Now()
	var s pathSample
	a := netip.MustParseAddr("198.51.100.1")
	b := netip.MustParseAddr("203.0.113.1")
	for i, rx := range []uint64{1, 1, 1, 2, 3} {
		silent, changed := s.observe(start.Add(time.Duration(i)*pathInterval), rx, uint64(i), a, 1750*time.Millisecond)
		if silent || changed {
			t.Fatal(i)
		}
	}
	if silent, changed := s.observe(start.Add(2*time.Second), 5, 7, b, 1750*time.Millisecond); silent || !changed {
		t.Fatal("смена внешнего адреса")
	}
}
func TestFailoverOutageBackoff(t *testing.T) {
	hold := false
	f := FailoverConfig{Offline: func() bool { return hold }}
	now := time.Now()
	if !f.start(now) || f.start(now) {
		t.Fatal("параллельная попытка")
	}
	f.finish(false)
	if f.start(now) || !f.start(now.Add(2*time.Second)) {
		t.Fatal("быстрый повтор")
	}
	f.finish(false)
	if f.start(now.Add(7 * time.Second)) {
		t.Fatal("нет backoff")
	}
	hold = true
	if f.start(now.Add(time.Minute)) {
		t.Fatal("попытка во время OfflineHold")
	}
	hold = false
	if !f.start(now.Add(time.Minute)) {
		t.Fatal("повтор после обрыва")
	}
	f.finish(true)
	if !f.start(time.Now()) {
		t.Fatal("backoff после восстановления")
	}
}
