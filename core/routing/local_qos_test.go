package routing

import (
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

type qosSource struct{ net.Conn }

func (qosSource) Read(b []byte) (int, error) { return len(b), nil }
func (qosSource) Close() error               { return nil }
func qosTestConn(e *Engine) net.Conn         { return e.download(Flow{}, &trackedTCP{e: e, Conn: qosSource{}}) }
func TestLocalQoSSharedDownload(t *testing.T) {
	e := New(32)
	q := NewLocalQoS(1)
	e.GameQoS = q
	e.BulkDownload = func(Flow) bool { return true }
	a, b := qosTestConn(e), qosTestConn(e)
	buf := make([]byte, qosBurst)
	if n, _ := a.Read(buf); n != len(buf) || q.Status().Active {
		t.Fatal(n, q.Status())
	}
	q.GameActivity(time.Now())
	defer q.Hold(true)
	for _, c := range []net.Conn{a, b} {
		if n, _ := c.Read(buf); n != qosBurst {
			t.Fatal(n)
		}
	}
	if q.Status().PacedBytes != 0 {
		t.Fatal("стартовый burst")
	}
	var wg sync.WaitGroup
	start := time.Now()
	for _, c := range []net.Conn{a, b} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := io.CopyN(io.Discard, c, 12500)
			if err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if time.Since(start) < 145*time.Millisecond || q.Status().PacedBytes == 0 {
		t.Fatal(time.Since(start), q.Status())
	}
}
func TestLocalQoSCooldown(t *testing.T) {
	e := New(8)
	q := NewLocalQoS(1)
	q.cooldown = 80 * time.Millisecond
	e.GameQoS = q
	e.BulkDownload = func(Flow) bool { return true }
	c := qosTestConn(e)
	q.GameActivity(time.Now())
	c.Read(make([]byte, qosBurst))
	time.Sleep(120 * time.Millisecond)
	before := q.Status()
	if before.Active || before.DurationMS < 70 || before.DurationMS > 80 {
		t.Fatal(before)
	}
	if n, _ := c.Read(make([]byte, 65536)); n != 65536 || q.Status().PacedBytes != 0 {
		t.Fatal(n)
	}
}
func TestLocalQoSHold(t *testing.T) {
	e := New(8)
	q := NewLocalQoS(1)
	e.GameQoS = q
	e.BulkDownload = func(Flow) bool { return true }
	c := qosTestConn(e)
	q.GameActivity(time.Now())
	c.Read(make([]byte, qosBurst))
	// Моделируем уже занятый канал: ожидающий пользовательский поток должен проснуться.
	q.mu.Lock()
	q.next = time.Now().Add(time.Second)
	q.mu.Unlock()
	done := make(chan struct{})
	go func() { c.Read(make([]byte, 2048)); close(done) }()
	time.Sleep(20 * time.Millisecond)
	q.Hold(true)
	select {
	case <-done:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("не снят pacing")
	}
	q.GameActivity(time.Now())
	if q.Status().Active || q.Status().PacedBytes != 0 {
		t.Fatal(q.Status())
	}
	buf := make([]byte, 4096)
	if n := testing.AllocsPerRun(1000, func() { c.Read(buf) }); n != 0 {
		t.Fatal(n)
	}
}

func TestLocalQoSPacingAllocations(t *testing.T) {
	e := New(8)
	q := NewLocalQoS(8)
	e.GameQoS = q
	e.BulkDownload = func(Flow) bool { return true }
	c := qosTestConn(e)
	q.GameActivity(time.Now())
	defer q.Hold(true)
	c.Read(make([]byte, qosBurst))
	buf := make([]byte, 32768)
	c.Read(buf)
	if n := testing.AllocsPerRun(10, func() { c.Read(buf) }); n != 0 {
		t.Fatalf("аллокаций на чтение: %v", n)
	}
	if q.Status().PacedBytes == 0 {
		t.Fatal("ожидание pacing не проверено")
	}
}
