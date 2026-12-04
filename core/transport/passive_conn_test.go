package transport

import (
	"io"
	"net"
	"testing"
	"time"
)

type delayedFirstRead struct {
	net.Conn
	first bool
}

func (c *delayedFirstRead) Read(p []byte) (int, error) {
	if !c.first {
		c.first = true
		time.Sleep(10 * time.Millisecond)
	}
	return c.Conn.Read(p)
}

func TestRelayQualityReadBatch(t *testing.T) {
	for _, size := range []int{4096, 256 << 10, 4 << 20} {
		a, b := net.Pipe()
		var received int64
		c := &passiveConn{Conn: &delayedFirstRead{Conn: a}, report: func(n int64, dt time.Duration, at time.Time) {
			if dt <= 0 || at.IsZero() {
				t.Error(dt, at)
			}
			received += n
		}}
		go func() { defer b.Close(); _, _ = b.Write(make([]byte, size)) }()
		if _, err := io.Copy(io.Discard, c); err != nil {
			t.Fatal(err)
		}
		c.Close()
		want := int64(size)
		if size < 256<<10 {
			want = 0
		}
		if received > want || want-received >= 256*1024 {
			t.Fatal(size, received)
		}
	}
}

type inMemoryRead struct{ net.Conn }

func (inMemoryRead) Read(p []byte) (int, error) { return len(p), nil }
func TestRelayQualityReadAllocs(t *testing.T) {
	c := &passiveConn{Conn: inMemoryRead{}, report: func(int64, time.Duration, time.Time) {}}
	buf := make([]byte, 32768)
	if got := testing.AllocsPerRun(1000, func() { _, _ = c.Read(buf) }); got != 0 {
		t.Fatal(got)
	}
}
