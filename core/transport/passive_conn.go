package transport

import (
	"net"
	"sync/atomic"
	"time"
)

// Статистика чтения только прикладного TCP. Паузы потребителя между Read
// не входят в знаменатель. Одновременный читатель продолжает работу без ожидания.
type passiveConn struct {
	net.Conn
	last    time.Time
	busy    atomic.Bool
	bytes   int64
	elapsed time.Duration
	report  func(int64, time.Duration, time.Time)
}

func (c *passiveConn) Read(p []byte) (int, error) {
	if !c.busy.CompareAndSwap(false, true) {
		return c.Conn.Read(p)
	}
	defer c.busy.Store(false)
	start := time.Now()
	n, err := c.Conn.Read(p)
	now := time.Now()
	if n > 0 {
		c.last = now
		c.bytes += int64(n)
		c.elapsed += now.Sub(start)
	}
	if c.elapsed > 0 && c.bytes >= 256*1024 && (c.elapsed >= 250*time.Millisecond || c.bytes >= 4<<20 || err != nil) {
		c.report(c.bytes, c.elapsed, c.last)
		c.bytes = 0
		c.elapsed = 0
	}
	return n, err
}
func (c *passiveConn) CloseWrite() error {
	if w, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return w.CloseWrite()
	}
	return net.ErrClosed
}

func (c *passiveConn) Close() error {
	err := c.Conn.Close()
	if c.busy.CompareAndSwap(false, true) {
		if c.elapsed > 0 && c.bytes >= 256*1024 {
			c.report(c.bytes, c.elapsed, c.last)
			c.bytes = 0
		}
		c.busy.Store(false)
	}
	return err
}
