package routing

import (
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const qosBurst = 512 << 10

type QoSStatus struct {
	Active     bool   `json:"qos_active"`
	DurationMS int64  `json:"qos_active_duration_ms"`
	PacedBytes uint64 `json:"qos_paced_bytes"`
}

// Один планировщик выдаёт всем загрузкам места в общей очереди по времени.
// Остановка периода активности будит все ожидающие соединения.
type LocalQoS struct {
	active                        atomic.Bool
	paced                         atomic.Uint64
	mu                            sync.Mutex
	rate                          int64
	chunk                         int
	cooldown                      time.Duration
	started, expires, next, after time.Time
	duration                      time.Duration
	hold                          bool
	end                           chan struct{}
	timer                         *time.Timer
}

func NewLocalQoS(mbps int) *LocalQoS {
	if mbps < 1 || mbps > 10000 {
		mbps = 20
	}
	rate := int64(mbps) * 125000
	return &LocalQoS{rate: rate, chunk: int(min(32768, rate/32)), cooldown: 15 * time.Second}
}
func (q *LocalQoS) stop(at time.Time) {
	if !q.active.Load() {
		return
	}
	q.active.Store(false)
	q.duration += at.Sub(q.started)
	close(q.end)
	q.timer.Stop()
}
func (q *LocalQoS) expire() {
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.active.Load() {
		return
	}
	if wait := time.Until(q.expires); wait > 0 {
		q.timer.Reset(wait)
		return
	}
	q.stop(q.expires)
}
func (q *LocalQoS) GameActivity(packet time.Time) {
	now := time.Now()
	until := packet.Add(q.cooldown)
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.hold || packet.Before(q.after) || packet.After(now) || !until.After(now) {
		return
	}
	if q.active.Load() && !now.Before(q.expires) {
		q.stop(q.expires)
	}
	if q.active.Load() {
		if until.After(q.expires) {
			q.expires = until
		}
		return
	}
	q.started, q.next, q.expires = now, now, until
	q.end = make(chan struct{})
	q.active.Store(true)
	q.timer = time.AfterFunc(time.Until(until), q.expire)
}
func (q *LocalQoS) Hold(on bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.hold == on {
		return
	}
	q.hold = on
	q.after = time.Now()
	if on {
		at := q.after
		if at.After(q.expires) {
			at = q.expires
		}
		q.stop(at)
	}
}
func (q *LocalQoS) Status() QoSStatus {
	q.mu.Lock()
	defer q.mu.Unlock()
	d := q.duration
	now := time.Now()
	if q.active.Load() && !now.Before(q.expires) {
		q.stop(q.expires)
		d = q.duration
	}
	if q.active.Load() {
		d += now.Sub(q.started)
	}
	return QoSStatus{q.active.Load(), d.Milliseconds(), q.paced.Load()}
}

type qosTCP struct {
	*trackedTCP
	q        *LocalQoS
	read     sync.Mutex
	free     int
	timer    *time.Timer
	wake     chan struct{}
	closed   atomic.Bool
	deadline atomic.Int64
}

func (e *Engine) download(f Flow, c *trackedTCP) net.Conn {
	if e.GameQoS == nil || e.BulkDownload == nil || !e.BulkDownload(f) {
		return c
	}
	return &qosTCP{trackedTCP: c, q: e.GameQoS, free: qosBurst, wake: make(chan struct{}, 1)}
}
func (c *qosTCP) updateDeadline(t time.Time) {
	var ns int64
	if !t.IsZero() {
		ns = t.UnixNano()
	}
	c.deadline.Store(ns)
	c.notify()
}
func (c *qosTCP) notify() {
	select {
	case c.wake <- struct{}{}:
	default:
	}
}
func (c *qosTCP) Close() error { c.closed.Store(true); c.notify(); return c.trackedTCP.Close() }
func (c *qosTCP) Abort() error { c.closed.Store(true); c.notify(); return c.trackedTCP.Abort() }
func (c *qosTCP) SetDeadline(t time.Time) error {
	err := c.Conn.SetDeadline(t)
	if err == nil {
		c.updateDeadline(t)
	}
	return err
}
func (c *qosTCP) SetReadDeadline(t time.Time) error {
	err := c.Conn.SetReadDeadline(t)
	if err == nil {
		c.updateDeadline(t)
	}
	return err
}
func (c *qosTCP) Read(p []byte) (int, error) {
	q := c.q
	if !q.active.Load() {
		return c.trackedTCP.Read(p)
	}
	c.read.Lock()
	defer c.read.Unlock()
	if !q.active.Load() {
		return c.trackedTCP.Read(p)
	}
	limit := q.chunk
	if c.free > 0 {
		limit = c.free
	}
	n, err := c.trackedTCP.Read(p[:min(len(p), limit)])
	if c.free > 0 {
		c.free -= n
		return n, err
	}
	if n == 0 || err != nil {
		return n, err
	}
	q.mu.Lock()
	now := time.Now()
	if !q.active.Load() || !now.Before(q.expires) {
		q.mu.Unlock()
		return n, err
	}
	credit := now.Add(-time.Duration(int64(q.chunk) * int64(time.Second) / q.rate))
	if q.next.Before(credit) {
		q.next = credit
	}
	q.next = q.next.Add(time.Duration(int64(n) * int64(time.Second) / q.rate))
	due, end := q.next, q.end
	q.mu.Unlock()
	for !c.closed.Load() {
		cutoff := due
		if ns := c.deadline.Load(); ns != 0 {
			if d := time.Unix(0, ns); d.Before(cutoff) {
				cutoff = d
			}
		}
		wait := time.Until(cutoff)
		if wait <= 0 {
			return n, err
		}
		if c.timer == nil {
			c.timer = time.NewTimer(wait)
		} else {
			c.timer.Reset(wait)
		}
		select {
		case <-end:
			c.timer.Stop()
			return n, err
		case <-c.wake:
			c.timer.Stop()
		case <-c.timer.C:
			if !cutoff.Before(due) {
				q.paced.Add(uint64(n))
			}
			return n, err
		}
	}
	return n, err
}
