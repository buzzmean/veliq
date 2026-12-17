package transport

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/buzzmean/veliq/core/protocol"
	"github.com/quic-go/quic-go"
)

const pathInterval = 300 * time.Millisecond

// Очередь хранит только отметки времени, без ссылок на пул и его соединения.
type pathWaiter struct{ seen time.Time }

type FailoverConfig struct {
	waiting  []*pathWaiter
	mu       sync.Mutex
	busy     bool
	retry    time.Time
	failures int
	failedAt time.Time
	isolated *pathWaiter
	Silence  time.Duration
	Offline  func() bool
	Changed  func(time.Time)
	Restored func(time.Duration)
}

// Все пулы одного клиента делят одну попытку и окно повторов при обрыве WAN.
// Разные фазы таймеров не должны отдавать каждую попытку одному пулу.
func (f *FailoverConfig) start(now time.Time, w *pathWaiter, outage pathOutage) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.Offline() {
		return false
	}
	// Таймер проверяет путь раз в 300 мс. Пропущенный тик и локальная
	// пауза допустимы. Утративший допуск пул не должен занимать очередь.
	f.waiting = slices.DeleteFunc(f.waiting, func(v *pathWaiter) bool {
		return now.Sub(v.seen) >= 4*pathInterval
	})
	w.seen = now
	if !slices.Contains(f.waiting, w) {
		f.waiting = append(f.waiting, w)
	}
	if f.busy || f.waiting[0] != w || now.Before(f.retry) && !f.independentLoss(now, w, outage) {
		return false
	}
	f.waiting = slices.Delete(f.waiting, 0, 1)
	f.busy = true
	return true
}

func (p *Pool) leavePathQueueLocked() {
	if p.pathWaiter == nil {
		return
	}
	f := p.cfg.Failover
	f.mu.Lock()
	defer f.mu.Unlock()
	f.waiting = slices.DeleteFunc(f.waiting, func(w *pathWaiter) bool { return w == p.pathWaiter })
}

// Не переносим длинную паузу одного недоступного релея на первую попытку
// другого пула, если тот ещё отвечал после последнего тайм-аута. При общей
// потере сети, отсутствии ответа или смешанной серии сохраняем общую паузу.
func (f *FailoverConfig) independentLoss(now time.Time, w *pathWaiter, o pathOutage) bool {
	return f.failures >= 2 && f.isolated != nil && f.isolated != w &&
		o.port != 0 && o.failures == 0 && now.Sub(f.failedAt) >= time.Second &&
		o.lastReply.After(f.failedAt) && !o.lastReply.After(now) && now.Sub(o.lastReply) <= 5*time.Second
}

func (f *FailoverConfig) finish(ok bool, timedOut *pathWaiter) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.busy = false
	if ok {
		f.failures = 0
		f.retry = time.Time{}
		f.failedAt = time.Time{}
		f.isolated = nil
		return
	}
	if f.failures == 0 {
		f.isolated = timedOut
	} else if f.isolated != timedOut {
		f.isolated = nil
	}
	f.failures++
	f.failedAt = time.Now()
	f.retry = f.failedAt.Add(pathOutage{failures: f.failures}.delay())
}

// Only a timeout at QUIC dial before writing the ticket qualifies. The
// control request, DNS, authentication and policy errors retain full backoff.
func pathDialTimeout(err error) bool {
	var start *sessionStartError
	var timeout net.Error
	var dns *net.DNSError
	return errors.As(err, &start) && start.stage == startQUIC && TicketNetworkFailure(start.cause) &&
		!errors.Is(err, context.Canceled) && !errors.As(err, &dns) &&
		errors.As(start.cause, &timeout) && timeout.Timeout()
}

type pathOptionsKey struct{}
type pathOptions struct{ oldPort uint16 }

func pathQUICConfig(ctx context.Context) *quic.Config {
	q := ClientQUICConfig()
	if _, ok := ctx.Value(pathOptionsKey{}).(pathOptions); ok {
		q.KeepAlivePeriod = pathInterval
	}
	return q
}

type pathSample struct {
	rx, tx uint64
	last   time.Time
	rounds int
	ip     netip.Addr
}

func (s *pathSample) observe(now time.Time, rx, tx uint64, ip netip.Addr, limit time.Duration) (silent, switched bool) {
	if ip.IsValid() {
		switched = s.ip.IsValid() && s.ip != ip
		s.ip = ip
	}
	if s.last.IsZero() || rx != s.rx {
		s.last = now
		s.rx = rx
		s.tx = tx
		s.rounds = 0
		return false, switched
	}
	if tx != s.tx {
		s.rounds++
		s.tx = tx
	}
	return s.rounds >= 3 && now.Sub(s.last) >= limit, switched
}

type pathOutage struct {
	port        uint16
	since       time.Time
	lastReply   time.Time
	failures    int
	lostSession bool
}

// Preserve the monotonic clock of the authenticated session without retaining
// the connection, remote address or packet, or allocating on every reply.
func (c *Client) lastPathReply() time.Time {
	if elapsed := c.pathReplyElapsed.Load(); elapsed > 0 && !c.pathClock.IsZero() {
		return c.pathClock.Add(time.Duration(elapsed))
	}
	return time.Time{}
}

// QUIC application errors (including local Close, rejection and revocation)
// and protocol failures are not evidence of a lost network path.
func pathFailureCategory(err error) string {
	var idle *quic.IdleTimeoutError
	var reset *quic.StatelessResetError
	var op *net.OpError
	var app *quic.ApplicationError
	var protocolErr *quic.TransportError
	switch {
	case errors.As(err, &app), errors.As(err, &protocolErr):
		return ""
	case errors.Is(err, quic.ErrTransportClosed):
		return "socket_closed"
	case errors.As(err, &op) && (op.Net == "udp" || op.Net == "udp4" || op.Net == "udp6") && (op.Op == "read" || op.Op == "write"):
		// If a write to the lost socket wins the race against the read
		// loop, quic-go can propagate the UDP error directly.
		if errors.Is(op.Err, net.ErrClosed) {
			return "socket_closed"
		}
		return "udp_io_failed"
	case errors.As(err, &idle):
		return "idle_timeout"
	case errors.As(err, &reset):
		return "stateless_reset"
	}
	return ""
}

// Called only for a previously admitted session after reaping. Retain the
// intent while offline, without declaring that the network identity changed.
// The usual timer owns all dialing, quota, authorization and backoff checks.
func (p *Pool) lostPathLocked(s *poolSession, now time.Time) {
	if p.cfg.Failover == nil || p.closed || p.draining || p.ctx.Err() != nil ||
		p.outage.port != 0 || s.creationEpoch != p.admissionEpoch || s.draining || s.fence != 0 {
		return
	}
	for _, other := range p.sessions {
		if !other.draining {
			return
		}
	}
	addr, ok := s.client.localAddr.(*net.UDPAddr)
	if !ok || addr == nil || addr.Port <= 0 || addr.Port > 65535 {
		return
	}
	p.outage = pathOutage{port: uint16(addr.Port), since: now, lastReply: s.client.lastPathReply(), lostSession: true}
	// Repeated immediate disconnects after successful authentication must
	// not turn the maintenance clock into a ticket request loop.
	if s.quickReconnects > 0 && now.Sub(s.born) < 10*time.Second {
		p.outage.failures = s.quickReconnects
		p.retryAfter = now.Add(p.outage.delay())
		p.createError = ErrClosed
	}
}

func (o pathOutage) delay() time.Duration {
	if o.failures <= 1 {
		return time.Second
	}
	return time.Second * time.Duration(8<<min(o.failures-2, 2))
}

// Использует тот же бюджет и проверку разрешений при публикации, что и обычный OPEN.
func (p *Pool) checkPathsLocked(now time.Time) bool {
	cfg := p.cfg.Failover
	if cfg == nil || p.closed || p.draining {
		return false
	}
	if cfg.Offline() {
		for _, s := range p.sessions {
			s.path = pathSample{ip: s.path.ip}
		}
		return false
	}
	limit := cfg.Silence
	if limit < 1500*time.Millisecond || limit > 2*time.Second {
		limit = 1500 * time.Millisecond
	}
	for _, s := range p.sessions {
		if s.draining || !alive(s.client) || s.client.conn.Context().Err() != nil {
			continue
		}
		c := s.client
		st := c.conn.ConnectionStats()
		var ip netip.Addr
		if obs := c.peerIP.Load(); obs != nil {
			ip = *obs
		}
		silent, switched := s.path.observe(now, st.PacketsReceived, st.PacketsSent, ip, limit)
		if c.observesPath {
			if c.pathQueries != nil {
				select {
				case c.pathQueries <- struct{}{}:
				default:
				}
			} else {
				_ = c.conn.SendDatagram([]byte{protocol.PathQuery})
			}
		}
		if !silent && !switched {
			continue
		}
		s.draining = true
		if silent {
			c.Close()
		}
		if p.outage.port == 0 {
			started := s.path.last
			if switched {
				started = now
			}
			p.outage = pathOutage{port: c.localAddr.(*net.UDPAddr).AddrPort().Port(), since: started, lastReply: c.lastPathReply()}
			p.signalLocked()
			return true
		}
	}
	p.retryPathLocked(now)
	return false
}
func (p *Pool) retryPathLocked(now time.Time) {
	if p.closed || p.draining || p.cfg.Failover.Offline() || p.outage.port == 0 || p.creating || now.Before(p.retryAfter) || len(p.sessions) >= p.cfg.MaxSessions {
		return
	}
	fleet := p.cfg.FleetBudget.Enabled()
	if !p.fleetCreationAllowedLocked(fleet) {
		return
	}
	release, ok := p.cfg.FleetBudget.reserveOwned(fleetSession, p)
	if !ok {
		return
	}
	p.creating = true
	p.creatingToken = p.admissionToken
	p.creatingFleet = fleet || p.fleetCreation.allCreates
	p.wg.Add(1)
	go p.create("path_failover", p.factory, p.admissionEpoch, p.admissionToken, p.fleetCreation.epoch, fleet, release)
}
