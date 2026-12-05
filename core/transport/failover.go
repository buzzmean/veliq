package transport

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/buzzmean/veliq/core/protocol"
	"github.com/quic-go/quic-go"
)

const pathInterval = 300 * time.Millisecond

type FailoverConfig struct {
	mu       sync.Mutex
	busy     bool
	retry    time.Time
	failures int
	Silence  time.Duration
	Offline  func() bool
	Changed  func(time.Time)
	Restored func(time.Duration)
}

// Все пулы одного клиента делят одну попытку и окно повторов при обрыве WAN.
func (f *FailoverConfig) start(now time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.busy || now.Before(f.retry) || f.Offline() {
		return false
	}
	f.busy = true
	return true
}
func (f *FailoverConfig) finish(ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.busy = false
	if ok {
		f.failures = 0
		f.retry = time.Time{}
		return
	}
	f.failures++
	f.retry = time.Now().Add(pathOutage{failures: f.failures}.delay())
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
	port     uint16
	since    time.Time
	failures int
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
			p.outage = pathOutage{port: c.localAddr.(*net.UDPAddr).AddrPort().Port(), since: started}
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
