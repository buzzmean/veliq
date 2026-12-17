package transport

import (
	"context"
	"errors"
	"fmt"
	"github.com/buzzmean/veliq/core/protocol"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/buzzmean/veliq/core/routing"
	"github.com/buzzmean/veliq/core/telemetry"
	"github.com/quic-go/quic-go"
)

const PoolMaxSessions = 8
const PoolSessionFlows = 48 // retain headroom below the unchanged server's 64 streams/flows
var ErrCapacity = telemetry.ErrCapacity

type OpenError struct {
	Reason string
	Cause  error
}

func (e *OpenError) Error() string {
	if e.Cause == nil {
		return "relay open: " + e.Reason
	}
	return "relay open: " + e.Reason + ": " + e.Cause.Error()
}
func (e *OpenError) Unwrap() error         { return e.Cause }
func (e *OpenError) FailureReason() string { return e.Reason }
func FailureReason(err error) string {
	if err == nil {
		return ""
	}
	var e *OpenError
	if errors.As(err, &e) {
		return e.Reason
	}
	if errors.Is(err, ErrCapacity) {
		return "stream_capacity"
	}
	if errors.Is(err, context.Canceled) {
		return "caller_cancelled"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "open_timeout"
	}
	if errors.Is(err, ErrRelayRejected) {
		return "relay_rejected"
	}
	return openIOReason(err, "")
}

type SessionFactory func(context.Context) (*Client, error)
type PoolConfig struct {
	GameRecovered                           func(uint64)
	VoiceRecovered                          *atomic.Uint64
	UDPResumed                              func()
	Failover                                *FailoverConfig
	BeginPassiveRead                        func() func(int64, time.Duration, time.Time)
	FleetBudget                             *FleetBudget
	MaxSessions, SessionFlows, MaxWaiters   int
	ProbeReserve                            int
	CreateTimeout, RotateAfter, IdleTimeout time.Duration
}

func DefaultPoolConfig() PoolConfig {
	return PoolConfig{MaxSessions: PoolMaxSessions, SessionFlows: PoolSessionFlows, MaxWaiters: 256, ProbeReserve: 1, CreateTimeout: 3 * time.Second, RotateAfter: 25 * time.Minute, IdleTimeout: 2 * time.Minute}
}

type PoolSession struct {
	ID              uint64        `json:"id"`
	Healthy         bool          `json:"healthy"`
	Draining        bool          `json:"draining"`
	ActiveFlows     int           `json:"active_flows"`
	Capacity        int           `json:"capacity"`
	CreatedAt       time.Time     `json:"created_at"`
	CreationReason  string        `json:"creation_reason"`
	Lease           LeaseSnapshot `json:"lease"`
	EndReason       string        `json:"end_reason,omitempty"`
	AdmissionFenced bool          `json:"admission_fenced"`
}
type PoolOpenEvent struct {
	AcquireMS     float64   `json:"acquire_ms"`
	StreamOpenMS  float64   `json:"stream_open_ms"`
	SessionAgeMS  float64   `json:"session_age_ms"`
	At            time.Time `json:"at"`
	SessionID     uint64    `json:"session_id"`
	Protocol      string    `json:"protocol"`
	Destination   string    `json:"destination"`
	DurationMS    float64   `json:"duration_ms"`
	FailureReason string    `json:"failure_reason,omitempty"`
	Detail        string    `json:"detail,omitempty"`
}
type PoolSessionEnd struct {
	At          time.Time     `json:"at"`
	ID          uint64        `json:"session_id"`
	Reason      string        `json:"reason"`
	PathFailure string        `json:"path_failure,omitempty"`
	Lease       LeaseSnapshot `json:"lease"`
}
type PoolSnapshot struct {
	RecoveredPackets           uint64            `json:"recovered_packets,omitempty"`
	SessionCreationMetrics     CreationMetrics   `json:"session_creation"`
	RecentSessionEnds          []PoolSessionEnd  `json:"recent_session_ends"`
	ApplicationMaximumCapacity int               `json:"application_maximum_capacity"`
	ProbeReservePerSession     int               `json:"probe_reserve_per_session"`
	AvailableCapacity          int               `json:"available_capacity"`
	Sessions                   []PoolSession     `json:"sessions"`
	ActiveSessions             int               `json:"active_sessions"`
	HealthySessions            int               `json:"healthy_sessions"`
	CreatingSessions           int               `json:"creating_sessions"`
	ActiveFlows                int               `json:"active_flows"`
	Capacity                   int               `json:"capacity"`
	MaximumCapacity            int               `json:"maximum_capacity"`
	SessionLimit               int               `json:"session_limit"`
	SessionFlowLimit           int               `json:"session_flow_limit"`
	WaitingOpens               int               `json:"waiting_opens"`
	SaturationEvents           uint64            `json:"saturation_events"`
	StreamCapacityEvents       uint64            `json:"stream_capacity_events"`
	SessionFailures            uint64            `json:"session_failures"`
	CreationFailures           uint64            `json:"creation_failures"`
	OpenCount                  uint64            `json:"open_count"`
	OpenFailures               uint64            `json:"open_failures"`
	OpenLatencySumMS           float64           `json:"open_latency_sum_ms"`
	OpenLatencyMaxMS           float64           `json:"open_latency_max_ms"`
	FailureReasons             map[string]uint64 `json:"failure_reasons"`
	RecentOpens                []PoolOpenEvent   `json:"recent_opens"`
}
type poolSession struct {
	quickReconnects              int
	creationEpoch                uint64
	path                         pathSample
	failed                       bool
	releaseSlot                  func()
	client                       *Client
	id                           uint64
	active                       int
	born, lastUsed, blockedUntil time.Time
	draining                     bool
	fence                        uint64
	reason                       string
}

// Pool is one relay identity/address and a fixed number of independent mTLS +
// fresh-ticket sessions. Leases never move between sessions. Credit exhaustion
// or setup on a dead session can retry before returning an application handle;
// established stream contents and sent application datagrams are never replayed.
type Pool struct {
	outage           pathOutage
	pathWaiter       *pathWaiter
	burstAllowed     atomic.Bool
	mu               sync.Mutex
	ctx              context.Context
	cancel           context.CancelFunc
	cfg              PoolConfig
	factory          SessionFactory
	sessions         []*poolSession
	changed          chan struct{}
	done             chan struct{}
	closed, creating bool
	draining         bool
	admissionEpoch   uint64
	admissionToken   uint64
	admissionGuard   func() bool
	creatingToken    uint64
	creatingFleet    bool
	fleetCreation    fleetSessionCreation
	createCancel     context.CancelFunc
	waiters          int
	nextID           uint64
	retryAfter       time.Time
	createError      error
	onFailure        func(string)
	wg               sync.WaitGroup
	stats            PoolSnapshot
	creation         creationTelemetry
	retiredDrops     map[string]telemetry.Metric
}

func NewPool(ctx context.Context, cfg PoolConfig, factory SessionFactory) (*Pool, error) {
	if cfg.Failover != nil && (cfg.Failover.Changed == nil || cfg.Failover.Restored == nil || cfg.Failover.Offline == nil) {
		return nil, errors.New("incomplete failover configuration")
	}
	if factory == nil || cfg.MaxSessions < 1 || cfg.MaxSessions > PoolMaxSessions || cfg.SessionFlows < 1 || cfg.SessionFlows > PoolSessionFlows || cfg.ProbeReserve < 0 || cfg.ProbeReserve > 1 || cfg.ProbeReserve >= cfg.SessionFlows || cfg.MaxWaiters < 1 || cfg.MaxWaiters > 256 || cfg.CreateTimeout <= 0 || cfg.CreateTimeout > 3*time.Second || cfg.RotateAfter <= 0 || cfg.RotateAfter > 25*time.Minute || cfg.IdleTimeout <= 0 {
		return nil, errors.New("invalid bounded relay pool configuration")
	}
	ctx, cancel := context.WithCancel(ctx)
	p := &Pool{ctx: ctx, cancel: cancel, cfg: cfg, factory: factory, changed: make(chan struct{}), done: make(chan struct{}), retiredDrops: map[string]telemetry.Metric{}}
	if cfg.Failover != nil {
		p.pathWaiter = new(pathWaiter)
	}
	p.stats.FailureReasons = map[string]uint64{}
	p.wg.Add(1)
	go p.maintain()
	return p, nil
}
func (p *Pool) signalLocked()         { close(p.changed); p.changed = make(chan struct{}) }
func (p *Pool) Done() <-chan struct{} { return p.done }

// Healthy reports a usable authenticated path, not old streams still
// draining on a retired endpoint. Temporary stream pressure is not an
// outage. Avoid allocating the full diagnostics snapshot on every open.
func (p *Pool) Healthy() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.draining || p.ctx.Err() != nil {
		return false
	}
	for _, s := range p.sessions {
		if !s.draining && alive(s.client) && s.client.conn.Context().Err() == nil && !p.fencedLocked(s) {
			return true
		}
	}
	return false
}
func (p *Pool) SetGameRelayLoad(load float64) {
	allowed := load >= 0 && load <= .80
	if p.burstAllowed.Swap(allowed) == allowed {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range p.sessions {
		s.client.mu.Lock()
		for _, f := range s.client.flows {
			if f.control != nil {
				select {
				case f.control <- struct{}{}:
				default:
				}
			}
		}
		s.client.mu.Unlock()
	}
}
func (p *Pool) SetFailureHandler(fn func(string)) { p.mu.Lock(); p.onFailure = fn; p.mu.Unlock() }
func alive(c *Client) bool {
	select {
	case <-c.Done():
		return false
	default:
		return true
	}
}
func (p *Pool) fencedLocked(s *poolSession) bool {
	if s.fence == 0 || !p.cfg.FleetBudget.priorityValid(s.fence) {
		return false
	}
	for _, other := range p.sessions {
		if other != s && !other.draining && alive(other.client) && other.client.conn.Context().Err() == nil && !(other.fence != 0 && p.cfg.FleetBudget.priorityValid(other.fence)) {
			return true
		}
	}
	return false
}
func mergeDrops(out, next map[string]telemetry.Metric) {
	for k, v := range next {
		a := out[k]
		a.Count += v.Count
		a.Attempts += v.Attempts
		a.Available = v.Available
		a.Unit = v.Unit
		a.Fraction = nil
		if a.Attempts > 0 && a.Count <= a.Attempts {
			r := float64(a.Count) / float64(a.Attempts)
			a.Fraction = &r
		}
		out[k] = a
	}
}

// reapLocked never closes a busy healthy session. Dead sessions no longer own
// live QUIC resources, so replacing them does not consume an extra live slot.
func (p *Pool) reapLocked(now time.Time) {
	keep := p.sessions[:0]
	remaining := len(p.sessions)
	var lost *poolSession
	var authorizationEnded bool
	for _, s := range p.sessions {
		if s.fence != 0 && !p.fencedLocked(s) {
			s.fence = 0
		}
		live := alive(s.client)
		retire := s.active == 0 && (s.draining || p.fencedLocked(s) || p.cfg.FleetBudget.overSessionLimit() || (remaining > 1 || p.cfg.FleetBudget.Enabled()) && now.Sub(s.lastUsed) > p.cfg.IdleTimeout)
		if !live || retire {
			s.failed = !live
			remaining--
			mergeDrops(p.retiredDrops, s.client.LocalDrops.Snapshot())
			s.client.Close()
			s.releaseSlot()
			if !live {
				if len(p.stats.RecentSessionEnds) == 16 {
					p.stats.RecentSessionEnds = append([]PoolSessionEnd(nil), p.stats.RecentSessionEnds[1:]...)
				}
				reason, lease := s.client.SessionEndReason(), s.client.Lease()
				end := PoolSessionEnd{At: now.UTC(), ID: s.id, Reason: reason, Lease: lease}
				if reason == "authorization_lease_expired" || reason == "device_revoked" {
					authorizationEnded = true
					p.stats.FailureReasons[reason]++
				} else {
					p.stats.SessionFailures++
					if e := s.client.endReason.Load(); e != nil && e.pathFailure != "" {
						end.PathFailure = e.pathFailure
						if !retire && !s.draining && s.fence == 0 && (!lease.Supported || now.Before(lease.ValidUntil)) {
							lost = s
						}
					}
				}
				p.stats.RecentSessionEnds = append(p.stats.RecentSessionEnds, end)
			}
			continue
		}
		if !s.client.Renewable() && now.Sub(s.born) >= p.cfg.RotateAfter {
			s.draining = true
		}
		keep = append(keep, s)
	}
	if len(keep) != len(p.sessions) {
		p.sessions = keep
		if lost != nil && !authorizationEnded {
			p.lostPathLocked(lost, now)
		}
		p.signalLocked()
	} else {
		p.sessions = keep
	}
}
func (p *Pool) maintain() {
	defer p.wg.Done()
	interval := time.Second
	if p.cfg.Failover != nil {
		interval = pathInterval
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-p.ctx.Done():
			return
		case now := <-t.C:
			p.mu.Lock()
			p.reapLocked(now)
			changed := p.checkPathsLocked(now)
			p.mu.Unlock()
			if changed {
				p.cfg.Failover.Changed(now)
				p.mu.Lock()
				p.reapLocked(time.Now())
				p.retryPathLocked(time.Now())
				p.mu.Unlock()
			}
		}
	}
}
func (p *Pool) create(reason string, factory SessionFactory, epoch, token, policyEpoch uint64, fleet bool, releaseSlot func()) {
	defer p.wg.Done()
	start := time.Now()
	p.mu.Lock()

	deadline := start.Add(p.cfg.CreateTimeout)
	if (fleet || p.fleetCreation.allCreates) && p.fleetCreation.configured && p.fleetCreation.until.Before(deadline) {
		deadline = p.fleetCreation.until
	}
	ctx, cancel := context.WithDeadline(p.ctx, deadline)
	p.createCancel = cancel
	outage := p.outage
	recovered := false
	var timedOut *pathWaiter
	if p.outage.port != 0 {
		if p.closed || p.ctx.Err() != nil || !p.cfg.Failover.start(start, p.pathWaiter, outage) {
			cancel()
			p.createCancel = nil
			p.creating = false
			releaseSlot()
			p.createError = ErrCapacity
			p.retryAfter = start.Add(pathInterval)
			p.signalLocked()
			p.mu.Unlock()
			return
		}
		defer func() { p.cfg.Failover.finish(recovered, timedOut) }()
	}
	if p.cfg.Failover != nil {
		ctx = context.WithValue(ctx, pathOptionsKey{}, pathOptions{oldPort: p.outage.port})
	}
	p.creation.begin(start, reason)
	if p.cfg.UDPResumed != nil {
		ctx = context.WithValue(ctx, resumePoolKey{}, true)
	}
	if p.cfg.VoiceRecovered != nil {
		ctx = protocol.WithVoice(ctx)
	}
	guard := p.admissionGuard
	permitted := (token == 0 || p.cfg.FleetBudget.priorityValid(token)) && p.fleetCreationCurrentLocked(fleet, policyEpoch)
	p.mu.Unlock()
	var c *Client
	var err error
	if permitted {
		c, err = factory(ctx)
		if c != nil {
			c.reportGameRecovery = p.cfg.GameRecovered
		}
	}
	cancel()
	// Client policy callbacks never run under pool/budget locks.
	permitted = token == 0 || guard != nil && guard()
	p.mu.Lock()
	p.createCancel = nil
	p.creating = false
	if err == nil && c != nil && (!alive(c) || c.conn.Context().Err() != nil) {
		err = ErrClosed
	}
	p.creation.finish(time.Now(), start, reason, c, err)
	if p.closed || p.ctx.Err() != nil || p.draining || p.cfg.Failover != nil && p.cfg.Failover.Offline() || epoch != p.admissionEpoch || !permitted || !p.fleetCreationCurrentLocked(fleet, policyEpoch) || token != 0 && !p.cfg.FleetBudget.priorityValid(token) {
		if c != nil {
			c.Close()
		}
		releaseSlot()
		p.signalLocked()
		p.mu.Unlock()
		return
	}
	if err == nil && c == nil {
		err = errors.New("nil relay session")
	}
	if err != nil {
		if c != nil {
			c.Close()
		}
		releaseSlot()
		p.stats.CreationFailures++
		p.createError = err
		p.retryAfter = time.Now().Add(time.Second)
		if p.outage.port != 0 {
			if pathDialTimeout(err) {
				timedOut = p.pathWaiter
			}
			p.outage.failures++
			p.retryAfter = time.Now().Add(p.outage.delay())
		}
		p.signalLocked()
		fn := p.onFailure
		none := len(p.sessions) == 0
		p.mu.Unlock()
		if none && fn != nil {
			fn("relay_pool_unavailable")
		}
		return
	}
	recovered = true
	// A normal creation already in flight can fill the gap before the
	// recovery timer runs. Never open a duplicate session on the next tick.
	if p.outage.lostSession {
		outage = p.outage
	}
	if outage.port != 0 {
		p.outage = pathOutage{}
	}
	p.nextID++
	s := &poolSession{creationEpoch: epoch, client: c, id: p.nextID, born: time.Now(), lastUsed: time.Now(), reason: reason, releaseSlot: releaseSlot}
	if outage.lostSession {
		s.quickReconnects = min(outage.failures+1, 4)
	}
	p.sessions = append(p.sessions, s)
	p.retryAfter = time.Time{}
	p.createError = nil
	p.signalLocked()
	p.wg.Add(1)
	p.mu.Unlock()
	if outage.port != 0 {
		p.cfg.Failover.Restored(time.Since(outage.since))
	}
	go func() {
		defer p.wg.Done()
		select {
		case <-c.Done():
		case <-p.ctx.Done():
			return
		}
		p.mu.Lock()
		p.reapLocked(time.Now())
		fn := p.onFailure
		none := s.failed && len(p.sessions) == 0 && !p.closed
		p.mu.Unlock()
		if end := c.SessionEndReason(); none && fn != nil && end != "authorization_lease_expired" && end != "device_revoked" {
			fn("relay_pool_sessions_closed")
		}
	}()
}
func (p *Pool) acquire(ctx context.Context, probe bool) (*poolSession, error) {
	return p.acquireScoped(ctx, probe, 0, false)
}

func (p *Pool) acquireToken(ctx context.Context, probe bool, token uint64) (*poolSession, error) {
	return p.acquireScoped(ctx, probe, token, true)
}

func (p *Pool) acquireScoped(ctx context.Context, probe bool, token uint64, fleet bool) (*poolSession, error) {
	waiting := false
	var releaseWaiter func()
	defer func() {
		if releaseWaiter != nil {
			releaseWaiter()
		}
		if waiting {
			p.mu.Lock()
			p.waiters--
			p.mu.Unlock()
		}
	}()
	for {
		if err := ctx.Err(); err != nil {
			if waiting {
				return nil, p.admissionError(err)
			}
			return nil, err
		}
		p.mu.Lock()
		if p.closed || p.ctx.Err() != nil {
			p.mu.Unlock()
			return nil, ErrClosed
		}
		if token != 0 && (p.admissionToken != token || !p.cfg.FleetBudget.priorityValid(token)) {
			p.mu.Unlock()
			return nil, &OpenError{"fleet_admission_cancelled", ErrCapacity}
		}
		if !p.fleetReuseAllowedLocked(fleet) {
			p.mu.Unlock()
			return nil, &OpenError{"fleet_policy_unavailable", ErrCapacity}
		}
		if p.draining {
			p.mu.Unlock()
			return nil, &OpenError{"relay_draining", ErrCapacity}
		}
		now := time.Now()
		p.reapLocked(now)
		var best *poolSession
		blocked := false
		for _, s := range p.sessions {
			if s.client.conn.Context().Err() != nil {
				blocked = true
				continue
			}
			limit := p.cfg.SessionFlows
			if !probe {
				limit -= p.cfg.ProbeReserve
			}
			if s.draining || p.fencedLocked(s) || s.active >= limit {
				continue
			}
			if now.Before(s.blockedUntil) {
				blocked = true
				continue
			}
			if best == nil || s.active < best.active {
				best = s
			}
		}
		if best != nil {
			best.active++
			best.lastUsed = now
			p.mu.Unlock()
			return best, nil
		}
		if p.cfg.Failover != nil && p.cfg.Failover.Offline() {
			p.mu.Unlock()
			return nil, ErrClosed
		}
		if !p.fleetCreationAllowedLocked(fleet) {
			p.mu.Unlock()
			return nil, &OpenError{"fleet_session_quota", ErrCapacity}
		}
		if !waiting && len(p.sessions) > 0 {
			p.stats.SaturationEvents++
		}
		if releaseWaiter == nil {
			var ok bool
			releaseWaiter, ok = p.cfg.FleetBudget.reserve(fleetWaiter)
			if !ok {
				p.mu.Unlock()
				return nil, &OpenError{"fleet_waiter_capacity", ErrCapacity}
			}
		}
		if !p.creating && len(p.sessions) < p.cfg.MaxSessions {
			if now.Before(p.retryAfter) {
				err := p.createError
				if len(p.sessions) > 0 {
					err = errors.Join(ErrCapacity, err)
				}
				p.mu.Unlock()
				return nil, err
			}
			reason := "capacity"
			if len(p.sessions) == 0 {
				reason = "initial_bootstrap"
				if p.nextID > 0 {
					reason = "session_replacement"
				}
			}
			for _, s := range p.sessions {
				if s.draining {
					reason = "lease_rotation"
					break
				}
			}
			releaseSlot, ok := p.cfg.FleetBudget.reserveOwned(fleetSession, p)
			if !ok {
				p.mu.Unlock()
				return nil, &OpenError{"fleet_session_capacity", ErrCapacity}
			}
			p.creating = true
			p.creatingToken = p.admissionToken
			p.creatingFleet = fleet || p.fleetCreation.allCreates
			p.wg.Add(1)
			go p.create(reason, p.factory, p.admissionEpoch, p.admissionToken, p.fleetCreation.epoch, p.creatingFleet, releaseSlot)
		}
		if !p.creating && !blocked {
			p.mu.Unlock()
			return nil, &OpenError{"pool_capacity", ErrCapacity}
		}
		if !waiting {
			if p.waiters >= p.cfg.MaxWaiters {
				p.mu.Unlock()
				return nil, &OpenError{"waiter_capacity", ErrCapacity}
			}
			p.waiters++
			waiting = true
		}
		ch := p.changed
		p.mu.Unlock()
		// Stream close credit can lag the local lease close. Never wait behind
		// OpenStreamSync; poll only that transient blocked session while selecting peers.
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, p.admissionError(ctx.Err())
		case <-p.ctx.Done():
			timer.Stop()
			return nil, ErrClosed
		case <-ch:
			timer.Stop()
		case <-timer.C:
		}
	}
}
func (p *Pool) release(s *poolSession) {
	p.mu.Lock()
	s.active--
	s.lastUsed = time.Now()
	p.reapLocked(s.lastUsed)
	p.signalLocked()
	p.mu.Unlock()
}
func (p *Pool) Warm(ctx context.Context) error {
	s, err := p.acquire(ctx, false)
	if err == nil {
		p.release(s)
	}
	return err
}
func (p *Pool) record(start time.Time, sid uint64, kind string, dst netip.AddrPort, err error, acquire, stream time.Duration, age float64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	ms := float64(time.Since(start)) / float64(time.Millisecond)
	p.stats.OpenCount++
	p.stats.OpenLatencySumMS += ms
	if ms > p.stats.OpenLatencyMaxMS {
		p.stats.OpenLatencyMaxMS = ms
	}
	reason := FailureReason(err)
	if err != nil {
		p.stats.OpenFailures++
		p.stats.FailureReasons[reason]++
	}
	detail := ""
	if err != nil {
		detail = err.Error()
		if len(detail) > 256 {
			detail = detail[:256]
		}
	}
	event := PoolOpenEvent{At: time.Now().UTC(), SessionID: sid, Protocol: kind, Destination: dst.String(), DurationMS: ms, FailureReason: reason, Detail: detail, AcquireMS: float64(acquire) / float64(time.Millisecond), StreamOpenMS: float64(stream) / float64(time.Millisecond), SessionAgeMS: age}
	if len(p.stats.RecentOpens) == 32 {
		copy(p.stats.RecentOpens, p.stats.RecentOpens[1:])
		p.stats.RecentOpens = p.stats.RecentOpens[:31]
	}
	p.stats.RecentOpens = append(p.stats.RecentOpens, event)
}
func (p *Pool) open(ctx context.Context, dst netip.AddrPort, tcp, probe, singleAttempt bool) (net.Conn, routing.Datagram, error) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var sid uint64
	var acquireTime, streamTime time.Duration
	age := -1.0
	var final error
	kind := "udp"
	if tcp {
		kind = "tcp"
	}
	defer func() { p.record(start, sid, kind, dst, final, acquireTime, streamTime, age) }()
	resource := fleetApplication
	if probe {
		resource = fleetProbe
	}
	releaseSlot, ok := p.cfg.FleetBudget.reserve(resource)
	if !ok {
		final = &OpenError{"fleet_stream_capacity", ErrCapacity}
		return nil, nil, final
	}
	transferred := false
	defer func() {
		if !transferred {
			releaseSlot()
		}
	}()
	for {
		acquireStart := time.Now()
		s, err := p.acquireScoped(ctx, probe, 0, singleAttempt)
		acquireTime += time.Since(acquireStart)
		if err != nil {
			final = &OpenError{FailureReason(err), err}
			return nil, nil, final
		}
		sid = s.id
		age = float64(time.Since(s.born)) / float64(time.Millisecond)
		streamStart := time.Now()
		var conn net.Conn
		var dg *UDPFlow
		if tcp {
			conn, err = s.client.OpenTCP(ctx, dst)
		} else {
			if !probe && protocol.ResumeGame(ctx) && p.cfg.UDPResumed != nil && s.client.resumeCapable() {
				var token protocol.ResumeToken
				var burst func() bool
				if protocol.GameDatagram(ctx) {
					burst = p.burstAllowed.Load
				}
				dg, err = s.client.openGameUDP(ctx, dst, burst, &token)
			} else if !probe && protocol.VoiceFlow(ctx) && p.cfg.VoiceRecovered != nil && protocol.VoiceNegotiated(s.client.conn.ConnectionState().TLS.NegotiatedProtocol) {
				dg, err = s.client.openMediaUDP(ctx, dst, p.burstAllowed.Load, nil, p.cfg.VoiceRecovered)
			} else if !probe && protocol.GameDatagram(ctx) {
				dg, err = s.client.openUDP(ctx, dst, p.burstAllowed.Load)
			} else {
				dg, err = s.client.OpenUDP(ctx, dst)
			}
		}
		streamTime += time.Since(streamStart)
		if err == nil {
			transferred = true
			release := func() {
				p.release(s)
				releaseSlot()
			}
			if tcp {
				if !probe && p.cfg.BeginPassiveRead != nil {
					if report := p.cfg.BeginPassiveRead(); report != nil {
						conn = &passiveConn{Conn: conn, report: report}
					}
				}
				return &pooledConn{Conn: conn, release: release}, nil, nil
			}
			if dg.token != (protocol.ResumeToken{}) {
				return nil, p.resumable(s, dg, dst, singleAttempt, protocol.GameDatagram(ctx), releaseSlot), nil
			}
			return nil, &pooledDatagram{Datagram: dg, session: s.client, release: release}, nil
		}
		p.release(s)
		if errors.Is(err, ErrCapacity) {
			p.mu.Lock()
			p.stats.StreamCapacityEvents++
			s.blockedUntil = time.Now().Add(100 * time.Millisecond)
			p.mu.Unlock()
			if !singleAttempt && !p.cfg.FleetBudget.Enabled() {
				continue
			}
			final = &OpenError{FailureReason(err), err}
			return nil, nil, final
		}
		if s.client.conn.Context().Err() != nil {
			if ctx.Err() == nil && !singleAttempt && !p.cfg.FleetBudget.Enabled() {
				continue
			} // setup only: no application handle or bytes have been returned
			if p.Healthy() {
				err = errors.Join(telemetry.ErrIsolatedSession, err)
			}
			reason := s.client.SessionEndReason()
			if reason == "" {
				reason = "session_closed"
			}
			final = &OpenError{reason, err}
			return nil, nil, final
		}
		// No retry after a live-session OPEN rejection or a successful upstream.

		final = &OpenError{FailureReason(err), err}
		return nil, nil, final
	}
}
func (p *Pool) OpenTCP(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	c, _, e := p.open(ctx, dst, true, false, false)
	return c, e
}
func (p *Pool) OpenDatagram(ctx context.Context, dst netip.AddrPort) (routing.Datagram, error) {
	_, d, e := p.open(ctx, dst, false, false, false)
	return d, e
}

// A fleet selector owns the retry budget across candidates. Each pool is
// allowed a single upstream OPEN for that selection.
func (p *Pool) OpenFleetTCP(ctx context.Context, dst netip.AddrPort) (net.Conn, error) {
	conn, _, err := p.open(ctx, dst, true, false, true)
	return conn, err
}

func (p *Pool) OpenFleetDatagram(ctx context.Context, dst netip.AddrPort) (routing.Datagram, error) {
	_, datagram, err := p.open(ctx, dst, false, false, true)
	return datagram, err
}

// SetDraining fences new pool admission before retiring idle sessions. A
// factory that finishes after the transition cannot publish a new session.
func (p *Pool) SetDraining(draining bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.draining == draining {
		return
	}
	p.draining = draining
	p.admissionEpoch++
	if draining {
		p.leavePathQueueLocked()
		p.outage = pathOutage{}
		for _, session := range p.sessions {
			session.draining = true
		}
	}
	p.reapLocked(time.Now())
	p.signalLocked()
}

func (p *Pool) Snapshot() PoolSnapshot {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := p.stats
	out.SessionCreationMetrics = p.creation.snapshot(time.Now())
	out.Sessions = []PoolSession{}
	out.RecentSessionEnds = append([]PoolSessionEnd(nil), p.stats.RecentSessionEnds...)
	out.RecentOpens = append([]PoolOpenEvent(nil), p.stats.RecentOpens...)
	out.FailureReasons = map[string]uint64{}
	for k, v := range p.stats.FailureReasons {
		out.FailureReasons[k] = v
	}
	out.SessionLimit = p.cfg.MaxSessions
	out.SessionFlowLimit = p.cfg.SessionFlows
	out.MaximumCapacity = p.cfg.MaxSessions * p.cfg.SessionFlows
	out.ApplicationMaximumCapacity = p.cfg.MaxSessions * (p.cfg.SessionFlows - p.cfg.ProbeReserve)
	out.ProbeReservePerSession = p.cfg.ProbeReserve
	out.WaitingOpens = p.waiters
	if p.creating {
		out.CreatingSessions = 1
	}
	for _, s := range p.sessions {
		out.RecoveredPackets += s.client.RecoveredPackets.Load()
		healthy := !p.closed && s.client.conn.Context().Err() == nil && alive(s.client)
		out.ActiveSessions++
		if healthy {
			out.HealthySessions++
			out.ActiveFlows += s.active
			if !s.draining && !p.fencedLocked(s) {
				out.Capacity += p.cfg.SessionFlows
				if !time.Now().Before(s.blockedUntil) {
					out.AvailableCapacity += max(0, p.cfg.SessionFlows-p.cfg.ProbeReserve-s.active)
				}
			}
		}
		out.Sessions = append(out.Sessions, PoolSession{ID: s.id, Healthy: healthy, Draining: s.draining, ActiveFlows: s.active, Capacity: p.cfg.SessionFlows, CreatedAt: s.born.UTC(), CreationReason: s.reason, Lease: s.client.Lease(), EndReason: s.client.SessionEndReason(), AdmissionFenced: p.fencedLocked(s)})
	}
	return out
}
func (p *Pool) DropSnapshot() map[string]telemetry.Metric {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := map[string]telemetry.Metric{}
	mergeDrops(out, p.retiredDrops)
	for _, s := range p.sessions {
		mergeDrops(out, s.client.LocalDrops.Snapshot())
	}
	return out
}
func (p *Pool) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		<-p.done
		return nil
	}
	p.closed = true
	p.leavePathQueueLocked()
	p.cancel()
	p.signalLocked()
	all := append([]*poolSession(nil), p.sessions...)
	p.mu.Unlock()
	for _, s := range all {
		s.client.Close()
		s.releaseSlot()
	}
	p.wg.Wait()
	close(p.done)
	return nil
}

type pooledConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *pooledConn) Close() error { err := c.Conn.Close(); c.once.Do(c.release); return err }
func (c *pooledConn) CloseWrite() error {
	if s, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return s.CloseWrite()
	}
	return errors.New("half-close unsupported")
}

type pooledDatagram struct {
	session *Client
	routing.Datagram
	once    sync.Once
	release func()
}

func (d *pooledDatagram) Close() error { err := d.Datagram.Close(); d.once.Do(d.release); return err }

// Classify nonblocking QUIC credit exhaustion before any OPEN frame is sent.
func streamCapacity(err error) error {
	var limit *quic.StreamLimitReachedError
	if errors.As(err, &limit) {
		return fmt.Errorf("%w: QUIC stream credit", ErrCapacity)
	}
	return err
}

// UpdateFactory changes only future authenticated sessions. Existing leases stay
// on their original session; endpoint changes drain instead of migrating them.
func (p *Pool) UpdateFactory(factory SessionFactory, drain bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.factory = factory
	if drain {
		p.leavePathQueueLocked()
		p.outage = pathOutage{}
		p.admissionEpoch++
		if p.createCancel != nil {
			p.createCancel()
		}
		for _, s := range p.sessions {
			s.draining = true
		}
	}
	p.signalLocked()
}

// Probe failures are scoped to the actual session. A dead session must not poison
// healthy peers; real missing replies on a live session retain normal loss rules.
func (p *Pool) OpenProbeDatagram(ctx context.Context, dst netip.AddrPort) (routing.Datagram, error) {
	_, d, err := p.open(ctx, dst, false, true, false)
	if err != nil {
		return nil, err
	}
	return &poolProbe{Datagram: d, pool: p, session: d.(*pooledDatagram).session}, nil
}

type poolProbe struct {
	routing.Datagram
	pool    *Pool
	session *Client
}

func (d *poolProbe) scoped(err error) error {
	if err != nil && (d.session.conn.Context().Err() != nil || !alive(d.session)) && d.pool.Healthy() {
		return errors.Join(telemetry.ErrIsolatedSession, err)
	}
	return err
}
func (d *poolProbe) Send(b []byte) error {
	if !d.pool.cfg.FleetBudget.allowEcho(time.Now()) {
		return ErrCapacity
	}
	return d.scoped(d.Datagram.Send(b))
}
func (d *poolProbe) Receive(ctx context.Context) ([]byte, error) {
	b, err := d.Datagram.Receive(ctx)
	return b, d.scoped(err)
}

func (p *Pool) admissionError(err error) error {
	if errors.Is(err, context.Canceled) {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range p.sessions {
		if s.client.conn.Context().Err() == nil && alive(s.client) {
			return &OpenError{"admission_timeout", errors.Join(ErrCapacity, err)}
		}
	}
	return err
}

// OpenFleetProbeDatagram uses the fleet creation gate even when this pool is also
// an exact legacy provider. Existing authenticated sessions remain reusable.
func (p *Pool) OpenFleetProbeDatagram(ctx context.Context, dst netip.AddrPort) (routing.Datagram, error) {
	_, d, err := p.open(ctx, dst, false, true, true)
	if err != nil {
		return nil, err
	}
	return &poolProbe{Datagram: d, pool: p, session: d.(*pooledDatagram).session}, nil
}

func (d *pooledDatagram) AntiLossNegotiated() bool {
	f, ok := d.Datagram.(*UDPFlow)
	return ok && f.burst != nil
}
